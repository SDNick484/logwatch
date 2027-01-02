"""SQLite-backed state: file cursors, alerts, events, findings, outbox, investigations, usage."""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .enums import CAUSE_CATEGORIES, CONFIDENCES, MEMORY_KINDS, OUTCOMES
from .events import Event, Finding
from .redact import redact

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cursors (path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (key TEXT PRIMARY KEY, severity TEXT NOT NULL, title TEXT NOT NULL,
    message TEXT NOT NULL, opened REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, source TEXT NOT NULL, kind TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS events_idx ON events (source, kind, ts);
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, ts REAL NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
    message TEXT NOT NULL, severity TEXT NOT NULL, url TEXT, actions TEXT);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS remainder (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS investigations (id INTEGER PRIMARY KEY AUTOINCREMENT, signature TEXT NOT NULL,
    kind TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL, requested REAL NOT NULL,
    started REAL, finished REAL, status TEXT NOT NULL, note TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS investigations_sig ON investigations (signature, requested);
CREATE TABLE IF NOT EXISTS cluster_history (cluster_id TEXT NOT NULL, day TEXT NOT NULL, source TEXT NOT NULL,
    template TEXT NOT NULL, count INTEGER NOT NULL, category TEXT, severity TEXT, suspicious INTEGER,
    PRIMARY KEY (cluster_id, day));
CREATE TABLE IF NOT EXISTS usage (id INTEGER PRIMARY KEY, ts REAL NOT NULL, purpose TEXT NOT NULL,
    model TEXT NOT NULL, input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL, cache_write_tokens INTEGER NOT NULL, audit TEXT NOT NULL,
    cost_usd REAL NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS usage_idx ON usage (purpose, ts);
CREATE TABLE IF NOT EXISTS alert_log (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
    source TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
    message TEXT NOT NULL, opened REAL NOT NULL, cleared REAL);
CREATE INDEX IF NOT EXISTS alert_log_key ON alert_log (key, cleared);
CREATE INDEX IF NOT EXISTS alert_log_opened ON alert_log (opened);
"""


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


# CHECK enums are frozen at table creation; changing an enum needs a table-rebuild migration.
# added in schema version 3: tables created by _migrate for older databases and by _SCHEMA for fresh ones
_V3_DDL = (
    "CREATE TABLE IF NOT EXISTS access_events (id INTEGER PRIMARY KEY, ts REAL NOT NULL, app TEXT NOT NULL, "
    "action TEXT NOT NULL, address TEXT NOT NULL, country TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS access_events_ts ON access_events (ts)",
    # Memory is enum-only: no column can hold free text, and CHECK constraints enforce it.
    "CREATE TABLE IF NOT EXISTS investigation_memory ("
    "inv_id INTEGER PRIMARY KEY, "
    "day TEXT NOT NULL CHECK (day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'), "
    "source TEXT NOT NULL CHECK (source NOT GLOB '*[^A-Za-z0-9._-]*' AND length(source) BETWEEN 1 AND 64), "
    f"alert_kind TEXT NOT NULL CHECK (length(alert_kind) <= 80 AND alert_kind <> 'finding:' AND "
    f"(alert_kind IN ({_in(MEMORY_KINDS)}) OR "
    "(alert_kind GLOB 'finding:*' AND alert_kind NOT GLOB '*[^A-Za-z0-9._:-]*'))), "
    f"cause_category TEXT NOT NULL CHECK (cause_category IN ({_in(CAUSE_CATEGORIES)})), "
    f"confidence TEXT NOT NULL CHECK (confidence IN ({_in(CONFIDENCES)})), "
    f"outcome TEXT NOT NULL CHECK (outcome IN ({_in(OUTCOMES)})))",
    "CREATE INDEX IF NOT EXISTS investigation_memory_idx ON investigation_memory (source, day)",
)
_SCHEMA += ";\n".join(_V3_DDL) + ";\n"
# added in schema version 5: one row per notice that can be answered from a phone. `used` makes a token single-use.
_V5_DDL = (
    "CREATE TABLE IF NOT EXISTS approvals (token TEXT PRIMARY KEY, item TEXT NOT NULL, created REAL NOT NULL, "
    "expires REAL NOT NULL, used REAL, verb TEXT, result TEXT)"
)
_SCHEMA += _V5_DDL + ";\n"


@dataclass(frozen=True)
class AlertRecord:
    id: int
    kind: str
    source: str
    key: str
    severity: str
    title: str
    message: str
    opened: datetime
    cleared: datetime | None


_ALERT_SUFFIX = {
    ("svc", "down"): "service_down", ("svc", "loop"): "restart_loop", ("ctr", "down"): "container_down",
    ("svc", "unknown"): "service_unknown", ("src", "quiet"): "log_quiet",
}


def alert_kind(key: str) -> tuple[str, str]:
    """Map an alert key to (kind, source name)."""
    parts = key.split(":")
    if len(parts) >= 3:
        head, tail, name = parts[0], parts[-1], ":".join(parts[1:-1])
        if (head, tail) == ("src", "unreadable"):
            return "log_unreadable", ""
        if (head, tail) in _ALERT_SUFFIX:
            return _ALERT_SUFFIX[(head, tail)], name
    return "other", ""


@dataclass(frozen=True)
class Cursor:
    inode: int
    offset: int


@dataclass(frozen=True)
class Investigation:
    id: int
    signature: str
    kind: str  # tier1, finding, cluster, or manual (asked for by hand with `logwatch investigate`)
    source: str
    title: str
    payload: dict
    requested: datetime
    status: str  # queued, running, done, failed, or skipped
    note: dict | None = None  # the first investigator's note, kept for rows written before verdicts
    input_tokens: int = 0
    output_tokens: int = 0
    reason: str = ""
    outcome: str = ""  # complete, budget_exhausted, kill_switch, or fallback, once done
    owner: str = ""
    pid: int | None = None
    run_token: str = ""  # fencing token: only the holder of the claim's token may finish the row
    deadline: datetime | None = None
    alert_id: int | None = None
    retry_of: int | None = None
    verdict: dict | None = None
    report_path: str = ""
    transcript_path: str = ""
    cost_usd: float = 0.0


@dataclass(frozen=True)
class HistoryRow:
    day: str
    count: int
    category: str | None
    severity: str | None
    suspicious: bool | None


def token_count(usage: dict, key: str) -> int:
    """One token counter from a usage dict; anything but a non-negative int counts as 0."""
    v = usage.get(key) if isinstance(usage, dict) else None
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


# PRAGMA user_version: 1 = queue columns, 2 = usage.cost_usd, 3 = access_events + memory, 4 = outbox.url,
# 5 = outbox.actions + approvals
_SCHEMA_VERSION = 5
_INV_COLS = (
    "id, signature, kind, source, title, payload, requested, status, reason, outcome, owner, pid, run_token, "
    "deadline, alert_id, retry_of, verdict, report_path, transcript_path, input_tokens, output_tokens, cost_usd, note"
)
# columns added after the first investigator; _migrate adds any that an older database lacks
_INV_ADDED = (
    ("reason", "TEXT NOT NULL DEFAULT ''"), ("outcome", "TEXT NOT NULL DEFAULT ''"),
    ("owner", "TEXT NOT NULL DEFAULT ''"), ("pid", "INTEGER"), ("run_token", "TEXT NOT NULL DEFAULT ''"),
    ("deadline", "REAL"), ("alert_id", "INTEGER"), ("retry_of", "INTEGER"), ("verdict", "TEXT"),
    ("report_path", "TEXT NOT NULL DEFAULT ''"), ("transcript_path", "TEXT NOT NULL DEFAULT ''"),
    ("cost_usd", "REAL NOT NULL DEFAULT 0"),
)


def _ts(v: float | None) -> datetime | None:
    return datetime.fromtimestamp(v, timezone.utc) if v is not None else None


def _investigation(row: tuple) -> Investigation:
    (id_, sig, kind, source, title, payload, requested, status, reason, outcome, owner, pid, token, deadline,
     alert_id, retry_of, verdict, report_path, transcript_path, tin, tout, cost, note) = row
    return Investigation(
        id_, sig, kind, source, title, json.loads(payload), datetime.fromtimestamp(requested, timezone.utc),
        status, json.loads(note) if note else None, tin, tout,
        reason, outcome, owner, pid, token, _ts(deadline), alert_id, retry_of,
        json.loads(verdict) if verdict else None, report_path, transcript_path, cost,
    )


class State:
    def __init__(self, db_path: Path, busy_timeout_s: float = 5.0):
        """busy_timeout_s: how long a statement waits for the other process's write lock.

        The service and a hand-run `logwatch investigate` share the file; the CLI asks for more.
        """
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), isolation_level=None, timeout=busy_timeout_s)
        for attempt in range(50):  # switching to WAL does not honour the busy timeout when openers race
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError:
                if attempt == 49:
                    raise
                time.sleep(0.05)
        self._db.executescript(_SCHEMA)
        self._migrate()

    def close(self) -> None:
        self._db.close()

    def _many(self, sql: str, rows: list[tuple]) -> None:
        """Bulk insert in one transaction (one fsync, not one per row)."""
        if not rows:
            return
        self._db.execute("BEGIN")
        try:
            self._db.executemany(sql, rows)
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    # cursors
    def get_cursor(self, path: str) -> Cursor | None:
        row = self._db.execute("SELECT inode, offset FROM cursors WHERE path=?", (path,)).fetchone()
        return Cursor(*row) if row else None

    def set_cursor(self, path: str, cursor: Cursor) -> None:
        self._db.execute(
            "INSERT INTO cursors (path, inode, offset) VALUES (?,?,?) "
            "ON CONFLICT(path) DO UPDATE SET inode=excluded.inode, offset=excluded.offset",
            (path, cursor.inode, cursor.offset),
        )

    # alerts
    def open_alert(self, key: str, severity: str, title: str, message: str, now: datetime) -> bool:
        cur = self._db.execute(
            "INSERT OR IGNORE INTO alerts (key, severity, title, message, opened) VALUES (?,?,?,?,?)",
            (key, severity, title, message, now.timestamp()),
        )
        if cur.rowcount != 1:
            return False
        kind, source = alert_kind(key)
        self._alert_log_write(
            "record an alert in",
            "INSERT INTO alert_log (kind, source, key, severity, title, message, opened) VALUES (?,?,?,?,?,?,?)",
            (kind, source, key, severity, title, message, now.timestamp()),
        )
        return True

    def clear_alert(self, key: str, now: datetime) -> bool:
        cleared = self._db.execute("DELETE FROM alerts WHERE key=?", (key,)).rowcount == 1
        if cleared:
            self._alert_log_write("clear an alert in", "UPDATE alert_log SET cleared=? WHERE key=? AND cleared IS NULL",
                                  (now.timestamp(), key))
        return cleared

    def log_alert(self, kind: str, source: str, key: str, severity: str, title: str, message: str,
                  now: datetime) -> int | None:
        """Record a point event (opened == cleared == now) and return its id; None when it could not be written."""
        ts = now.timestamp()
        return self._alert_log_write(
            "record an alert in",
            "INSERT INTO alert_log (kind, source, key, severity, title, message, opened, cleared) "
            "VALUES (?,?,?,?,?,?,?,?)", (kind, source, key, severity, title, message, ts, ts),
        )

    def _alert_log_write(self, what: str, sql: str, args: tuple) -> int | None:
        """The alert log serves the investigator only: a failed write is one stderr line, never a lost Phase 1 alert."""
        try:
            cur = self._db.execute(sql, args)
        except sqlite3.Error as e:
            print(f"logwatch: could not {what} the alert log: {type(e).__name__}: {e}", file=sys.stderr)
            return None
        return int(cur.lastrowid) if cur.lastrowid else None

    def alert_id(self, key: str) -> int | None:
        try:
            row = self._db.execute(
                "SELECT id FROM alert_log WHERE key=? AND cleared IS NULL ORDER BY id DESC LIMIT 1", (key,)
            ).fetchone()
        except sqlite3.Error as e:
            print(f"logwatch: could not read the alert log: {type(e).__name__}: {e}", file=sys.stderr)
            return None
        return row[0] if row else None

    _ALERT_COLS = "id, kind, source, key, severity, title, message, opened, cleared"

    @staticmethod
    def _alert_record(row: tuple) -> AlertRecord:
        cleared = datetime.fromtimestamp(row[8], timezone.utc) if row[8] is not None else None
        return AlertRecord(*row[:7], datetime.fromtimestamp(row[7], timezone.utc), cleared)

    def get_alert(self, id: int) -> AlertRecord | None:
        row = self._db.execute(f"SELECT {self._ALERT_COLS} FROM alert_log WHERE id=?", (id,)).fetchone()
        return self._alert_record(row) if row else None

    def recent_alerts(self, since: datetime) -> list[AlertRecord]:
        rows = self._db.execute(
            f"SELECT {self._ALERT_COLS} FROM alert_log WHERE opened>=? ORDER BY opened, id", (since.timestamp(),)
        )
        return [self._alert_record(r) for r in rows]

    def add_access_events(self, events: list[Event], now: datetime) -> None:
        """Store Cloudflare Access events (already redacted) for the investigator's access_log_events tool."""
        self._db.executemany(
            "INSERT INTO access_events (ts, app, action, address, country) VALUES (?,?,?,?,?)",
            [((e.ts or now).timestamp(), *(redact(str(e.fields.get(k, "-"))) for k in ("app", "action", "ip", "country")))
             for e in events],
        )

    def access_events(self, since: datetime, until: datetime, limit: int | None = None) -> list[dict]:
        rows = self._db.execute(
            "SELECT ts, app, action, address, country FROM access_events WHERE ts>=? AND ts<=? ORDER BY ts, id LIMIT ?",
            (since.timestamp(), until.timestamp(), -1 if limit is None else limit),
        )
        return [{"time": datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds"), "app": app,
                 "action": action, "address": addr, "country": country} for ts, app, action, addr, country in rows]

    def prune_access_events(self, before: datetime) -> None:
        self._db.execute("DELETE FROM access_events WHERE ts<?", (before.timestamp(),))

    def add_memory(self, inv_id: int, day: str, source: str, alert_kind: str, cause_category: str,
                   confidence: str, outcome: str) -> None:
        """Remember one investigation as enum values only. The CHECK constraints reject anything else."""
        self._db.execute(
            "INSERT OR REPLACE INTO investigation_memory "
            "(inv_id, day, source, alert_kind, cause_category, confidence, outcome) VALUES (?,?,?,?,?,?,?)",
            (inv_id, day, source, alert_kind, cause_category, confidence, outcome),
        )

    def memory_for(self, source: str, since_day: str) -> list[dict]:
        rows = self._db.execute(
            "SELECT day, source, alert_kind, cause_category, confidence, outcome FROM investigation_memory "
            "WHERE source=? AND day>=? ORDER BY day, inv_id", (source, since_day),
        )
        keys = ("day", "source", "alert_kind", "cause_category", "confidence", "outcome")
        return [dict(zip(keys, r)) for r in rows]

    def prune_alert_log(self, before: datetime) -> None:
        self._db.execute("DELETE FROM alert_log WHERE opened<?", (before.timestamp(),))

    def open_alerts(self) -> list[tuple[str, str]]:
        return list(self._db.execute("SELECT key, severity FROM alerts ORDER BY key"))

    # events (service down / respawn history)
    def record_event(self, source: str, kind: str, ts: datetime) -> None:
        self._db.execute("INSERT INTO events (source, kind, ts) VALUES (?,?,?)", (source, kind, ts.timestamp()))

    def count_events(self, source: str, kind: str, since: datetime) -> int:
        return self._db.execute(
            "SELECT COUNT(*) FROM events WHERE source=? AND kind=? AND ts>=?", (source, kind, since.timestamp())
        ).fetchone()[0]

    def prune_events(self, before: datetime) -> None:
        self._db.execute("DELETE FROM events WHERE ts<?", (before.timestamp(),))

    def events_for(self, source: str, kinds: tuple[str, ...], since: datetime) -> list[tuple[str, datetime]]:
        marks = ",".join("?" * len(kinds))
        rows = self._db.execute(
            f"SELECT kind, ts FROM events WHERE source=? AND kind IN ({marks}) AND ts>=? ORDER BY ts",
            (source, *kinds, since.timestamp()),
        )
        return [(kind, datetime.fromtimestamp(ts, timezone.utc)) for kind, ts in rows]

    # findings
    def add_findings(self, findings: list[Finding], now: datetime) -> None:
        self._many(
            "INSERT INTO findings (ts, body) VALUES (?,?)",
            [(now.timestamp(), json.dumps(f.__dict__)) for f in findings],
        )

    def findings_since(self, since: datetime) -> list[Finding]:
        out = []
        for (body,) in self._db.execute("SELECT body FROM findings WHERE ts>=? ORDER BY id", (since.timestamp(),)):
            d = json.loads(body)
            d["samples"] = tuple(d["samples"])
            out.append(Finding(**d))
        return out

    def findings_for(self, source: str, since: datetime) -> list[tuple[datetime, Finding]]:
        out = []
        for ts, body in self._db.execute("SELECT ts, body FROM findings WHERE ts>=? ORDER BY id", (since.timestamp(),)):
            d = json.loads(body)
            if d["source"] == source:
                d["samples"] = tuple(d["samples"])
                out.append((datetime.fromtimestamp(ts, timezone.utc), Finding(**d)))
        return out

    def prune_findings(self, before: datetime) -> None:
        self._db.execute("DELETE FROM findings WHERE ts<?", (before.timestamp(),))

    # outbox
    def outbox_put(self, title: str, message: str, severity: str, url: str | None = None,
                   actions: list[dict] | None = None) -> int:
        return self._db.execute(
            "INSERT INTO outbox (title, message, severity, url, actions) VALUES (?,?,?,?,?)",
            (title, message, severity, url, json.dumps(actions) if actions else None),
        ).lastrowid

    def outbox_url(self, id: int) -> str | None:
        """Where tapping this notification should lead; None for a plain one."""
        row = self._db.execute("SELECT url FROM outbox WHERE id=?", (id,)).fetchone()
        return row[0] if row else None

    def outbox_actions(self, id: int) -> list[dict] | None:
        """The buttons on this notification; None for a plain one."""
        row = self._db.execute("SELECT actions FROM outbox WHERE id=?", (id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def outbox_pending(self) -> list[tuple[int, str, str, str]]:
        return list(self._db.execute("SELECT id, title, message, severity FROM outbox ORDER BY id"))

    def outbox_done(self, id: int) -> None:
        self._db.execute("DELETE FROM outbox WHERE id=?", (id,))

    # small key/value store
    def get_kv(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_kv(self, key: str, value: str) -> None:
        self._db.execute(
            "INSERT INTO kv (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    # approvals: notices that can be answered from a phone
    def add_approval(self, token: str, item: str, now: datetime, expires: datetime) -> None:
        self._db.execute("DELETE FROM approvals WHERE item=? AND used IS NULL", (item,))  # the newest notice counts
        self._db.execute("INSERT INTO approvals (token, item, created, expires) VALUES (?,?,?,?)",
                         (token, item, now.timestamp(), expires.timestamp()))

    def has_open_approvals(self, now: datetime) -> bool:
        return self._db.execute("SELECT 1 FROM approvals WHERE used IS NULL AND expires>? LIMIT 1",
                                (now.timestamp(),)).fetchone() is not None

    def take_approval(self, token: str, verb: str, now: datetime) -> tuple[str, float] | None:
        """Use the token up. (item, expires) the first time, while it is pending and unexpired; else None."""
        ts = now.timestamp()
        if self._db.execute("UPDATE approvals SET used=?, verb=? WHERE token=? AND used IS NULL AND expires>?",
                            (ts, verb, token, ts)).rowcount != 1:
            return None
        return self._db.execute("SELECT item, expires FROM approvals WHERE token=?", (token,)).fetchone()

    def finish_approval(self, token: str, result: str) -> None:
        self._db.execute("UPDATE approvals SET result=? WHERE token=?", (result, token))

    def answered_since(self, since: datetime) -> list[tuple[str, str]]:
        """(item, what happened) for each answered notice, oldest first."""
        return list(self._db.execute(
            "SELECT item, COALESCE(result, 'no result was recorded') FROM approvals WHERE used>=? ORDER BY used, rowid",
            (since.timestamp(),)))

    def prune_approvals(self, before: datetime) -> None:
        self._db.execute("DELETE FROM approvals WHERE expires<?", (before.timestamp(),))

    # remainder events held between digests
    def add_remainder(self, events: list[Event]) -> None:
        self._many(
            "INSERT INTO remainder (body) VALUES (?)",
            [(json.dumps([e.source, e.file, e.text, dict(e.fields)]),) for e in events],
        )

    def take_remainder(self) -> list[Event]:
        rows = list(self._db.execute("SELECT id, body FROM remainder ORDER BY id"))
        out = []
        for _, body in rows:
            source, file, text, fields = json.loads(body)
            out.append(Event(source=source, file=file, ts=None, text=text, fields=fields))
        if rows:
            self._db.execute("DELETE FROM remainder WHERE id<=?", (rows[-1][0],))
        return out

    def _migrate(self) -> None:
        """Bring an investigations table from the first investigator up to the queue schema, once.

        The whole migration runs in one write transaction (user_version is the marker), so two processes opening
        an old database at once cannot both add a column or rewrite rows twice.
        """
        if self._db.execute("PRAGMA user_version").fetchone()[0] >= _SCHEMA_VERSION:
            return
        self._db.execute("BEGIN IMMEDIATE")
        try:
            ver = self._db.execute("PRAGMA user_version").fetchone()[0]
            if ver < 1:
                have = {r[1] for r in self._db.execute("PRAGMA table_info(investigations)")}
                for name, decl in _INV_ADDED:
                    if name not in have:
                        self._db.execute(f"ALTER TABLE investigations ADD COLUMN {name} {decl}")
                self._db.execute("UPDATE investigations SET status='queued' WHERE status='pending'")
                self._db.execute("UPDATE investigations SET outcome='complete' WHERE status='done' AND outcome=''")
                self._db.execute(
                    "UPDATE investigations SET reason=substr(status, 9), status='skipped' WHERE status LIKE 'skipped:%'"
                )
                self._db.execute(
                    "UPDATE investigations SET reason=substr(status, 9), status='failed' WHERE status LIKE 'no_note:%'"
                )
                self._db.execute("CREATE INDEX IF NOT EXISTS investigations_status ON investigations (status, requested)")
            if ver < 2:
                if "cost_usd" not in {r[1] for r in self._db.execute("PRAGMA table_info(usage)")}:
                    self._db.execute("ALTER TABLE usage ADD COLUMN cost_usd REAL NOT NULL DEFAULT 0")
            if ver < 3:
                for ddl in _V3_DDL:
                    self._db.execute(ddl)
            if ver < 4:
                if "url" not in {r[1] for r in self._db.execute("PRAGMA table_info(outbox)")}:
                    self._db.execute("ALTER TABLE outbox ADD COLUMN url TEXT")
            if ver < 5:
                if "actions" not in {r[1] for r in self._db.execute("PRAGMA table_info(outbox)")}:
                    self._db.execute("ALTER TABLE outbox ADD COLUMN actions TEXT")
                self._db.execute(_V5_DDL)
            if ver < _SCHEMA_VERSION:
                self._db.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise

    # investigations: one row per request
    def add_investigation(
        self, signature: str, kind: str, source: str, title: str, payload: dict, now: datetime, *,
        status: str, reason: str = "", alert_id: int | None = None, retry_of: int | None = None,
    ) -> int:
        finished = None if status in ("queued", "running") else now.timestamp()
        return int(self._db.execute(
            "INSERT INTO investigations (signature, kind, source, title, payload, requested, finished, status, "
            "reason, alert_id, retry_of) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (signature, kind, source, title, json.dumps(payload), now.timestamp(), finished, status, reason,
             alert_id, retry_of),
        ).lastrowid)

    def active_for_source(self, source: str, since: datetime) -> Investigation | None:
        """The newest queued, running, or done row for a source requested since `since`."""
        row = self._db.execute(
            f"SELECT {_INV_COLS} FROM investigations WHERE source=? AND requested>=? "
            "AND status IN ('queued','running','done') ORDER BY id DESC LIMIT 1", (source, since.timestamp()),
        ).fetchone()
        return _investigation(row) if row else None

    def ran_for_signature(self, signature: str, since: datetime) -> bool:
        """True when a row for the signature requested since `since` reached running, done, or failed."""
        return self._db.execute(
            "SELECT 1 FROM investigations WHERE signature=? AND requested>=? "
            "AND status IN ('running','done','failed') LIMIT 1", (signature, since.timestamp()),
        ).fetchone() is not None

    def started_since(self, since: datetime) -> int:
        return int(self._db.execute(
            "SELECT COUNT(*) FROM investigations WHERE started>=?", (since.timestamp(),)
        ).fetchone()[0])

    def queued(self) -> list[Investigation]:
        rows = self._db.execute(f"SELECT {_INV_COLS} FROM investigations WHERE status='queued' ORDER BY id")
        return [_investigation(r) for r in rows]

    def running(self) -> list[Investigation]:
        rows = self._db.execute(f"SELECT {_INV_COLS} FROM investigations WHERE status='running' ORDER BY id")
        return [_investigation(r) for r in rows]

    def claim(self, id: int, run_token: str, owner: str, deadline: datetime, now: datetime) -> bool:
        """Atomically move a queued row to running unless any row is already running (one statement)."""
        cur = self._db.execute(
            "UPDATE investigations SET status='running', run_token=?, owner=?, started=?, deadline=? "
            "WHERE id=? AND status='queued' AND NOT EXISTS (SELECT 1 FROM investigations WHERE status='running')",
            (run_token, owner, now.timestamp(), deadline.timestamp(), id),
        )
        return cur.rowcount == 1

    def set_pid(self, id: int, run_token: str, pid: int) -> None:
        self._db.execute(
            "UPDATE investigations SET pid=? WHERE id=? AND status='running' AND run_token=?", (pid, id, run_token)
        )

    def finish(
        self, id: int, run_token: str, *, status: str, reason: str, outcome: str, now: datetime,
        verdict: dict | None = None, report_path: str = "", transcript_path: str = "",
        input_tokens: int = 0, output_tokens: int = 0, cost_usd: float = 0.0,
    ) -> bool:
        """Compare-and-set: only the row's current run token, while it is still running, may finish it."""
        cur = self._db.execute(
            "UPDATE investigations SET status=?, reason=?, outcome=?, finished=?, verdict=?, report_path=?, "
            "transcript_path=?, input_tokens=?, output_tokens=?, cost_usd=? "
            "WHERE id=? AND status='running' AND run_token=?",
            (status, reason, outcome, now.timestamp(), json.dumps(verdict) if verdict is not None else None,
             report_path, transcript_path, input_tokens, output_tokens, cost_usd, id, run_token),
        )
        return cur.rowcount == 1

    def fail(self, id: int, reason: str, now: datetime, transcript_path: str = "") -> None:
        """Supervisor and crash recovery: fail a queued or running row without its token (fences the worker out).

        transcript_path: the transcript a stopped worker left, recorded when given.
        """
        self._db.execute(
            "UPDATE investigations SET status='failed', reason=?, finished=?, "
            "transcript_path=CASE WHEN ?='' THEN transcript_path ELSE ? END "
            "WHERE id=? AND status IN ('queued','running')",
            (reason, now.timestamp(), transcript_path, transcript_path, id),
        )

    def set_status(self, id: int, status: str, reason: str, now: datetime) -> None:
        """Move a queued row to a final status (skipped when stale)."""
        self._db.execute(
            "UPDATE investigations SET status=?, reason=?, finished=? WHERE id=? AND status='queued'",
            (status, reason, now.timestamp(), id),
        )

    def list_investigations(self, since: datetime, status: str | None = None) -> list[Investigation]:
        sql = f"SELECT {_INV_COLS} FROM investigations WHERE requested>=?"
        args: list = [since.timestamp()]
        if status is not None:
            sql += " AND status=?"
            args.append(status)
        return [_investigation(r) for r in self._db.execute(sql + " ORDER BY id", args)]

    def cluster_investigation_payload(self, cluster_id: str) -> dict | None:
        """The payload of the newest queued investigation of a cluster: its template, count, and kept samples."""
        row = self._db.execute(
            "SELECT payload FROM investigations WHERE kind='cluster' AND signature=? ORDER BY id DESC LIMIT 1",
            (cluster_id,),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def has_retry(self, id: int) -> bool:
        """Whether a retry row already points at this one (requeueing is once, whoever sees the death)."""
        return self._db.execute("SELECT 1 FROM investigations WHERE retry_of=? LIMIT 1", (id,)).fetchone() is not None

    def get_investigation(self, id: int) -> Investigation | None:
        row = self._db.execute(f"SELECT {_INV_COLS} FROM investigations WHERE id=?", (id,)).fetchone()
        return _investigation(row) if row else None

    def finished_since(self, since: datetime) -> list[Investigation]:
        """Rows that reached a final status (done, failed, skipped) since a time, oldest first."""
        rows = self._db.execute(
            f"SELECT {_INV_COLS} FROM investigations WHERE status NOT IN ('queued','running') AND finished>=? "
            "ORDER BY id", (since.timestamp(),),
        )
        return [_investigation(r) for r in rows]

    def prune_investigations(self, before: datetime) -> None:
        self._db.execute("DELETE FROM investigations WHERE requested<?", (before.timestamp(),))

    # cluster history: one row per cluster per digest day, with the model's verdict when there was one
    def add_cluster_history(self, day: str, rows: list[tuple[str, str, str, int, str | None, str | None, bool | None]]) -> None:
        """rows: (cluster_id, source, template, count, category, severity, suspicious)."""
        self._many(
            "INSERT INTO cluster_history (cluster_id, day, source, template, count, category, severity, suspicious) "
            "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(cluster_id, day) DO UPDATE SET count=count+excluded.count, "
            "category=excluded.category, severity=excluded.severity, suspicious=excluded.suspicious",
            [(cid, day, src, tpl, n, cat, sev, None if sus is None else int(sus)) for cid, src, tpl, n, cat, sev, sus in rows],
        )

    def cluster_known(self, cluster_id: str) -> tuple[str, str] | None:
        row = self._db.execute(
            "SELECT source, template FROM cluster_history WHERE cluster_id=? ORDER BY day DESC LIMIT 1", (cluster_id,)
        ).fetchone()
        return (row[0], row[1]) if row else None

    def cluster_history(self, cluster_id: str, digests: int) -> list[HistoryRow]:
        rows = self._db.execute(
            "SELECT day, count, category, severity, suspicious FROM cluster_history WHERE cluster_id=? "
            "ORDER BY day DESC LIMIT ?",
            (cluster_id, digests),
        )
        return [HistoryRow(d, n, c, s, None if sus is None else bool(sus)) for d, n, c, s, sus in rows]

    def prune_cluster_history(self, before_day: str) -> None:
        self._db.execute("DELETE FROM cluster_history WHERE day<?", (before_day,))

    # token usage, one row per model call
    def add_usage(
        self, now: datetime, purpose: str, model: str, usage: dict, audit: str, *, cost_usd: float = 0.0,
    ) -> None:
        def n(key: str) -> int:
            return token_count(usage, key)

        self._db.execute(
            "INSERT INTO usage (ts, purpose, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, audit, cost_usd) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (now.timestamp(), purpose, model, n("input_tokens"), n("output_tokens"),
             n("cache_read_input_tokens"), n("cache_creation_input_tokens"), audit, float(cost_usd)),
        )

    def spend_usd(self, purpose: str, since: datetime) -> float:
        """Estimated dollars spent on a purpose since a time."""
        return float(self._db.execute(
            "SELECT COALESCE(SUM(cost_usd), 0) FROM usage WHERE purpose=? AND ts>=?", (purpose, since.timestamp()),
        ).fetchone()[0])

    def usage_totals(self, purpose: str, since: datetime) -> tuple[int, int]:
        """(input tokens including cache reads and writes, output tokens) since a time."""
        row = self._db.execute(
            "SELECT COALESCE(SUM(input_tokens + cache_read_tokens + cache_write_tokens), 0), "
            "COALESCE(SUM(output_tokens), 0) FROM usage WHERE purpose=? AND ts>=?",
            (purpose, since.timestamp()),
        ).fetchone()
        return row[0], row[1]

    def usage_summary(self, since: datetime) -> dict[str, tuple[int, int, int]]:
        """purpose -> (model calls, input tokens including cache, output tokens) since a time."""
        rows = self._db.execute(
            "SELECT purpose, COUNT(*), SUM(input_tokens + cache_read_tokens + cache_write_tokens), SUM(output_tokens) "
            "FROM usage WHERE ts>=? GROUP BY purpose ORDER BY purpose",
            (since.timestamp(),),
        )
        return {p: (calls, tin, tout) for p, calls, tin, tout in rows}

    def prune_usage(self, before: datetime) -> None:
        self._db.execute("DELETE FROM usage WHERE ts<?", (before.timestamp(),))
