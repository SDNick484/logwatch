"""SQLite-backed state: file cursors, alerts, events, findings, outbox, investigations, usage."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .events import Event, Finding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cursors (path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (key TEXT PRIMARY KEY, severity TEXT NOT NULL, title TEXT NOT NULL,
    message TEXT NOT NULL, opened REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, source TEXT NOT NULL, kind TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS events_idx ON events (source, kind, ts);
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, ts REAL NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL,
    message TEXT NOT NULL, severity TEXT NOT NULL);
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
    cache_read_tokens INTEGER NOT NULL, cache_write_tokens INTEGER NOT NULL, audit TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS usage_idx ON usage (purpose, ts);
CREATE TABLE IF NOT EXISTS alert_log (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
    source TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
    message TEXT NOT NULL, opened REAL NOT NULL, cleared REAL);
CREATE INDEX IF NOT EXISTS alert_log_key ON alert_log (key, cleared);
CREATE INDEX IF NOT EXISTS alert_log_opened ON alert_log (opened);
"""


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
    status: str  # pending, done, skipped:<why>, or no_note:<why>
    note: dict | None = None
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class HistoryRow:
    day: str
    count: int
    category: str | None
    severity: str | None
    suspicious: bool | None


_INV_COLS = "id, signature, kind, source, title, payload, requested, status, note, input_tokens, output_tokens"


def _investigation(row: tuple) -> Investigation:
    id_, sig, kind, source, title, payload, requested, status, note, tin, tout = row
    return Investigation(
        id_, sig, kind, source, title, json.loads(payload), datetime.fromtimestamp(requested, timezone.utc),
        status, json.loads(note) if note else None, tin, tout,
    )


class State:
    def __init__(self, db_path: Path, busy_timeout_s: float = 5.0):
        """busy_timeout_s: how long a statement waits for the other process's write lock.

        The service and a hand-run `logwatch investigate` share the file; the CLI asks for more.
        """
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), isolation_level=None, timeout=busy_timeout_s)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)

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
        self._db.execute(
            "INSERT INTO alert_log (kind, source, key, severity, title, message, opened) VALUES (?,?,?,?,?,?,?)",
            (kind, source, key, severity, title, message, now.timestamp()),
        )
        return True

    def clear_alert(self, key: str, now: datetime) -> bool:
        cleared = self._db.execute("DELETE FROM alerts WHERE key=?", (key,)).rowcount == 1
        if cleared:
            self._db.execute("UPDATE alert_log SET cleared=? WHERE key=? AND cleared IS NULL", (now.timestamp(), key))
        return cleared

    def log_alert(self, kind: str, source: str, key: str, severity: str, title: str, message: str,
                  now: datetime) -> int:
        """Record a point event (opened == cleared == now) and return its id."""
        ts = now.timestamp()
        cur = self._db.execute(
            "INSERT INTO alert_log (kind, source, key, severity, title, message, opened, cleared) "
            "VALUES (?,?,?,?,?,?,?,?)", (kind, source, key, severity, title, message, ts, ts),
        )
        return int(cur.lastrowid)

    def alert_id(self, key: str) -> int | None:
        row = self._db.execute(
            "SELECT id FROM alert_log WHERE key=? AND cleared IS NULL ORDER BY id DESC LIMIT 1", (key,)
        ).fetchone()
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
    def outbox_put(self, title: str, message: str, severity: str) -> int:
        return self._db.execute(
            "INSERT INTO outbox (title, message, severity) VALUES (?,?,?)", (title, message, severity)
        ).lastrowid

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

    # investigations: one row per request; a signature is requested at most once per cool-down
    def request_investigation(
        self, signature: str, kind: str, source: str, title: str, payload: dict, now: datetime,
        cooldown_s: int, status: str = "pending",
    ) -> int | None:
        """Insert a request unless the signature has a row younger than the cool-down, whatever its status."""
        recent = self._db.execute(
            "SELECT 1 FROM investigations WHERE signature=? AND requested>?",
            (signature, now.timestamp() - cooldown_s),
        ).fetchone()
        if recent:
            return None
        finished = None if status == "pending" else now.timestamp()
        return self._db.execute(
            "INSERT INTO investigations (signature, kind, source, title, payload, requested, finished, status) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (signature, kind, source, title, json.dumps(payload), now.timestamp(), finished, status),
        ).lastrowid

    def add_manual_investigation(self, signature: str, source: str, title: str, payload: dict, now: datetime) -> int:
        """Insert a request the owner made by hand. The cool-down does not apply; the caps still do.

        Kind manual is never picked up by the service loop (it asks for tier1, finding, or cluster).
        """
        return self._db.execute(
            "INSERT INTO investigations (signature, kind, source, title, payload, requested, status) "
            "VALUES (?,?,?,?,?,?,?)",
            (signature, "manual", source, title, json.dumps(payload), now.timestamp(), "pending"),
        ).lastrowid

    def cluster_investigation_payload(self, cluster_id: str) -> dict | None:
        """The payload of the newest queued investigation of a cluster: its template, count, and kept samples."""
        row = self._db.execute(
            "SELECT payload FROM investigations WHERE kind='cluster' AND signature=? ORDER BY id DESC LIMIT 1",
            (cluster_id,),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def pending_investigations(self, kinds: tuple[str, ...]) -> list[Investigation]:
        marks = ",".join("?" * len(kinds))
        rows = self._db.execute(
            f"SELECT {_INV_COLS} FROM investigations WHERE status='pending' AND kind IN ({marks}) ORDER BY id", kinds
        )
        return [_investigation(r) for r in rows]

    def get_investigation(self, id: int) -> Investigation | None:
        row = self._db.execute(f"SELECT {_INV_COLS} FROM investigations WHERE id=?", (id,)).fetchone()
        return _investigation(row) if row else None

    def start_investigation(self, id: int, now: datetime) -> None:
        self._db.execute("UPDATE investigations SET started=? WHERE id=?", (now.timestamp(), id))

    def finish_investigation(
        self, id: int, status: str, now: datetime, note: dict | None = None, input_tokens: int = 0, output_tokens: int = 0
    ) -> None:
        self._db.execute(
            "UPDATE investigations SET status=?, finished=?, note=?, input_tokens=?, output_tokens=? WHERE id=?",
            (status, now.timestamp(), json.dumps(note) if note is not None else None, input_tokens, output_tokens, id),
        )

    def investigations_started(self, since: datetime) -> int:
        return self._db.execute(
            "SELECT COUNT(*) FROM investigations WHERE started>=?", (since.timestamp(),)
        ).fetchone()[0]

    def investigations_finished(self, since: datetime) -> list[Investigation]:
        rows = self._db.execute(
            f"SELECT {_INV_COLS} FROM investigations WHERE status!='pending' AND finished>=? ORDER BY id",
            (since.timestamp(),),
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
    def add_usage(self, now: datetime, purpose: str, model: str, usage: dict, audit: str) -> None:
        def n(key: str) -> int:
            v = usage.get(key) if isinstance(usage, dict) else None
            return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0

        self._db.execute(
            "INSERT INTO usage (ts, purpose, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, audit) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (now.timestamp(), purpose, model, n("input_tokens"), n("output_tokens"),
             n("cache_read_input_tokens"), n("cache_creation_input_tokens"), audit),
        )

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
