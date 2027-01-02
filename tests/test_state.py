from datetime import datetime, timedelta, timezone

from logwatch.events import Finding
from logwatch.state import Cursor, State

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _state(tmp_path):
    return State(tmp_path / "s.db")


def test_cursor_roundtrip(tmp_path):
    s = _state(tmp_path)
    assert s.get_cursor("/var/log/a.log") is None
    s.set_cursor("/var/log/a.log", Cursor(inode=7, offset=42))
    assert s.get_cursor("/var/log/a.log") == Cursor(7, 42)
    s.set_cursor("/var/log/a.log", Cursor(8, 0))
    assert s.get_cursor("/var/log/a.log") == Cursor(8, 0)


def test_alert_dedupe(tmp_path):
    s = _state(tmp_path)
    assert s.open_alert("svc:a:down", "high", "t", "m", NOW) is True
    assert s.open_alert("svc:a:down", "high", "t", "m", NOW) is False
    assert s.open_alert("svc:b:down", "high", "t", "m", NOW) is True


def test_alert_clear_then_reopen(tmp_path):
    s = _state(tmp_path)
    s.open_alert("k", "high", "t", "m", NOW)
    assert s.clear_alert("k", NOW) is True
    assert s.clear_alert("k", NOW) is False
    assert s.open_alert("k", "high", "t", "m", NOW) is True


def test_open_alerts_listing(tmp_path):
    s = _state(tmp_path)
    s.open_alert("a", "low", "t", "m", NOW)
    s.open_alert("b", "high", "t", "m", NOW)
    s.clear_alert("a", NOW)
    assert s.open_alerts() == [("b", "high")]


def test_count_events_window(tmp_path):
    s = _state(tmp_path)
    s.record_event("app", "down", NOW - timedelta(minutes=30))
    s.record_event("app", "down", NOW - timedelta(minutes=5))
    s.record_event("app", "down", NOW - timedelta(minutes=1))
    s.record_event("other", "down", NOW)
    s.record_event("app", "respawn", NOW)
    assert s.count_events("app", "down", NOW - timedelta(minutes=10)) == 2


def test_findings_roundtrip_and_window(tmp_path):
    s = _state(tmp_path)
    f = Finding("path-scanning", "medium", "app", "203.0.113.9", 300, "scan", ("a", "b"))
    s.add_findings([f], NOW - timedelta(days=2))
    s.add_findings([f], NOW)
    assert s.findings_since(NOW - timedelta(hours=1)) == [f]


def test_outbox_order_and_done(tmp_path):
    s = _state(tmp_path)
    a = s.outbox_put("t1", "m1", "high")
    b = s.outbox_put("t2", "m2", "low")
    assert s.outbox_pending() == [(a, "t1", "m1", "high"), (b, "t2", "m2", "low")]
    s.outbox_done(a)
    assert s.outbox_pending() == [(b, "t2", "m2", "low")]


def test_kv(tmp_path):
    s = _state(tmp_path)
    assert s.get_kv("pid:app") is None
    s.set_kv("pid:app", "123")
    s.set_kv("pid:app", "456")
    assert s.get_kv("pid:app") == "456"


def test_reopen_db_persists(tmp_path):
    s = _state(tmp_path)
    s.set_cursor("/x", Cursor(1, 2))
    s.open_alert("k", "high", "t", "m", NOW)
    s.close()
    s2 = _state(tmp_path)
    assert s2.get_cursor("/x") == Cursor(1, 2)
    assert s2.open_alert("k", "high", "t", "m", NOW) is False


def test_bulk_remainder_insert_is_one_transaction(tmp_path):
    import time

    from logwatch.events import Event

    s = _state(tmp_path)
    events = [Event("app", "f", None, f"line {i}", {"path": "/x"}) for i in range(20_000)]
    start = time.perf_counter()
    s.add_remainder(events)
    took = time.perf_counter() - start
    back = s.take_remainder()
    assert len(back) == 20_000 and back[0].text == "line 0" and back[0].fields == {"path": "/x"}
    assert s.take_remainder() == []
    assert took < 2.0, f"bulk insert took {took:.1f}s"


# -- investigations, cluster history, usage --------------------------------------------

OLD_SCHEMA = """
CREATE TABLE cursors (path TEXT PRIMARY KEY, inode INTEGER NOT NULL, offset INTEGER NOT NULL);
CREATE TABLE alerts (key TEXT PRIMARY KEY, severity TEXT NOT NULL, title TEXT NOT NULL, message TEXT NOT NULL, opened REAL NOT NULL);
CREATE TABLE events (id INTEGER PRIMARY KEY, source TEXT NOT NULL, kind TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE findings (id INTEGER PRIMARY KEY, ts REAL NOT NULL, body TEXT NOT NULL);
CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, message TEXT NOT NULL, severity TEXT NOT NULL);
CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE remainder (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
INSERT INTO cursors VALUES ('/var/log/a.log', 7, 42);
INSERT INTO alerts VALUES ('svc:app:down', 'high', 't', 'm', 1.0);
INSERT INTO outbox (title, message, severity) VALUES ('queued', 'm', 'high');
INSERT INTO kv VALUES ('digest:last', '2026-01-01T07:00:00+00:00');
"""


def test_new_tables_are_added_to_an_existing_database(tmp_path):
    import sqlite3

    db = sqlite3.connect(tmp_path / "s.db")
    db.executescript(OLD_SCHEMA)
    db.close()
    s = _state(tmp_path)
    assert s.get_cursor("/var/log/a.log") == Cursor(7, 42)
    assert s.open_alerts() == [("svc:app:down", "high")]
    assert [t for _, t, _, _ in s.outbox_pending()] == ["queued"]
    assert s.get_kv("digest:last") == "2026-01-01T07:00:00+00:00"
    tables = {r[0] for r in s._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"investigations", "cluster_history", "usage"} <= tables


def test_investigation_lifecycle(tmp_path):
    s = _state(tmp_path)
    a = s.add_investigation("tier1:app", "tier1", "app", "Service down: app", {"alert": "x"}, NOW, status="queued")
    assert [i.id for i in s.queued()] == [a]
    assert s.claim(a, "tok", "service", NOW + timedelta(minutes=3), NOW)
    assert s.started_since(NOW - timedelta(hours=1)) == 1
    assert s.finish(a, "tok", status="done", reason="", outcome="complete", now=NOW, verdict={"cause": "c"},
                    input_tokens=10, output_tokens=2)
    (row,) = s.finished_since(NOW - timedelta(hours=1))
    assert (row.status, row.verdict, row.input_tokens, row.payload, row.requested) == ("done", {"cause": "c"}, 10, {"alert": "x"}, NOW)
    assert s.finished_since(NOW + timedelta(seconds=1)) == []
    s.prune_investigations(NOW + timedelta(days=1))
    assert s.get_investigation(a) is None


def test_skipped_request_is_finished_at_once(tmp_path):
    s = _state(tmp_path)
    s.add_investigation("c12345678", "cluster", "app", "t", {}, NOW, status="skipped", reason="suspicious")
    assert s.queued() == []
    assert [(i.status, i.reason) for i in s.finished_since(NOW)] == [("skipped", "suspicious")]


def test_cluster_history_and_pruning(tmp_path):
    s = _state(tmp_path)
    s.add_cluster_history("2025-11-01", [("c00000001", "app", "old <*>", 1, None, None, None)])
    s.add_cluster_history("2025-12-31", [("c00000001", "app", "old <*>", 4, "app_error", "high", False)])
    s.add_cluster_history("2025-12-31", [("c00000001", "app", "old <*>", 2, "app_error", "high", True)])
    assert s.cluster_known("c00000001") == ("app", "old <*>") and s.cluster_known("c00000002") is None
    rows = s.cluster_history("c00000001", 30)
    assert [(r.day, r.count, r.suspicious) for r in rows] == [("2025-12-31", 6, True), ("2025-11-01", 1, None)]
    assert len(s.cluster_history("c00000001", 1)) == 1
    s.prune_cluster_history("2025-12-01")
    assert [r.day for r in s.cluster_history("c00000001", 30)] == ["2025-12-31"]


def test_usage_rows_sums_and_pruning(tmp_path):
    s = _state(tmp_path)
    s.add_usage(NOW, "classify", "m", {"input_tokens": 100, "output_tokens": 10}, "1.json")
    s.add_usage(NOW, "investigate", "m", {"input_tokens": 100, "output_tokens": 10, "cache_read_input_tokens": 50,
                                         "cache_creation_input_tokens": 5}, "investigations/2.json")
    s.add_usage(NOW - timedelta(days=100), "investigate", "m", {"input_tokens": 9, "output_tokens": "bad"}, "x")
    assert s.usage_totals("investigate", NOW - timedelta(hours=1)) == (155, 10)
    assert s.usage_summary(NOW - timedelta(hours=1)) == {"classify": (1, 100, 10), "investigate": (1, 155, 10)}
    s.prune_usage(NOW - timedelta(days=90))
    assert s.usage_totals("investigate", NOW - timedelta(days=365)) == (155, 10)


def test_open_alert_logs_once_and_clear_closes(tmp_path):
    s = _state(tmp_path)
    assert s.alert_id("svc:a:down") is None
    s.open_alert("svc:a:down", "high", "t", "m", NOW)
    s.open_alert("svc:a:down", "high", "t", "m", NOW)
    first = s.alert_id("svc:a:down")
    assert first is not None
    assert len(s.recent_alerts(NOW - timedelta(hours=1))) == 1
    later = NOW + timedelta(minutes=5)
    s.clear_alert("svc:a:down", later)
    rec = s.get_alert(first)
    assert rec.cleared == later and rec.kind == "service_down" and rec.source == "a"
    assert s.alert_id("svc:a:down") is None
    s.open_alert("svc:a:down", "high", "t", "m", later)
    second = s.alert_id("svc:a:down")
    assert second is not None and second != first
    assert len(s.recent_alerts(NOW - timedelta(hours=1))) == 2


def test_alert_kind_mapping():
    from logwatch.state import alert_kind
    assert alert_kind("svc:n:down") == ("service_down", "n")
    assert alert_kind("svc:n:loop") == ("restart_loop", "n")
    assert alert_kind("ctr:n:down") == ("container_down", "n")
    assert alert_kind("svc:n:unknown") == ("service_unknown", "n")
    assert alert_kind("src:n:quiet") == ("log_quiet", "n")
    assert alert_kind("src:/var/log/a.log:unreadable") == ("log_unreadable", "")
    assert alert_kind("whatever") == ("other", "")


def test_log_alert_point_event(tmp_path):
    s = _state(tmp_path)
    i = s.log_alert("oom_kill", "app", "oom:app", "high", "OOM kill: app", "msg", NOW)
    rec = s.get_alert(i)
    assert rec.opened == rec.cleared == NOW
    assert (rec.kind, rec.source, rec.key, rec.severity, rec.title, rec.message) == (
        "oom_kill", "app", "oom:app", "high", "OOM kill: app", "msg")
    assert s.get_alert(9999) is None
    assert s.alert_id("oom:app") is None


def test_recent_alerts_window_and_prune(tmp_path):
    s = _state(tmp_path)
    old = s.log_alert("finding", "x", "k1", "high", "t", "m", NOW - timedelta(days=40))
    new = s.log_alert("finding", "x", "k2", "high", "t", "m", NOW)
    assert [r.id for r in s.recent_alerts(NOW - timedelta(days=1))] == [new]
    assert [r.id for r in s.recent_alerts(NOW - timedelta(days=50))] == [old, new]
    s.prune_alert_log(NOW - timedelta(days=30))
    assert s.get_alert(old) is None and s.get_alert(new) is not None


# -- investigation queue -----------------------------------------------------------------

_V1_TABLE = """CREATE TABLE investigations (id INTEGER PRIMARY KEY AUTOINCREMENT, signature TEXT NOT NULL,
    kind TEXT NOT NULL, source TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL, requested REAL NOT NULL,
    started REAL, finished REAL, status TEXT NOT NULL, note TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0)"""


def _queue(tmp_path, n=2):
    s = _state(tmp_path)
    ids = [s.add_investigation(f"sig{i}", "cluster", f"app{i}", "t", {}, NOW, status="queued") for i in range(n)]
    return s, ids


def test_migrates_v1_rows(tmp_path):
    import sqlite3

    path = tmp_path / "s.db"
    db = sqlite3.connect(path)
    db.execute(_V1_TABLE)
    for i, st in enumerate(["pending", "done", "skipped:budget", "no_note:max_turns"]):
        db.execute("INSERT INTO investigations (signature, kind, source, title, payload, requested, status, note) "
                   "VALUES (?,?,?,?,?,?,?,?)", (f"s{i}", "tier1", "app", "t", "{}", NOW.timestamp(), st,
                                                 '{"cause": "c"}' if st == "done" else None))
    db.commit()
    db.close()

    def view(s):
        return [(r.status, r.reason, r.outcome) for r in s.list_investigations(NOW - timedelta(days=1))]

    expected = [("queued", "", ""), ("done", "", "complete"), ("skipped", "budget", ""), ("failed", "max_turns", "")]
    s = State(path)
    assert view(s) == expected
    assert s.get_investigation(3).status == "skipped"
    assert s.get_investigation(3).note is None and s.get_investigation(2).note == {"cause": "c"}
    s.close()
    s = State(path)
    assert view(s) == expected
    s.close()


def test_migration_runs_once(tmp_path):
    s = _state(tmp_path)
    a = s.add_investigation("sig", "cluster", "app", "t", {}, NOW, status="done")  # new-schema row, outcome ''
    s.close()
    s = _state(tmp_path)
    assert s.get_investigation(a).outcome == ""
    assert s._db.execute("PRAGMA user_version").fetchone()[0] == 5
    s.close()


def _open_v1(path, barrier):
    barrier.wait(10)
    State(path).close()


def test_concurrent_open_of_v1_database(tmp_path):
    import multiprocessing as mp
    import sqlite3

    for trial in range(8):
        path = tmp_path / f"v1-{trial}.db"
        db = sqlite3.connect(path)
        db.execute(_V1_TABLE)
        db.execute("INSERT INTO investigations (signature, kind, source, title, payload, requested, status) "
                   "VALUES ('s','tier1','app','t','{}',0,'pending')")
        db.commit()
        db.close()
        ctx = mp.get_context("spawn")
        barrier = ctx.Barrier(4)
        procs = [ctx.Process(target=_open_v1, args=(path, barrier)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(60)
        assert [p.exitcode for p in procs] == [0, 0, 0, 0]
        s = State(path)
        assert [r.status for r in s.list_investigations(NOW - timedelta(days=99999))] == ["queued"]
        s.close()


def test_queue_lifecycle(tmp_path):
    s = _state(tmp_path)
    a = s.add_investigation("sig", "cluster", "app", "t", {"k": 1}, NOW, status="queued", alert_id=7, retry_of=3)
    b = s.add_investigation("sig2", "cluster", "app2", "t", {}, NOW + timedelta(seconds=1), status="skipped",
                            reason="budget")
    assert [i.id for i in s.queued()] == [a] and s.running() == []
    assert (s.queued()[0].alert_id, s.queued()[0].retry_of, s.queued()[0].payload) == (7, 3, {"k": 1})
    dl = NOW + timedelta(seconds=180)
    assert s.claim(a, "tok", "w1", dl, NOW)
    (r,) = s.running()
    assert (r.id, r.status, r.run_token, r.owner, r.deadline, r.pid) == (a, "running", "tok", "w1", dl, None)
    s.set_pid(a, "other", 1)
    s.set_pid(a, "tok", 4242)
    assert s.running()[0].pid == 4242
    assert s.started_since(NOW - timedelta(hours=1)) == 1
    assert s.finish(a, "tok", status="done", reason="", outcome="complete", now=NOW, verdict={"cause": "x"},
                    report_path="r.md", transcript_path="t.json", input_tokens=5, output_tokens=2, cost_usd=0.01)
    row = s.get_investigation(a)
    assert (row.status, row.outcome, row.verdict, row.report_path, row.transcript_path, row.input_tokens,
            row.cost_usd) == ("done", "complete", {"cause": "x"}, "r.md", "t.json", 5, 0.01)
    c = s.add_investigation("sig3", "cluster", "app3", "t", {}, NOW, status="queued")
    s.set_status(c, "skipped", "stale", NOW)
    assert [(i.id, i.reason) for i in s.list_investigations(NOW - timedelta(days=1), "skipped")] == [(b, "budget"), (c, "stale")]
    s.set_status(a, "skipped", "stale", NOW)  # not queued: unchanged
    assert s.get_investigation(a).status == "done"


def test_claim_is_exclusive(tmp_path):
    s, (a, b) = _queue(tmp_path)
    dl = NOW + timedelta(minutes=3)
    assert s.claim(a, "ta", "w", dl, NOW) is True
    assert s.claim(b, "tb", "w", dl, NOW) is False
    assert s.claim(a, "tx", "w", dl, NOW) is False
    assert s.finish(a, "ta", status="done", reason="", outcome="complete", now=NOW)
    assert s.claim(b, "tb", "w", dl, NOW) is True


def test_claim_across_connections(tmp_path):
    s1, (a, b) = _queue(tmp_path)
    s2 = _state(tmp_path)
    dl = NOW + timedelta(minutes=3)
    results = [s1.claim(a, "t1", "w", dl, NOW), s2.claim(b, "t2", "w", dl, NOW)]
    assert results.count(True) == 1
    assert len(s1.running()) == 1 and len(s2.running()) == 1


def test_finish_fenced_by_token(tmp_path):
    s, (a, _) = _queue(tmp_path)
    s.claim(a, "right", "w", NOW + timedelta(minutes=3), NOW)
    assert s.finish(a, "wrong", status="done", reason="", outcome="complete", now=NOW) is False
    assert s.get_investigation(a).status == "running"
    assert s.finish(a, "right", status="done", reason="", outcome="complete", now=NOW) is True
    assert s.finish(a, "right", status="failed", reason="again", outcome="", now=NOW) is False


def test_finish_after_fail_is_rejected(tmp_path):
    s, (a, _) = _queue(tmp_path)
    s.claim(a, "old", "w", NOW + timedelta(minutes=3), NOW)
    s.fail(a, "interrupted", NOW)
    assert s.finish(a, "old", status="done", reason="", outcome="complete", now=NOW) is False
    row = s.get_investigation(a)
    assert (row.status, row.reason) == ("failed", "interrupted")


def test_active_for_source_and_ran_for_signature(tmp_path):
    s = _state(tmp_path)
    since = NOW - timedelta(hours=1)
    assert s.active_for_source("app", since) is None and not s.ran_for_signature("sig", since)
    old = s.add_investigation("sig", "cluster", "app", "t", {}, NOW - timedelta(hours=5), status="done")
    sk = s.add_investigation("sig", "cluster", "app", "t", {}, NOW, status="skipped", reason="budget")
    assert s.active_for_source("app", since) is None  # skipped does not count, old is out of the window
    assert s.ran_for_signature("sig", NOW - timedelta(hours=6)) and not s.ran_for_signature("sig", since)
    q = s.add_investigation("sig", "cluster", "app", "t", {}, NOW, status="queued")
    assert s.active_for_source("app", since).id == q
    assert not s.ran_for_signature("sig", since)  # queued has not run
    s.claim(q, "t", "w", NOW + timedelta(minutes=3), NOW)
    assert s.ran_for_signature("sig", since)
    assert s.active_for_source("other", since) is None
    assert s.active_for_source("app", since).status == "running"
    assert old != sk


# -- outbox tap target (schema 4) -------------------------------------------------------

def test_outbox_url_round_trip(tmp_path):
    s = _state(tmp_path)
    with_url = s.outbox_put("t", "m", "low", "/v")
    without = s.outbox_put("t2", "m", "low")
    assert s.outbox_url(with_url) == "/v"
    assert s.outbox_url(without) is None
    assert s.outbox_pending() == [(with_url, "t", "m", "low"), (without, "t2", "m", "low")]


def test_schema_3_outbox_migrates(tmp_path):
    import sqlite3

    path = tmp_path / "s.db"
    State(path).close()
    db = sqlite3.connect(path)
    db.execute("DROP TABLE outbox")  # the outbox as schema 3 created it
    db.execute("CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, "
               "message TEXT NOT NULL, severity TEXT NOT NULL)")
    db.execute("INSERT INTO outbox (title, message, severity) VALUES ('old', 'm', 'high')")
    db.execute("PRAGMA user_version=3")
    db.commit()
    db.close()

    s = State(path)
    assert s._db.execute("PRAGMA user_version").fetchone()[0] == 5
    [(id_, title, _, severity)] = s.outbox_pending()
    assert (title, severity) == ("old", "high") and s.outbox_url(id_) is None
    assert s.outbox_url(s.outbox_put("new", "m", "low", "/v")) == "/v"
    s.close()


# -- approvals (schema 5) ------------------------------------------------------------------


def test_schema_4_migrates_to_actions_and_approvals(tmp_path):
    import sqlite3

    path = tmp_path / "s.db"
    State(path).close()
    db = sqlite3.connect(path)
    db.executescript("DROP TABLE approvals; DROP TABLE outbox; CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "title TEXT NOT NULL, message TEXT NOT NULL, severity TEXT NOT NULL, url TEXT);"
                     "INSERT INTO outbox (title, message, severity, url) VALUES ('old', 'm', 'high', '/v'); PRAGMA user_version=4;")
    db.close()
    s = State(path)
    [(id_, *_)] = s.outbox_pending()
    assert s.outbox_url(id_) == "/v" and s.outbox_actions(id_) is None
    assert s.outbox_actions(s.outbox_put("t", "m", "low", actions=[{"action": "a"}])) == [{"action": "a"}]
    assert s.has_open_approvals(NOW) is False


def test_an_approval_is_used_once_and_only_while_open(tmp_path):
    s = _state(tmp_path)
    s.add_approval("t1", "service:a", NOW, NOW + timedelta(days=1))
    s.add_approval("t2", "service:a", NOW, NOW + timedelta(days=1))  # announced again: the older notice is void
    assert s.take_approval("t1", "watch", NOW) is None
    assert s.take_approval("t2", "watch", NOW + timedelta(days=1)) is None
    assert s.take_approval("t2", "watch", NOW)[0] == "service:a"
    assert s.take_approval("t2", "ignore", NOW) is None
    assert s.answered_since(NOW) == [("service:a", "no result was recorded")]
    s.finish_approval("t2", "watched")
    assert s.answered_since(NOW) == [("service:a", "watched")] and s.answered_since(NOW + timedelta(seconds=1)) == []
    s.prune_approvals(NOW + timedelta(days=2))
    assert s.answered_since(NOW) == []
