from logwatch.config import Config, LLMConfig, LogFile, NotifyConfig, Source
from logwatch.unwatched import NewLog, NewService, find_unwatched, guess_format
from openrc_box import box


def config(*sources, not_watched=()):
    return Config(
        sources=tuple(sources), state_dir="/s", report_dir="/r", rules_path="/x",
        llm=LLMConfig(True, "http://x", "m", "K"), notify=NotifyConfig("http://x", "T", "svc"), not_watched=tuple(not_watched),
    )


def src(name, *paths, service=True):
    return Source(name, name if service else None, None, tuple(LogFile(p, "plain") for p in paths), None)


def gunicorn(log):
    return (["/usr/bin/gunicorn", "--access-logfile", log, "app:app"], None)


def test_new_running_service_is_reported_with_its_logs(tmp_path):
    run, initd = box(tmp_path, {"woodshed": gunicorn("/var/log/woodshed.log"), "matinee": gunicorn("/var/log/matinee.log")})
    u = find_unwatched(config(src("matinee", "/var/log/matinee.log")), run, initd)
    assert u.services == (NewService("woodshed", (LogFile("/var/log/woodshed.log", "combined"),)),)
    assert u.logs == ()
    assert u.keys() == ["service:woodshed"] and bool(u)


def test_everything_declared_means_nothing_to_report(tmp_path):
    run, initd = box(tmp_path, {"matinee": gunicorn("/var/log/matinee.log"), "sshd": (["/usr/sbin/sshd"], None)})
    u = find_unwatched(config(src("matinee", "/var/log/matinee.log")), run, initd)
    assert not u and u.keys() == []


def test_service_declared_under_another_source_name_counts(tmp_path):
    run, initd = box(tmp_path, {"festival-planner-web": gunicorn("/var/log/fp.log")})
    s = Source("festival", "festival-planner-web", None, (LogFile("/var/log/fp.log", "combined"),), None)
    assert not find_unwatched(config(s), run, initd)


def test_new_log_for_a_declared_service(tmp_path):
    script = 'output_log="/var/log/${RC_SVCNAME}.log"\nerror_log="/var/log/${RC_SVCNAME}.err"\n'
    run, initd = box(tmp_path, {"stubs": (["/opt/stubs/bin/python"], script)})
    u = find_unwatched(config(src("stubs", "/var/log/stubs.log")), run, initd)
    assert u.services == ()
    assert u.logs == (NewLog("stubs", "/var/log/stubs.err", "plain"),)


def test_new_file_next_to_a_declared_log(tmp_path):
    app = tmp_path / "log" / "tracker"
    app.mkdir(parents=True)
    for name in ("app.log", "access.log", "app.log.1", "old.log.gz"):
        (app / name).write_text("")
    run, initd = box(tmp_path, {})
    u = find_unwatched(config(src("tracker", str(app / "app.log"))), run, initd)
    assert u.logs == (NewLog("tracker", str(app / "access.log"), "combined"),)


def test_a_link_next_to_a_declared_log_is_not_offered(tmp_path):
    app, moved = tmp_path / "app", tmp_path / "moved"
    moved.mkdir()
    (moved / "app.log").write_text("")
    (moved / "access.log").write_text("")
    (moved / "link.log").symlink_to(moved / "access.log")
    app.symlink_to(moved)  # the directory itself may be one: the config declares it
    run, initd = box(tmp_path, {})
    u = find_unwatched(config(src("tracker", str(app / "app.log"))), run, initd)
    assert u.logs == (NewLog("tracker", str(app / "access.log"), "combined"),)


def test_var_log_itself_and_own_logs_are_not_listed(tmp_path):
    run, initd = box(tmp_path, {})
    cfg = config(src("matinee", "/var/log/matinee.log"), src("logwatch", "/var/log/logwatch/error.log", service=False))
    assert not find_unwatched(cfg, run, initd)


def test_not_watched_hides_services_and_paths(tmp_path):
    script = 'output_log="/var/log/${RC_SVCNAME}.log"\nerror_log="/var/log/${RC_SVCNAME}.err"\n'
    run, initd = box(tmp_path, {"ha-deploy": (["/bin/x"], None), "stubs": (["/bin/y"], script)})
    cfg = config(src("stubs", "/var/log/stubs.log"), not_watched=["ha-deploy", "/var/log/stubs.err"])
    assert not find_unwatched(cfg, run, initd)


def test_no_openrc_means_nothing_found(tmp_path):
    assert not find_unwatched(config(src("a", "/var/log/a.log")), tmp_path / "missing", tmp_path / "missing")


def test_guess_format():
    assert guess_format("/var/log/app/access.log") == "combined"
    assert guess_format("/var/log/app/app.log") == "plain"


def test_paths_with_control_characters_are_dropped(tmp_path):
    run, initd = box(tmp_path, {"app": (["/bin/app", "--log-file", "/var/log/a\x1b[2Jb.log"], None)})
    assert find_unwatched(config(), run, initd).services == (NewService("app", ()),)
