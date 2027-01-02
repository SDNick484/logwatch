import os
import stat
import struct
from pathlib import Path

import pytest
import yaml

from logwatch.cli import main
from logwatch.config import LogFile, load_config
from logwatch.unwatched import NewLog, NewService
from logwatch.update import EditError, Plan, _write_atomically, apply_plan, manual_snippet, run_update
from openrc_box import box

HEAD = """\
# my config
state_dir: /var/lib/logwatch
report_dir: /var/lib/logwatch/reports
rules_path: /etc/logwatch/rules.yaml
llm:
  enabled: false
  base_url: https://api.example.com
  model: m
  api_key_env: K
notify:
  base_url: http://ha.example.com:8123
  token_env: T
  service: phone
"""

SOURCES = """\
sources:
  - name: matinee            # the film app
    service: matinee
    logs:
      - path: /var/log/matinee.log
        format: combined
    quiet_minutes: 60
  # an up/down check only
  - name: roasted
    service: roasted
"""

TAIL = """\

# trailing comment
cloudflare:
  account_id_env: A
  token_env: B
"""

NEW = NewService("woodshed", (LogFile("/var/log/woodshed.log", "combined"),))


def test_new_source_goes_at_the_end_of_sources_and_keeps_comments():
    text = HEAD + SOURCES + TAIL
    new = apply_plan(text, Plan(services=[NEW]))
    assert "# my config" in new and "# the film app" in new and "# trailing comment" in new
    assert new.index("name: woodshed") < new.index("cloudflare:")
    assert '      - path: "/var/log/woodshed.log"\n        format: combined\n' in new
    assert [s["name"] for s in yaml.safe_load(new)["sources"]] == ["matinee", "roasted", "woodshed"]


def test_new_source_with_items_at_column_zero():
    text = HEAD + SOURCES.replace("\n  ", "\n") + TAIL
    new = apply_plan(text, Plan(services=[NewService("vigil", ())]))
    assert "\n- name: vigil\n  service: vigil\n" in new


def test_log_added_to_source_with_logs_lands_before_its_other_keys():
    new = apply_plan(HEAD + SOURCES + TAIL, Plan(logs=[NewLog("matinee", "/var/log/matinee.err", "plain")]))
    matinee = yaml.safe_load(new)["sources"][0]
    assert [l["path"] for l in matinee["logs"]] == ["/var/log/matinee.log", "/var/log/matinee.err"]
    assert matinee["quiet_minutes"] == 60


def test_log_added_to_source_without_logs():
    new = apply_plan(HEAD + SOURCES + TAIL, Plan(logs=[NewLog("roasted", "/var/log/roasted.log", "plain")]))
    roasted = yaml.safe_load(new)["sources"][1]
    assert roasted["logs"] == [{"path": "/var/log/roasted.log", "format": "plain"}]


def test_log_added_to_empty_logs_key():
    text = HEAD + SOURCES.replace("    service: roasted\n", "    service: roasted\n    logs:\n    quiet_minutes: 5\n") + TAIL
    new = apply_plan(text, Plan(logs=[NewLog("roasted", "/var/log/roasted.log", "plain")]))
    roasted = yaml.safe_load(new)["sources"][1]
    assert roasted["logs"] == [{"path": "/var/log/roasted.log", "format": "plain"}] and roasted["quiet_minutes"] == 5


def test_not_watched_is_created_then_appended():
    new = apply_plan(HEAD + SOURCES + TAIL, Plan(ignore=["ha-deploy"]))
    assert yaml.safe_load(new)["not_watched"] == ["ha-deploy"]
    newer = apply_plan(new, Plan(ignore=["/var/log/x.log"]))
    assert yaml.safe_load(newer)["not_watched"] == ["ha-deploy", "/var/log/x.log"]


def test_everything_at_once_still_loads(tmp_path):
    plan = Plan(services=[NEW], logs=[NewLog("roasted", "/var/log/roasted.log", "plain")], ignore=["vigil"])
    p = tmp_path / "c.yaml"
    p.write_text(apply_plan(HEAD + SOURCES + TAIL, plan))
    cfg = load_config(p)
    assert [s.name for s in cfg.sources] == ["matinee", "roasted", "woodshed"] and cfg.not_watched == ("vigil",)


@pytest.mark.parametrize("text", [
    HEAD + "sources: [{name: a, service: a}]\n",
    HEAD + SOURCES + "not_watched: [x]\n",
])
def test_flow_style_is_refused_not_mangled(text):
    with pytest.raises(EditError):
        apply_plan(text, Plan(services=[NEW], ignore=["y"]))


def test_unknown_source_is_refused():
    with pytest.raises(EditError):
        apply_plan(HEAD + SOURCES, Plan(logs=[NewLog("nope", "/var/log/x.log", "plain")]))


def test_manual_snippet_is_valid_yaml_fragments():
    text = manual_snippet(Plan(services=[NEW], logs=[NewLog("matinee", "/var/log/m.err", "plain")], ignore=["x"]))
    assert "name: woodshed" in text and '"/var/log/m.err"' in text and "  - x" in text


# -- the interactive command ----------------------------------------------------------


def setup(tmp_path, services=None):
    run, initd = box(tmp_path, services or {
        "matinee": (["/usr/bin/gunicorn", "--access-logfile", "/var/log/matinee.log"], None),
        "woodshed": (["/usr/bin/gunicorn", "--access-logfile", "/var/log/woodshed.log"], None),
        "vigil": (["/opt/vigil/bin/vigil"], None),
    })
    p = tmp_path / "etc" / "config.yaml"
    p.parent.mkdir()
    p.write_text(HEAD + SOURCES + TAIL)
    p.chmod(0o640)
    return p, run, initd


def answers(*replies):
    it = iter(replies)
    asked = []

    def ask(q):
        asked.append(q)
        try:
            return next(it)
        except StopIteration:
            raise EOFError

    return ask, asked


def go(p, run, initd, ask, **kw):
    said = []
    rc = run_update(p, ask=ask, say=said.append, run_dir=run, initd_dir=initd, **kw)
    return rc, "\n".join(said)


def test_yes_ignore_then_write(tmp_path):
    p, run, initd = setup(tmp_path)
    added = tmp_path / "added"
    ask, asked = answers("y", "i", "y")  # vigil, woodshed, then the write
    rc, out = go(p, run, initd, ask, added_logs=added)
    assert rc == 0, out
    assert [q.split("?")[0] for q in asked] == ["Watch vigil", "Watch woodshed", f"Write these changes to {p}"]
    cfg = load_config(p)
    assert [s.name for s in cfg.sources] == ["matinee", "roasted", "vigil"]
    assert cfg.not_watched == ("woodshed",)
    assert added.read_text() == ""  # vigil has no log file
    assert stat.S_IMODE(p.stat().st_mode) == 0o640
    backups = list(p.parent.glob("config.yaml.bak-*"))
    assert len(backups) == 1 and backups[0].read_text() == HEAD + SOURCES + TAIL
    assert "+  - name: vigil" in out  # the diff was shown


def test_added_logs_file_lists_new_paths(tmp_path):
    p, run, initd = setup(tmp_path)
    added = tmp_path / "added"
    rc, _ = go(p, run, initd, answers("n", "y", "y")[0], added_logs=added)
    assert rc == 0 and added.read_text() == "/var/log/woodshed.log\n"


def test_declining_the_write_changes_nothing(tmp_path):
    p, run, initd = setup(tmp_path)
    rc, out = go(p, run, initd, answers("y", "y", "")[0])
    assert rc == 0 and "Nothing was written" in out
    assert p.read_text() == HEAD + SOURCES + TAIL
    assert not list(p.parent.glob("*.bak-*"))


def test_all_not_now_asks_nothing_more(tmp_path):
    p, run, initd = setup(tmp_path)
    ask, asked = answers("n", "n")
    rc, out = go(p, run, initd, ask)
    assert rc == 0 and len(asked) == 2 and "No changes" in out


def test_unclear_answer_is_asked_again(tmp_path):
    p, run, initd = setup(tmp_path)
    ask, asked = answers("maybe", "n", "n")
    go(p, run, initd, ask)
    assert len(asked) == 3


def test_closed_stdin_writes_nothing(tmp_path):
    p, run, initd = setup(tmp_path)
    rc, out = go(p, run, initd, answers("y")[0])
    assert rc == 2 and p.read_text() == HEAD + SOURCES + TAIL


def test_dry_run_asks_and_writes_nothing(tmp_path):
    p, run, initd = setup(tmp_path)
    ask, asked = answers()
    rc, out = go(p, run, initd, ask, dry_run=True)
    assert rc == 0 and asked == [] and "woodshed" in out and "vigil" in out
    assert p.read_text() == HEAD + SOURCES + TAIL


def test_nothing_new(tmp_path):
    p, run, initd = setup(tmp_path, {"matinee": (["/usr/bin/gunicorn", "--access-logfile", "/var/log/matinee.log"], None)})
    rc, out = go(p, run, initd, answers()[0])
    assert rc == 0 and "Nothing new" in out


def test_layout_it_cannot_edit_prints_a_snippet(tmp_path):
    p, run, initd = setup(tmp_path)
    p.write_text(HEAD + "sources: [{name: matinee, service: matinee}]\n")
    rc, out = go(p, run, initd, answers("y", "n", "n")[0])
    assert rc == 2 and "Paste this by hand" in out and "name: vigil" in out
    assert not list(p.parent.glob("*.bak-*"))


def test_cli_dry_run(tmp_path, capsys):
    p, run, initd = setup(tmp_path)
    assert main(["update-config", "--dry-run", "--run-dir", str(run), "--initd-dir", str(initd), str(p)]) == 0
    assert "New service: woodshed" in capsys.readouterr().out


def test_the_acl_of_the_config_stays_on_it_and_on_its_backup(tmp_path):
    entries = ((1, 6, 2**32 - 1), (2, 4, 4242), (4, 0, 2**32 - 1), (16, 4, 2**32 - 1), (32, 0, 2**32 - 1))
    acl = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)  # u:4242:r
    path = tmp_path / "config.yaml"
    path.write_text("old")
    os.setxattr(path, "system.posix_acl_access", acl)
    backup = _write_atomically(path, "new")
    assert (path.read_text(), backup.read_text()) == ("new", "old")
    for p in (path, backup):
        assert os.getxattr(p, "system.posix_acl_access") == acl and stat.S_IMODE(p.stat().st_mode) == 0o640


def test_a_config_without_an_acl_gets_none_from_its_directory(tmp_path):
    entries = ((1, 7, 2**32 - 1), (2, 4, 4242), (4, 5, 2**32 - 1), (16, 7, 2**32 - 1), (32, 5, 2**32 - 1))
    path = tmp_path / "config.yaml"
    path.write_text("old")
    path.chmod(0o640)
    os.setxattr(tmp_path, "system.posix_acl_default", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries))
    for p in (_write_atomically(path, "new"), path):
        assert "system.posix_acl_access" not in os.listxattr(p) and stat.S_IMODE(p.stat().st_mode) == 0o640
