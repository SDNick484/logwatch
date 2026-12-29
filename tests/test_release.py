"""What ha-deploy's release mode relies on: `python -m logwatch`, where COMMIT is found, and the hints' paths."""
import subprocess
import sys
from pathlib import Path

from logwatch.release import command, home, read_commit, script_dir

SHA = "0123456789abcdef0123456789abcdef01234567"


def test_python_m_logwatch_reaches_the_cli():
    r = subprocess.run([sys.executable, "-m", "logwatch", "--help"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.startswith("usage: logwatch ") and "check-config" in r.stdout
    r = subprocess.run([sys.executable, "-m", "logwatch", "nope"], capture_output=True, timeout=60)
    assert r.returncode == 2  # the exit code gets through


def test_home_is_beside_the_venv_and_follows_current_to_its_release(tmp_path, monkeypatch):
    release = tmp_path / "releases" / SHA
    (release / "venv").mkdir(parents=True)
    (tmp_path / "current").symlink_to(release)
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "current" / "venv"))
    assert home() == release.resolve()


def test_read_commit_takes_only_a_small_regular_file(tmp_path):
    import os

    path = tmp_path / "COMMIT"
    assert read_commit(path) is None
    path.write_text(f"{SHA}\nexample/logwatch\n")
    assert read_commit(path) == SHA
    assert read_commit(tmp_path) is None  # a directory
    os.mkfifo(tmp_path / "fifo")
    assert read_commit(tmp_path / "fifo") is None  # and does not wait for a writer


def test_hints_name_what_exists_in_each_layout():
    plain, release = Path("/opt/logwatch"), Path("/opt/logwatch/releases") / SHA
    assert command(plain) == "/opt/logwatch/venv/bin/logwatch"
    assert script_dir(plain) == "/opt/logwatch/src/deploy"
    # after adoption the installer's venv and checkout are leftovers that get removed
    assert command(release) == "/opt/logwatch/current/venv/bin/logwatch"
    assert script_dir(release) == "/opt/logwatch/current/deploy"
