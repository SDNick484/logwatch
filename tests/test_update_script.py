import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "update-sources.sh"
LIB = ROOT / "deploy" / "log-access.sh"


def run(*args):
    return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)


def test_syntax_is_posix_sh():
    for path in (SCRIPT, LIB):
        assert subprocess.run(["sh", "-n", str(path)], capture_output=True).returncode == 0
        text = path.read_text()
        assert "[[" not in text and "function " not in text  # busybox ash on Alpine, not bash
    assert SCRIPT.read_text().startswith("#!/bin/sh\n")


def test_help():
    r = run("--help")
    assert r.returncode == 0
    for flag in ("--dry-run", "--config"):
        assert flag in r.stdout


def test_unknown_flag_exits_2():
    r = run("--frobnicate")
    assert r.returncode == 2 and "--frobnicate" in r.stderr


def test_without_an_install_it_says_so():
    if os.path.exists("/opt/logwatch/venv/bin/logwatch"):
        return  # a real install is present; this check is for clean machines and CI
    r = run("--dry-run")
    assert r.returncode == 1 and "install.sh" in r.stderr


def test_answers_come_from_the_terminal_not_the_file_loop():
    text = SCRIPT.read_text()
    assert "read -r answer </dev/tty" in text
    assert "cksum" in text and "rc-service logwatch restart" in text
