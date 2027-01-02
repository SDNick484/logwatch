import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "deploy" / "install.sh"


def run(*args):
    return subprocess.run(["sh", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)


def test_syntax_is_posix_sh():
    assert subprocess.run(["sh", "-n", str(SCRIPT)], capture_output=True).returncode == 0
    text = SCRIPT.read_text()
    assert text.startswith("#!/bin/sh\n")
    assert "[[" not in text and "function " not in text  # busybox ash on Alpine, not bash


def test_help():
    r = run("--help")
    assert r.returncode == 0
    for flag in ("--dry-run", "--grant-log-access", "--src"):
        assert flag in r.stdout


def test_unknown_flag_exits_2():
    r = run("--frobnicate")
    assert r.returncode == 2 and "--frobnicate" in r.stderr


def test_refuses_to_run_for_real_without_root():
    import os

    if os.geteuid() == 0:
        return  # cannot exercise this as root
    r = run()
    assert r.returncode == 1 and "root" in r.stderr


def test_dry_run_prints_every_step_and_changes_nothing(tmp_path):
    before = sorted(p.name for p in Path("/etc").iterdir())
    r = run("--dry-run", "--src", str(ROOT))
    assert r.returncode == 0, r.stderr
    out = r.stdout
    wanted = [
        "adduser",
        "mkdir -p /etc/logwatch /var/lib/logwatch /var/log/logwatch /opt/logwatch",
        "python3 -m venv /opt/logwatch/venv",
        "/opt/logwatch/venv/bin/pip install",
        "/opt/logwatch/COMMIT",
        "/etc/logwatch/rules.yaml",
        "suggest-config",
        "/etc/conf.d/logwatch",
        "/etc/init.d/logwatch",
        "check-config",
    ]
    positions = [out.find(w) for w in wanted]
    assert all(p >= 0 for p in positions), [w for w, p in zip(wanted, positions) if p < 0]
    assert positions == sorted(positions), "steps out of order"
    assert "rc-service logwatch start" in out  # printed as a next step, never run
    assert "+ rc-service logwatch start" not in out and "+ rc-update" not in out
    assert "+ setfacl" not in out  # log access is opt-in
    assert not Path("/etc/logwatch").exists() or "logwatch" in before
    assert sorted(p.name for p in Path("/etc").iterdir()) == before


def test_commit_is_stamped_from_a_checkout_and_removed_otherwise(tmp_path):
    import shutil

    import pytest

    if shutil.which("git") is None:
        pytest.skip("no git")
    (tmp_path / "pyproject.toml").write_text("")
    out = run("--dry-run", "--src", str(tmp_path)).stdout
    assert "+ rm -f /opt/logwatch/COMMIT" in out and "will report no commit" in out
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", str(tmp_path)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], check=True)
    sha = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    out = run("--dry-run", "--src", str(tmp_path)).stdout
    assert f"{sha} SDNick484/logwatch > /opt/logwatch/COMMIT" in out
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "pyproject.toml").write_text("")
    assert "+ rm -f /opt/logwatch/COMMIT" in run("--dry-run", "--src", str(tmp_path / "sub")).stdout  # not its top


def test_dry_run_with_grant_shows_setfacl():
    r = run("--dry-run", "--grant-log-access", "--src", str(ROOT))
    assert r.returncode == 0, r.stderr
    assert "setfacl" in r.stdout


def test_no_build_output_is_tracked():
    # pip writes build/ into the checkout on every install. Tracked copies go stale, and when
    # their timestamps match the sources (a fresh clone, git archive) setuptools installs them
    # instead of src/.
    import shutil

    if shutil.which("git") is None or not (ROOT / ".git").exists():
        import pytest

        pytest.skip("not a git checkout")
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "build"], capture_output=True, text=True, check=True)
    assert tracked.stdout == ""
    assert "build/" in (ROOT / ".gitignore").read_text().split()


# -- the root helper for approvals ---------------------------------------------------------

RULES = ["permit nopass logwatch as root cmd /usr/local/sbin/logwatch-root args watch",
         "permit nopass logwatch as root cmd /usr/local/sbin/logwatch-root args ignore"]


def test_doas_rules_allow_the_two_verbs_and_nothing_else():
    text = (ROOT / "deploy" / "logwatch.doas").read_text()
    assert [l for l in text.splitlines() if l and not l.startswith("#")] == RULES
    assert text.endswith("\n")  # doas rejects a file whose last line has no newline


def test_dry_run_shows_the_helper_and_its_rules():
    r = run("--dry-run", "--approvals", "--src", str(ROOT))
    assert r.returncode == 0, r.stderr
    for rule in RULES:
        assert rule in r.stdout
    steps = [l for l in r.stdout.splitlines() if "logwatch-root" in l or "doas" in l]
    installs = [l for l in steps if l.startswith("+ install ")]
    assert installs and all("-o root -g root" in l for l in installs)
    assert "-m 0700 -o root -g root /var/lib/logwatch-root" in r.stdout
    assert installs[-1].startswith("+ install -m 0400") and installs[-1].endswith("/etc/doas.d/logwatch.conf")  # last
    helper = Path("/usr/local/sbin/logwatch-root")
    assert not helper.exists() or helper.stat().st_uid == 0


def test_without_the_flag_nothing_runs_as_root():
    out = run("--dry-run", "--src", str(ROOT)).stdout
    assert "+ install -m 0400" not in out and "+ doas" not in out and "/etc/doas.d" not in out


def test_helper_is_not_part_of_a_release():
    build = (ROOT / "deploy" / "release" / "build.sh").read_text()
    assert "logwatch-root" not in build and "doas" not in build
