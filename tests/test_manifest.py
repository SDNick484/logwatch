"""Offline checks on what ha-deploy's release mode reads from this repo. The deployer's own
`manifest-check` and a real adopt, deploy, and rollback run in deploy/release/rehearse.sh (CI: `release`)."""
import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = tomllib.loads((ROOT / "deploy" / "app.toml").read_text())
BUILD = ROOT / "deploy" / "release" / "build.sh"
REHEARSE = ROOT / "deploy" / "release" / "rehearse.sh"
INITD = ROOT / "deploy" / "logwatch.initd"
KEYS = {"schema", "service_user", "services", "init_scripts", "apk_packages", "data_dirs", "snapshot_exclude",
        "build", "migrate", "cron", "health_timeout_s", "ignore_paths"}  # docs/contract.md, schema 1


def test_manifest_holds_the_contract():
    assert set(MANIFEST) <= KEYS  # an unknown key is an error there
    assert MANIFEST["schema"] == 1
    assert MANIFEST["service_user"] == "logwatch" and MANIFEST["services"] == ["logwatch"]
    assert MANIFEST["init_scripts"] == {"logwatch": "deploy/logwatch.initd"} and INITD.is_file()
    assert MANIFEST["build"] == ["sh", "deploy/release/build.sh"] and BUILD.is_file()
    assert MANIFEST["data_dirs"] == ["/var/lib/logwatch"]
    assert all(p.startswith("/var/lib/logwatch/") for p in MANIFEST["snapshot_exclude"])


def test_data_dir_is_where_the_config_keeps_state():
    from logwatch.suggest import render_config

    [data] = MANIFEST["data_dirs"]
    for text in (render_config([]), (ROOT / "config.example.yaml").read_text()):
        assert re.search(r"^state_dir: (\S+)$", text, re.M).group(1) == data


def test_manifest_is_public():
    text = (ROOT / "deploy" / "app.toml").read_text()
    assert not re.search(r"\d+\.\d+\.\d+\.\d+|(?i:token|secret|password)|:\d{4}", text)


def test_ignored_paths_exist_and_no_release_needs_them():
    ignored = MANIFEST["ignore_paths"]
    assert ignored == sorted(ignored) and len(set(ignored)) == len(ignored)
    for path in ignored:
        assert (ROOT / path).exists(), path
    needed = ["src", "rules", "pyproject.toml", "deploy/app.toml", "deploy/logwatch.initd", "deploy/release/build.sh",
              "deploy/update-sources.sh", "deploy/log-access.sh"]
    for path in needed:
        assert (ROOT / path).exists(), path
        assert not any(path == i or path.startswith(i + "/") or i.startswith(path + "/") for i in ignored), path


def test_build_is_relocatable_and_leaves_commit_to_the_deployer():
    text = BUILD.read_text()
    assert subprocess.run(["sh", "-n", str(BUILD)]).returncode == 0
    code = "\n".join(l for l in text.splitlines() if not l.startswith("#"))
    assert "python3 -m venv --copies" in code and "COMMIT" not in code
    assert "deploy/update-sources.sh deploy/log-access.sh" in code
    r = subprocess.run(["sh", str(BUILD)], cwd=ROOT, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert r.returncode != 0 and "HADEPLOY_OUT" in r.stderr


def test_init_script_starts_the_module_in_both_layouts():
    text = INITD.read_text()
    assert subprocess.run(["sh", "-n", str(INITD)]).returncode == 0
    assert re.findall(r'^\s*command="(.*)"$', text, re.M) == [
        "/opt/logwatch/current/venv/bin/python", "/opt/logwatch/venv/bin/python"]
    assert 'command_args="-m logwatch run /etc/logwatch/config.yaml"' in text


def test_ci_job_names_are_the_ones_the_registry_line_requires():
    # A check is matched by name, and the registry splits checks= on commas: a `name:` would break either.
    ci = (ROOT / ".github" / "workflows" / "test.yml").read_text()
    [checks] = set(re.findall(r'checks="([^"]*)"', (ROOT / "README.md").read_text()))
    assert checks == "release,alpine"
    for job in checks.split(","):
        body = re.search(rf"^  {job}:\n((?:    .*\n|\n)+)", ci, re.M).group(1)
        assert not re.search(r"^    name:", body, re.M), job
    assert "sh /src/deploy/release/rehearse.sh" in ci


def test_rehearsal_pins_the_deployer_and_checks_the_manifest():
    text = REHEARSE.read_text()
    assert subprocess.run(["sh", "-n", str(REHEARSE)]).returncode == 0
    assert re.search(r"^HA_DEPLOY_SHA=[0-9a-f]{40}$", text, re.M)
    assert "ha-deploy manifest-check $CHECKOUT/deploy/app.toml" in text
