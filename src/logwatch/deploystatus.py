"""Read a deploy tool's registry.json, to notice that an app was added or adopted.

The file is ha-deploy's (`registry_summary` in hadeploy/status.py; "Registry summary" in its README):

    {"schema": 1, "projects": [{"id", "name", "mode", "recipe", "repo", "src", "adopted"}]}

It is another program's output, so anything but that shape is refused whole. Only the ids and
`adopted` are returned: names, repos, and paths are checked and dropped, so they reach nothing.
"""
from __future__ import annotations

import json
import os
import re
import stat

FILENAME = "registry.json"
MAX_BYTES = 256 * 1024  # well over a thousand projects
_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_KEYS = {"id", "name", "mode", "recipe", "repo", "src", "adopted"}
_MODES = ("recipe", "release", "compose")
_RECIPES = ("copy", "node", "wheel", "release", "compose")


class RegistryProblem(Exception):
    """Why the file cannot be used. The text is ours: nothing from the file is in it."""


def _read(path: str) -> bytes:
    try:
        # O_NONBLOCK: a FIFO in the file's place must not hang the service loop
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):  # before fdopen, which leaves fd open on a directory
                raise RegistryProblem(f"{path} is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(MAX_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as e:
        raise RegistryProblem(f"cannot read {path}: {e.strerror or type(e).__name__}") from e
    if len(data) > MAX_BYTES:
        raise RegistryProblem(f"{path} is larger than {MAX_BYTES} bytes")
    return data


def _entry_ok(e: object) -> bool:
    if not isinstance(e, dict) or set(e) != _KEYS:
        return False
    name, adopted = e["name"], e["adopted"]
    return (isinstance(e["id"], str) and _ID_RE.fullmatch(e["id"]) is not None
            and isinstance(name, str) and 0 < len(name) <= 100 and "\n" not in name and "\r" not in name
            and e["mode"] in _MODES and e["recipe"] in _RECIPES
            and all(e[k] is None or isinstance(e[k], str) for k in ("repo", "src"))
            and (adopted is None or isinstance(adopted, bool)))


def read_registry(directory: str) -> dict[str, bool | None]:
    """Project id to its `adopted` value. Raises RegistryProblem."""
    path = os.path.join(directory, FILENAME)
    raw = _read(path)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise RegistryProblem(f"{path} is not JSON") from e
    wrong = RegistryProblem(f"{path} does not have the documented shape (schema 1)")
    if not (isinstance(data, dict) and set(data) == {"schema", "projects"}
            and type(data["schema"]) is int and data["schema"] == 1 and isinstance(data["projects"], list)):
        raise wrong
    if not all(_entry_ok(e) for e in data["projects"]):
        raise wrong
    out = {e["id"]: e["adopted"] for e in data["projects"]}
    if len(out) != len(data["projects"]):
        raise wrong
    return out
