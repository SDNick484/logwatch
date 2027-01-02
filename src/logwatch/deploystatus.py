"""Read a deploy tool's registry.json, to notice that an app was added or adopted.

The file is ha-deploy's (`registry_summary` in hadeploy/status.py; "Registry summary" in its README):

    {"schema": 1, "projects": [{"id", "name", "mode", "recipe", "repo", "src", "adopted"}]}

It is another program's output. Only `schema`, `projects`, and each project's `id` and `adopted`
are used, and if one of those is wrong the file is refused whole. Everything else, known or new,
is neither checked nor kept: ha-deploy adds fields and values without raising `schema`, and what
is never read reaches nothing.
"""
from __future__ import annotations

import json
import os
import re
import stat

FILENAME = "registry.json"
MAX_BYTES = 256 * 1024  # well over a thousand projects
_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")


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
    if not isinstance(e, dict) or "adopted" not in e:
        return False
    pid, adopted = e.get("id"), e["adopted"]
    return (isinstance(pid, str) and _ID_RE.fullmatch(pid) is not None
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
    if not (isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1
            and isinstance(data.get("projects"), list)):
        raise wrong
    if not all(_entry_ok(e) for e in data["projects"]):
        raise wrong
    out = {e["id"]: e["adopted"] for e in data["projects"]}
    if len(out) != len(data["projects"]):
        raise wrong
    return out
