"""Add unwatched services and logs to a hand-written config, asking before each one.

The config keeps its comments and layout: new entries are inserted as text, and the
result is parsed back and compared with the intended change before anything is written.
If the layout is one this module cannot edit safely, it says so and prints the entries
to paste by hand.
"""
from __future__ import annotations

import copy
import difflib
import errno
import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

import yaml

from .config import ConfigError, load_config
from .unwatched import INITD_DIR, RUN_DIR, NewLog, NewService, Unwatched, find_unwatched

Ask = Callable[[str], str]
Say = Callable[[str], None]


class EditError(Exception):
    pass


@dataclass
class Plan:
    services: list[NewService] = field(default_factory=list)
    logs: list[NewLog] = field(default_factory=list)
    ignore: list[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.services or self.logs or self.ignore)

    def added_paths(self) -> list[str]:
        return [lf.path for s in self.services for lf in s.logs] + [l.path for l in self.logs]


# -- text editing -------------------------------------------------------------------


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _content(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith("#")


def _top_block(lines: list[str], key: str) -> tuple[int, int] | None:
    """(index of `key:` line, index after its last content line), or None if absent."""
    start = next((i for i, l in enumerate(lines) if re.match(rf"{key}\s*:", l)), None)
    if start is None:
        return None
    if not re.fullmatch(rf"{key}\s*:\s*(#.*)?", lines[start].rstrip("\n")):
        raise EditError(f"'{key}' is not a block list (flow style such as [a, b])")
    end = last = start + 1
    while end < len(lines):
        l = lines[end]
        if _content(l) and _indent(l) == 0 and not l.startswith("-"):
            break
        if _content(l):
            last = end + 1
        end += 1
    return start, last


def _item_indent(lines: list[str], start: int, end: int, default: int = 2) -> int:
    for l in lines[start + 1 : end]:
        if _content(l):
            if not l.lstrip(" ").startswith("-"):
                raise EditError("expected list items")
            return _indent(l)
    return default


def _render_source(svc: NewService, i: int) -> list[str]:
    pad = " " * i
    out = [f"{pad}- name: {svc.name}\n", f"{pad}  service: {svc.name}\n"]
    if svc.logs:
        out.append(f"{pad}  logs:\n")
        out += _render_logs(svc.logs, i + 4)
    return out


def _render_logs(logs, i: int) -> list[str]:
    pad = " " * i
    out = []
    for lf in logs:
        out += [f"{pad}- path: {json.dumps(lf.path)}\n", f"{pad}  format: {lf.format}\n"]
    return out


def _source_items(lines: list[str], start: int, end: int) -> list[tuple[int, int, str]]:
    """(first line, after last content line, name) for each item in the sources block."""
    ii = _item_indent(lines, start, end)
    heads = [i for i in range(start + 1, end) if _content(lines[i]) and _indent(lines[i]) == ii and lines[i].lstrip(" ").startswith("-")]
    items = []
    for n, h in enumerate(heads):
        stop = heads[n + 1] if n + 1 < len(heads) else end
        last = max(i for i in range(h, stop) if _content(lines[i])) + 1
        try:
            parsed = yaml.safe_load("".join(l[ii:] if _content(l) else "\n" for l in lines[h:last]))
        except yaml.YAMLError as e:
            raise EditError(f"cannot read the source at line {h + 1}") from e
        name = parsed[0].get("name") if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else None
        items.append((h, last, str(name)))
    return items


def _add_log(lines: list[str], log: NewLog) -> None:
    block = _top_block(lines, "sources")
    if block is None:
        raise EditError("no 'sources' list")
    match = [(h, last) for h, last, name in _source_items(lines, *block) if name == log.source]
    if not match:
        raise EditError(f"source '{log.source}' not found")
    h, last = match[0]
    head = lines[h]
    ki = _indent(head) + 1 + _indent(head[_indent(head) + 1 :])  # where the item's keys start
    logs_at = next((i for i in range(h, last) if re.match(rf"( {{{ki}}}|.*- )logs\s*:", lines[i])), None)
    if logs_at is None:
        lines[last:last] = [f"{' ' * ki}logs:\n"] + _render_logs([log], ki + 2)
        return
    if not re.fullmatch(r".*logs\s*:\s*(#.*)?", lines[logs_at].rstrip("\n")):
        raise EditError(f"logs of source '{log.source}' are not a block list")
    entries = [i for i in range(logs_at + 1, last) if _content(lines[i])]
    if not entries or not lines[entries[0]].lstrip().startswith("-") or _indent(lines[entries[0]]) < ki:
        lines[logs_at + 1 : logs_at + 1] = _render_logs([log], ki + 2)  # logs: is empty
        return
    le = _indent(lines[entries[0]])
    stop = next((i for i in entries if _indent(lines[i]) < le or (_indent(lines[i]) == le and not lines[i].lstrip().startswith("-"))), last)
    after = max(i for i in entries if i < stop) + 1
    lines[after:after] = _render_logs([log], le)


def _add_source(lines: list[str], svc: NewService) -> None:
    block = _top_block(lines, "sources")
    if block is None:
        raise EditError("no 'sources' list")
    start, last = block
    lines[last:last] = _render_source(svc, _item_indent(lines, start, last))


def _add_ignored(lines: list[str], item: str) -> None:
    value = json.dumps(item) if item.startswith("/") else item
    block = _top_block(lines, "not_watched")
    if block is None:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        lines += ["\n", "# Running services and log files that update-sources.sh should stop offering.\n", "not_watched:\n"]
        block = (len(lines) - 1, len(lines))
    start, last = block
    lines[last:last] = [f"{' ' * _item_indent(lines, start, last)}- {value}\n"]


def _expected(data: dict, plan: Plan) -> dict:
    want = copy.deepcopy(data)
    by_name = {s["name"]: s for s in want["sources"]}
    for log in plan.logs:
        src = by_name[log.source]
        if not src.get("logs"):
            src["logs"] = []
        src["logs"].append({"path": log.path, "format": log.format})
    for svc in plan.services:
        entry: dict = {"name": svc.name, "service": svc.name}
        if svc.logs:
            entry["logs"] = [{"path": lf.path, "format": lf.format} for lf in svc.logs]
        want["sources"].append(entry)
    if plan.ignore:
        want["not_watched"] = list(want.get("not_watched") or []) + plan.ignore
    return want


def apply_plan(text: str, plan: Plan) -> str:
    """Return the config text with the plan applied, or raise EditError."""
    lines = text.splitlines(keepends=True)
    try:
        for log in plan.logs:
            _add_log(lines, log)
        for svc in plan.services:
            _add_source(lines, svc)
        for item in plan.ignore:
            _add_ignored(lines, item)
        new = "".join(lines)
        got = yaml.safe_load(new)
        want = _expected(yaml.safe_load(text), plan)
    except yaml.YAMLError as e:
        raise EditError("the edited config would not parse") from e
    except (ValueError, IndexError, KeyError, TypeError, AttributeError) as e:
        raise EditError(f"unexpected layout ({type(e).__name__})") from e
    if got != want:
        raise EditError("the edited config would not match the intended change")
    return new


def manual_snippet(plan: Plan) -> str:
    out = []
    if plan.services:
        out.append("Add under sources:")
        out += ["".join(_render_source(s, 2)).rstrip("\n") for s in plan.services]
    for log in plan.logs:
        out.append(f"Add to the logs of source {log.source}:")
        out.append("".join(_render_logs([log], 6)).rstrip("\n"))
    if plan.ignore:
        out.append("Add under not_watched:")
        out += [f"  - {json.dumps(i) if i.startswith('/') else i}" for i in plan.ignore]
    return "\n".join(out)


# -- the interactive command -----------------------------------------------------------


def _choose(ask: Ask, question: str) -> str:
    while True:
        answer = ask(f"{question} [y]es, [n]ot now, [i]gnore for good: ").strip().lower()
        if answer[:1] in ("y", "n", "i"):
            return answer[:1]


def _describe(u: Unwatched, say: Say) -> None:
    for svc in u.services:
        say(f"\nNew service: {svc.name}")
        say("".join(_render_source(svc, 2)).rstrip("\n"))
        if not svc.logs:
            say("  (no log file found: it would get up/down checks only; add logs: by hand later)")
    for log in u.logs:
        say(f"\nNew log for source {log.source}: {log.path} (format: {log.format})")


_ACL = "system.posix_acl_access"
_NO_ACL = (errno.ENODATA, errno.ENOTSUP)  # the file has none, or the filesystem has no ACLs


def read_acl(file: int | str | Path) -> bytes | None:
    """The access ACL of a file or an open file, as the kernel stores it. None when the mode says it all."""
    try:
        return os.getxattr(file, _ACL)
    except OSError as e:
        if e.errno in _NO_ACL:
            return None
        raise


def write_acl(file: int | str | Path, acl: bytes | None) -> None:
    """Set what read_acl returned. None takes away an ACL that a new file got from its directory."""
    if acl is not None:
        os.setxattr(file, _ACL, acl)
        return
    try:
        os.removexattr(file, _ACL)
    except OSError as e:
        if e.errno not in _NO_ACL:
            raise


def _write_atomically(path: Path, text: str) -> Path:
    """Back up, then replace the config keeping its owner, mode, and ACL. Returns the backup path."""
    st, acl = path.stat(), read_acl(path)
    backup = path.with_name(f"{path.name}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(path, backup)
    write_acl(backup, acl)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        write_acl(tmp, acl)
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass  # not root: the file is already ours
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    return backup


def run_update(
    config_path: Path,
    ask: Ask = input,
    say: Say = print,
    dry_run: bool = False,
    added_logs: Path | None = None,
    run_dir: Path = RUN_DIR,
    initd_dir: Path = INITD_DIR,
) -> int:
    config = load_config(config_path)
    unwatched = find_unwatched(config, run_dir, initd_dir)
    if not unwatched:
        say("Nothing new: every running service and log file is watched or ignored.")
        return 0
    if dry_run:
        _describe(unwatched, say)
        say("\nDry run: nothing was asked or written.")
        return 0

    plan = Plan()
    try:
        for svc in unwatched.services:
            _describe(Unwatched(services=(svc,)), say)
            answer = _choose(ask, f"Watch {svc.name}?")
            if answer == "y":
                plan.services.append(svc)
            elif answer == "i":
                plan.ignore.append(svc.name)
        for log in unwatched.logs:
            _describe(Unwatched(logs=(log,)), say)
            answer = _choose(ask, f"Watch {log.path}?")
            if answer == "y":
                plan.logs.append(log)
            elif answer == "i":
                plan.ignore.append(log.path)
        if not plan:
            say("\nNo changes.")
            return 0

        text = config_path.read_text()
        try:
            new = apply_plan(text, plan)
        except EditError as e:
            say(f"\nCannot edit {config_path} safely: {e}. Nothing was written.")
            say(f"Paste this by hand instead (vim {config_path}):\n\n{manual_snippet(plan)}")
            return 2
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as check:
            check.write(new)
            check.flush()
            try:
                load_config(Path(check.name))
            except ConfigError as e:
                say(f"\nThe edited config would not load ({e}). Nothing was written.")
                return 2

        say("")
        say("".join(difflib.unified_diff(text.splitlines(True), new.splitlines(True), str(config_path), f"{config_path} (new)")))
        if ask(f"Write these changes to {config_path}? [y/N]: ").strip().lower()[:1] != "y":
            say("Nothing was written.")
            return 0
    except EOFError:
        say("\nNo answer (stdin closed). Nothing was written.")
        return 2

    backup = _write_atomically(config_path, new)
    if added_logs is not None:
        added_logs.write_text("".join(p + "\n" for p in plan.added_paths()))
    say(f"Wrote {config_path}. The previous version is {backup}.")
    return 0
