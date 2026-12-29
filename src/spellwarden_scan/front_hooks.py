"""2.0.0: the commands of the hooks in the front matter of a skill, a command or a subagent.

Claude Code runs them by itself, at the start of a session, before a tool or at the end, for as long as the skill is in use, so
each one is read as a block of shell code that stands on its row. A front matter that is no YAML is read by its rows, because what
a client makes of it is not known."""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan.frontmatter import FrontmatterError, FrontmatterLimit, parse_frontmatter

_HEAD_ROWS = 2_000
_ROW = re.compile(r"[\s\-{,]*(?:.{0,400}?[{,]\s*)?[\"']?command[\"']?\s*:\s*(.*)", re.DOTALL)
_BLOCK = re.compile(r"[|>][-+\d]{0,3}\s*(?:#.*)?")
_DEPTH = 12  # maps and lists within one another; `hooks`, an event, a matcher and its hooks are five


def _commands(value: Any, depth: int = 0) -> Iterator[str]:
    if depth > _DEPTH:
        return
    if isinstance(value, dict):
        command = value.get("command")
        if isinstance(command, list):
            command = " ".join(map(str, command))
        if isinstance(command, str) and command.strip():
            words = value.get("args")
            yield " ".join([command, *map(str, words)]) if isinstance(words, list) else command
        for key, each in value.items():
            if key != "command":
                yield from _commands(each, depth + 1)
    elif isinstance(value, list):
        for each in value:
            yield from _commands(each, depth + 1)


def of(text: str, lines: tuple[str, ...]) -> list[tuple[int, str]]:
    """`(row, command)` for each command of the hooks."""
    if not lines or lines[0].lstrip("\ufeff").strip() != "---":
        return []
    end = next((at for at, line in enumerate(lines[1:_HEAD_ROWS], 1) if line.strip() == "---"), min(len(lines), _HEAD_ROWS))
    head = lines[:end]
    if not any("hooks" in line or "\\" in line for line in head):
        return []
    found = ((at, _ROW.fullmatch(line)) for at, line in enumerate(head, 1) if "command" in line)
    rows = [(at, row[1].strip()) for at, row in found if row is not None]
    try:
        commands = list(_commands(parse_frontmatter(text)[0].get("hooks")))
    except FrontmatterLimit:
        return []  # told as a limit by the rules that need the front matter
    except FrontmatterError:
        return [(at, value.strip("\"'")) for at, value in rows if value and _BLOCK.fullmatch(value) is None]
    if len(rows) != len(commands):  # written in a way the rows do not show
        first = next((at for at, line in enumerate(head, 1) if "hooks" in line), 1)
        return [(first, command) for command in commands]
    placed = (at + 1 if _BLOCK.fullmatch(value) is not None else at for at, value in rows)
    return list(zip(placed, commands, strict=True))


__all__ = ["of"]
