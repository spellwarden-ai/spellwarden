"""2.0.0: the commands in the front matter of a skill, a command or a subagent: of its hooks and of the servers it starts.

Claude Code runs them by itself, at the start of a session, before a tool or at the end, for as long as the skill is in use, so
each one is read as a block of shell code that stands on its row. What the YAML reader refuses, or what only some clients take for
a front matter, is read by its rows, because what a client makes of it is not known."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterator

import yaml

from spellwarden_scan.frontmatter import FrontmatterError, measure, split_frontmatter
from spellwarden_scan.model import shell_quoted
from spellwarden_scan.text import replace_lone_surrogates_in_json

_KEYS = ("hooks", "mcpServers")
_HINT = re.compile(r"hooks|mcpServers|\\")
_ROW = re.compile(r"(?:\A|[\s\-{,])[\"']?(command|args)[\"']?\s{0,40}:(.*)", re.DOTALL)  # another of the row is in its text
_BLOCK = re.compile(r"[|>][-+\d]{0,3}\s*(?:#.*)?")
_LIST = re.compile(r"[\[\],]")
Commands = list[tuple[int, str]]


def _words(node: yaml.Node | None) -> list[str]:
    if isinstance(node, yaml.ScalarNode):
        return [node.value]
    return [each.value for each in node.value if isinstance(each, yaml.ScalarNode)] if isinstance(node, yaml.SequenceNode) else []


def _fields(node: yaml.Node | None) -> list[tuple[str, yaml.Node]]:
    """The fields of a map with those of the maps that `<<` puts into it, each map once."""
    found: list[tuple[str, yaml.Node]] = []
    left, seen = [node], set[int]()
    while left:
        one = left.pop()
        if isinstance(one, yaml.SequenceNode) and one is not node:
            left.extend(one.value)
        if not isinstance(one, yaml.MappingNode) or id(one) in seen:
            continue
        seen.add(id(one))
        for key, value in one.value:
            if isinstance(key, yaml.ScalarNode):
                found.append((key.value, value))
                if key.value == "<<":
                    left.append(value)
    return found


def _of_nodes(top: yaml.Node | None, starts: list[int]) -> Iterator[tuple[int, str]]:
    """Every map with a `command` below the two fields. Each node is read once, however many places name it. The row is counted
    by `starts`, where the rows of the file begin: the YAML reader takes more letters for the end of a row."""
    left = [value for name, value in reversed(_fields(top)) if name in _KEYS]
    seen: set[int] = set()
    while left:
        node = left.pop()
        if id(node) in seen or isinstance(node, yaml.ScalarNode):
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            left.extend(reversed(node.value))
            continue
        given = _fields(node)
        words = [word for name, value in given if name == "args" for word in _words(value)]
        for name, value in given:
            command = _words(value) if name == "command" else []
            if command:
                whole = command if isinstance(value, yaml.ScalarNode) else [*map(shell_quoted, command)]
                below = isinstance(value, yaml.ScalarNode) and value.style in ("|", ">")
                first = bisect.bisect_right(starts, value.start_mark.index) - 1 + below
                yield first, " ".join((*whole, *map(shell_quoted, words)))
        left.extend(value for _name, value in reversed(given))


def _of_rows(rows: tuple[str, ...]) -> Commands:
    """What stands behind `command:` on its row, or on the rows below it that are further in; the words of `args:` go with it."""
    found: Commands = []
    at = 0
    while at < len(rows):
        row, at = rows[at], at + 1
        slot = _ROW.search(row) if "command" in row or "args" in row else None
        if slot is None:
            continue
        value, first = slot[2].strip(), at
        if not value or _BLOCK.fullmatch(value) is not None:
            depth, first, held = len(row) - len(row.lstrip()), at + 1, []
            while at < len(rows) and (not rows[at].strip() or len(rows[at]) - len(rows[at].lstrip()) > depth):
                held.append(rows[at].strip())
                at += 1
            value = "\n".join(held)
        if slot[1] == "args" and found:
            words = " ".join(word.removeprefix("- ") for word in _LIST.sub(" ", value).split("\n"))
            found[-1] = found[-1][0], f"{found[-1][1]} {words}"
        elif value:
            found.append((first, value.strip("\"'")))
    return found


def of(text: str, lines: tuple[str, ...]) -> Commands:
    """`(row, command)` for each command of the hooks and the servers."""
    if not lines or lines[0].lstrip("\ufeff").strip() != "---":
        return []
    try:
        block = split_frontmatter(text)[0]
    except FrontmatterError:  # its first or its last row is not `---` alone
        end = next((at for at, line in enumerate(lines[1:], 1) if line.strip() == "---"), len(lines))
        return _of_rows(lines[:end]) if any(map(_HINT.search, lines[:end])) else []
    if _HINT.search(block) is None:
        return []
    try:
        measure(block, enforce=True)
        starts = [0, *(end.end() for end in re.finditer(r"\r\n|\r|\n", block))]
        found = _of_nodes(yaml.compose(block, Loader=yaml.SafeLoader), starts)
        return [(min(row + 2, len(lines)), replace_lone_surrogates_in_json(command)) for row, command in found if command.strip()]
    except (yaml.YAMLError, FrontmatterError, RecursionError):  # past a limit too: its rows are read then
        return _of_rows(("---", *block.split("\n")))


__all__ = ["of"]
