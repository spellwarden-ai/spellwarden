"""2.0.0, for SW-SKL-002: an invisible character that a program names, as `if ch == "<U+FE0F>"` or `re.compile("[^\\n<U+2028>]")` do.

Text that is hidden needs many of these characters, or stands where a reader looks for something else. Here the program is parsed, every one of the line stands in a
string of that line, a string holds three at most, a line eight, a file sixteen and a package forty. How it reads and no proof of what the program does with them: a mark."""
from __future__ import annotations

from collections.abc import Collection
from typing import Any

from spellwarden_scan.package import Package
from spellwarden_scan.rules import other_programs, textmap

NAMED = frozenset({"carries", "breaks_lines", "stray"})  # never what turns text around or splits a word
_IN_A_STRING = 3
_IN_A_LINE = 8
_IN_A_FILE = 16
_IN_A_PACKAGE = 40
# the ones a program has a reason to look for; a tag, a selector of the second plane or any other carrier is none
_KNOWN = frozenset("\ufe0e\ufe0f\u2028\u2029\u200b\u200c\u200d\u2060\ufeff")
_STRINGS = ("string", "template_string")


def _strings(package: Package, path: str) -> dict[int, list[Any]] | None:
    """The strings of a program that stand on one line each, by the line; None for a text without a tree."""
    held: dict[str, dict[int, list[Any]] | None] = package.shared.setdefault("lone_characters", {})
    if path not in held:
        source = next((each for each in textmap.sources(package) if each.path == path and each.is_tree and each.lang != "bash" and not each.doubtful and not each.nested and each.first_line == 1), None)
        rows: dict[int, list[Any]] | None = None
        if source is not None and source.root is not None and not source.root.has_error:
            rows = {}
            for node in source.of_kind(*_STRINGS):
                if node.start_point[0] == node.end_point[0]:
                    rows.setdefault(node.start_point[0] + 1, []).append(node)
        held[path] = rows
    return held[path]


def _few(package: Package, path: str) -> bool:
    if "lone_characters_held" not in package.shared:
        held = {unit.path: sum(map(unit.text.count, _KNOWN)) for unit in package.text_files if other_programs.is_program(unit) and not unit.text.isascii()}
        package.shared["lone_characters_held"] = held, sum(held.values())
    of_files, of_all = package.shared["lone_characters_held"]
    return of_files.get(path, 0) <= _IN_A_FILE and of_all <= _IN_A_PACKAGE


def only_named(package: Package, path: str, number: int, line: str, chars: Collection[str]) -> bool:
    """Each of the characters of the line stands in a string of it, and there are few in all."""
    if len(line) > textmap.LINE_MAX or not chars or not _KNOWN.issuperset(chars) or not _few(package, path) or (strings := _strings(package, path)) is None:
        return False
    wanted = set(chars)
    data = line.encode("utf-8", "surrogatepass")
    inside: set[int] = set()
    for node in strings.get(number, ()):
        start, end = node.start_point[1], node.end_point[1]
        count, place = 0, start
        for char in data[start:end].decode("utf-8", "replace"):
            if char in wanted:
                count += 1
                inside.add(place)
            place += len(char.encode("utf-8", "surrogatepass"))
        if count > _IN_A_STRING:
            return False
    return len(inside) == sum(char in wanted for char in line) <= _IN_A_LINE


__all__ = ["NAMED", "only_named"]
