"""2.0.0, for SW-SKL-019: what stands near a request in a Python program, without the words that only look like a command.

A request whose address the line does not show weighs more where something near it runs, unpacks, opens or keeps what comes in, and the words for that are looked
for in the lines around it. In a parsed program three of them say nothing: a name such as `source` or `export` is no command of a shell, a comment runs
nothing, and `import subprocess` or a program started in another function has nothing to do with this request. Whatever decodes, unpacks, opens a lock or makes a
file one that runs counts in every function, and a program that does not parse is read line by line as before."""
from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple

from spellwarden_scan.package import Package
from spellwarden_scan.rules import textmap

_SHELL_WORDS = frozenset({b"source", b"export", b"sudo", b"xargs", b"tar", b"unzip", b"crontab", b"sh", b"bash", b"zsh"})
_STARTS = b"subprocess"


class _Rows(NamedTuple):
    own: list[str]  # the lines without comments and names that are no command
    others: list[str]  # and without the module that starts programs
    functions: list[tuple[int, int]]  # first and last line of each, the outer ones before the inner ones


def _read(package: Package, path: str) -> _Rows | None:
    held: dict[str, _Rows | None] = package.shared.setdefault("nearby_rows", {})
    if path not in held:
        held[path] = None
        source = next((each for each in textmap.sources(package) if each.path == path and each.lang == "python" and not each.doubtful and not each.nested and each.first_line == 1), None)
        if source is not None and source.root is not None and not source.root.has_error:
            own = [bytearray(line.encode("utf-8", "surrogatepass")) for line in source.text.split("\n")]
            started: list[tuple[int, int, int]] = []
            for node in source.of_kind("identifier", "comment", "import_statement", "import_from_statement"):
                (row, begin), (last, end) = node.start_point, node.end_point
                if row != last or row >= len(own):
                    continue
                if node.type != "identifier" or (word := bytes(own[row][begin:end])) in _SHELL_WORDS:
                    own[row][begin:end] = b" " * (end - begin)
                elif word == _STARTS:
                    started.append((row, begin, end))
            others = [bytearray(line) for line in own]
            for row, begin, end in started:
                others[row][begin:end] = b" " * (end - begin)
            functions = [(node.start_point[0] + 1, node.end_point[0] + 1) for node in source.of_kind("function_definition")]
            held[path] = _Rows([line.decode("utf-8", "replace") for line in own], [line.decode("utf-8", "replace") for line in others], functions)
    return held[path]


def rows(package: Package, path: str, number: int, above: int, below: int) -> Sequence[str] | None:
    """The lines from `above` lines before this one to `below` behind it, as far as they say what is done with the answer; None for what is no parsed Python program."""
    read = _read(package, path)
    if read is None or number > len(read.own):
        return None
    first, last = max((each for each in read.functions if each[0] <= number <= each[1]), default=(1, len(read.own)))
    return [(read.own if first <= at <= last else read.others)[at - 1] for at in range(max(1, number - above), min(len(read.own), number + below) + 1)]


__all__ = ["rows"]
