"""2.0.0: what the programs of a package start, laid out as shell scripts, for the rules that read lines of commands and follow a value.

`of(package)` is a small package of its own: for `scripts/a.py` it holds `scripts/a.py.sh`, in which each command the program puts
together (`command_texts.of_package`) stands on the line of its call. SW-SKL-007, SW-SKL-008, SW-SKL-012, SW-SKL-013, SW-SKL-037 and SW-SKL-049 read
it as they read a script (`and_resolved`), so that a command one line above the call, or in pieces, is judged as if it were written in it.
Commands that share a line stand in a script each, and so does a command of several lines. A program that another one runs as text, decoded
or not, is a file of its own, and in the view of decoded texts (`Package.views`) each text is one."""
from __future__ import annotations

import dataclasses
import functools
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from itertools import chain
from typing import Any

from spellwarden_scan.model import SEVERITY_RANK
from spellwarden_scan.package import SEPARATOR_LINES, Package, SecondView, View
from spellwarden_scan.rules import command_texts, context, notebooks, started_commands
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought

MOST = 1_000_000  # characters of all scripts together
_READ = Sought(re.compile(r"curl|wget|\biwr\b|\birm\b|invoke-|https?:|download|\bclone\b|" + "|".join(pattern.pattern for pattern in (P.SECRET_PATHS, P.MORE_SECRET_PATHS)), re.IGNORECASE))
_ADDRESS = re.compile(r"https?:[^\s\"'`<>|;)]+", re.IGNORECASE)
_FLAT = re.compile(r"[\s\"'`\\]+")
_WIDE = 4000  # characters of a line that are looked at for the command
_KEY = "resolved_lines"
_APART = re.compile(rf"\n{{{SEPARATOR_LINES + 1},}}")
_PYTHON = re.compile(r"^\s*(?:import\s+\w|from\s+[\w.]+\s+import\b|def\s+\w+\(|(?:exec|print)\()", re.MULTILINE)
_SCRIPT = re.compile(r"\brequire\(|^\s*(?:const|let|var)\s|=>|\bfunction\b[^\n(]{0,60}\(|\bfetch\(", re.MULTILINE)
_ENDINGS = {"python": ".py", "typescript": ".ts"}


@dataclasses.dataclass(frozen=True)
class Laid:
    package: Package
    origin: dict[str, tuple[str, int, int]]  # of a script: the file, the line all of it stands for (0: its own lines), the lines before it
    commands: dict[tuple[str, int], list[str]]
    written: frozenset[tuple[str, int]]  # where the lines spell the command as it is: what the rule says of the line counts

    def place(self, path: str, line: int | None) -> tuple[str, int]:
        """The line of the package that a line of a script stands for."""
        file, whole, before = self.origin.get(path, ("", 0, 0))
        return file, whole or before + (line or 0)


def of(package: Package) -> Laid | None:
    """The scripts of a package, laid out once; None where nothing in them is for these rules."""
    if _KEY not in package.shared:
        package.shared[_KEY] = _decoded(package) if isinstance(package, View) and package.decoded else _laid(package)
    return package.shared[_KEY]


def _decoded(view: View) -> Laid | None:
    """Each text of the view of decoded texts as a file, in the language it looks like."""
    origin, files = {}, {}
    for unit in view.text_files:
        begin = row = 0
        for number, apart in enumerate([*_APART.finditer(unit.text), None]):
            text = unit.text[begin:apart.start() if apart is not None else None]
            lines, before = text.split("\n"), row
            if apart is not None:
                row += text.count("\n") + apart.end() - apart.start()
                begin = apart.end()
            if lines[0].startswith("```") and len(lines) > 2:
                lines, before = lines[1:-1], before + 1
            text = "\n".join(lines)
            if not _READ.matches(text):
                continue
            name = f"{unit.path}.{number}{'.py' if _PYTHON.search(text) else '.js' if _SCRIPT.search(text) else '.sh'}"
            origin[name], files[name] = (unit.path, 0, before), text.encode("utf-8", "replace")
    return Laid(Package.build(files, meter=view.meter), origin, {}, frozenset()) if files else None


def _spelled(package: Package, path: str, line: int, command: str) -> bool:
    """Whether the lines of a call hold the command as it is, its quotations aside."""
    unit = package.file_at(path)
    text = _FLAT.sub("", command)
    held = ""
    for row in unit.lines[line - 1:line + 20] if unit is not None else ():
        held += _FLAT.sub("", row[:_WIDE])
        if text in held:
            return True
        if len(held) > len(text) + _WIDE:
            break
    return False


def _laid(package: Package) -> Laid | None:
    scripts: dict[tuple[str, int, int, int], dict[int, str]] = {}  # `(file, line or 0, where its block starts, which of them)`: the commands by line
    blocks: dict[str, list[int]] = {}
    for block in package.code_blocks:
        blocks.setdefault(block.path, []).append(block.first_line)
    commands: dict[tuple[str, int], list[str]] = {}
    layer: dict[tuple[str, int], int] = {}
    length: dict[tuple[str, int, int, int], int] = {}
    size = 0
    calls = {(each.source.path, command.line, command.text) for each, command in command_texts.given(package)}
    written: set[tuple[str, int]] = set()
    for path, line, command in chain(command_texts.of_package(package), started_commands.by_name(package)):
        if not _READ.matches(command) or command.startswith(("echo ", "printf ")) and (path, line, command) not in calls:
            continue  # what a script only prints is no command
        if _spelled(package, path, line, command):
            if (path, line, command) not in calls:
                continue  # a line of a shell script, which the rules read as it stands
            written.add((path, line))
        which = layer.get((path, line), 0)
        starts = blocks.get(path, [])
        block = bisect_right(starts, line)  # the blocks of a document are read apart, as the rules read them
        key = (path, line if "\n" in command else 0, starts[block - 1] if block else 0, which)
        # a command that holds commands is read once for each of them
        size += len(command) * max(1, command.count("$(") + command.count("`") // 2) + max(0, line - length.get(key, 0) if "\n" not in command else 0)  # each script is filled up to the line
        if size > MOST:
            command_texts.stopped(package, path, line)
            break
        layer[path, line] = which + 1
        length[key] = max(length.get(key, 0), line)
        scripts.setdefault(key, {})[line] = command
        commands.setdefault((path, line), []).append(command)
    origin, files = {}, {}
    for count, each in enumerate(command_texts.programs(package)):
        if each.line and _READ.matches(each.source.text):
            size += len(each.source.text)
            if size > MOST:
                command_texts.stopped(package, each.source.path, each.line)
                break
            name = f"{each.source.path}.{each.line}.p{count}{_ENDINGS.get(each.source.lang, '.js')}"
            origin[name], files[name] = (each.source.path, each.line, 0), each.source.text.encode("utf-8", "replace")
    for path, line, language, text in notebooks.packed(package):
        size += len(text)
        if size > MOST:
            command_texts.stopped(package, path, line)
            break
        name = f"{path}.{line}.n{_ENDINGS.get(language, '.js')}"
        origin[name], files[name] = (path, line, 0), text.encode("utf-8", "replace")
    for (path, line, block, which), held in scripts.items():
        name = f"{path}.{line}.{block}.{which}.sh"
        origin[name] = (path, line, 0)
        text = held[line] if line else "\n".join(held.get(row, "") for row in range(1, max(held) + 1))
        files[name] = text.encode("utf-8", "replace")
    return Laid(Package.build(files, meter=package.meter), origin, commands, frozenset(written)) if files else None


def _said(finding: Any, commands: list[str], lines: dict[str, set[int]], rows: tuple[str, ...]) -> bool:
    """Whether the file spells the command, or its address, on a line that the rule reports."""
    reported = [rows[line - 1] for line in lines.get(finding.location.path, ()) if 0 < line <= len(rows)]
    for command in commands:
        spelled = _ADDRESS.findall(command) if finding.rule_id == "SW-SKL-013" else [command]
        if spelled and all(any(text in row for row in reported) for text in spelled):
            return True
    return False


def and_resolved(detect: Callable[[Package], Iterator[Any]]) -> Callable[[Package], Iterator[Any]]:
    """A rule that reads the laid-out commands and programs too. A line has one finding, the most severe one."""
    @functools.wraps(detect)
    def both(package: Package) -> Iterator[Any]:
        laid = of(package) if getattr(package, "origin", None) is None or isinstance(package, SecondView) or package.decoded else None
        if laid is None:
            yield from detect(package)
            return
        own = list(detect(package))
        best: dict[tuple[str, int], Any] = {}
        for finding in detect(laid.package):
            path, line = laid.place(finding.location.path, finding.location.line)
            held = best.get((path, line))
            if path and (held is None or SEVERITY_RANK[finding.severity] < SEVERITY_RANK[held.severity]):
                best[path, line] = dataclasses.replace(finding, location=type(finding.location)(path, line))
        lines: dict[str, set[int]] = {}
        for finding in own:
            place = (finding.location.path, finding.location.line or 0)
            lines.setdefault(place[0], set()).add(place[1])
            other = best.pop(place, None)
            yield finding if other is None or place in laid.written or SEVERITY_RANK[other.severity] >= SEVERITY_RANK[finding.severity] else context.judged_by(other, finding.fail_severity())
        for place, finding in best.items():
            unit = package.file_at(place[0])
            if not _said(finding, laid.commands.get(place, []), lines, unit.lines if unit is not None else ()):
                yield finding
    return both
