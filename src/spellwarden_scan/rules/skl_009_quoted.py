"""SW-SKL-009, an unpinned scoped npm name behind quotes (engine 1.40.0): one add-only unit, kept apart from `rules/skill.py`.

The older reading of SW-SKL-009 (`skill._skl_009`) is untouched: this unit runs after it, over the same commands, and gives a
finding for a line the older reading left without one when the same line without its quote characters names an unpinned scoped
npm package to install or run. Nothing the older reading reports changes, so a withdrawal is deleting this module and the one call
in `scan.py`.

How a line is read: the first `npm install`, `npm i`, `npm add`, `yarn add` or `pnpm add` is found in the line as written, as
the older reading finds it (a quoted command word such as `npm "install"` is not read); from the text after it the quote
characters (`"`, `'`, a backtick), the backslash, the caret (the escape character of `cmd.exe`) and a `$` that stands right
before a quote are removed, and what is left is split at white space; a word counts when it is `@scope/name` with no version, no
deeper path and no archive suffix and ends or is followed by one of `; | & < > ( ) ,`. When no word of an install counts and the
line has `npx`, its first word that is no option is read the same way, unless the same file installs that package. One finding
per file, family (`npm`, `npx`) and package: a line gives one when one of its names is not among those the older reading kept
for the file (read again from its lines, never from its findings, which hold words as written) or the unit already reported. The
expressions use possessive repeats over classes that do not overlap, so the reading is linear in the length of a line. Pure: no
input or output."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Iterator

from spellwarden_scan.model import Finding
from spellwarden_scan.package import CodeBlock, Package, TextFile
from spellwarden_scan.rules import named_sources, rows
from spellwarden_scan.rules.skill import _NPM, _NPM_INSTALLS, _NPX, TITLES, _args, _finding, commands_with

RULE_ID = "SW-SKL-009"
_STRIP = re.compile(r"\$(?=[\"'])|[\"'`\\^]")
_STOP = r";|&<>(),"
_SCOPED = re.compile(r"@[^/@\s" + _STOP + r"]++/[^/@\s" + _STOP + r"]++(?=$|[" + _STOP + r"])")
_ARCHIVE = (".tgz", ".whl", ".tar.gz")


def _scoped(word: str) -> str | None:
    match = _SCOPED.match(word)
    if match is None:
        return None
    name = match.group(0)
    return None if name.endswith(_ARCHIVE) else name


def names_of(line: str, bins: frozenset[str]) -> tuple[str, frozenset[str]] | None:
    """`(family, names)` the line names, read as the module's docstring says, or None. `bins` are the packages the file installs
    (a name `npx` runs from them is a local binary, as in the older reading)."""
    if (match := _NPM.search(line)) is not None:
        found = frozenset(name for word in _STRIP.sub("", match.group(3)).split() if (name := _scoped(word)) is not None)
        if found:
            return "npm", found
    if (match := _NPX.search(line)) is not None:
        first = next((word for word in _STRIP.sub("", match.group(1)).split() if not word.startswith("-")), None)
        if first is not None and (name := _scoped(first)) is not None and name not in bins:
            return "npx", frozenset({name})
    return None


def bare_lines(unit: TextFile | CodeBlock, *matchers: re.Pattern[str]) -> Iterator[str]:
    """The lines of a unit without their quote characters in which one of `matchers` can match."""
    held = unit.__dict__.get("_bare_lines")
    if held is None:
        lines = _STRIP.sub("", "\n".join(rows.lines_of(unit)[0])).split("\n")  # a line holds no line break, and no character goes because of one
        held = unit.__dict__["_bare_lines"] = lines, rows.Rows(lines)
    return map(held[0].__getitem__, held[1].holding(*matchers))


def _bins(units) -> frozenset[str]:
    """The package names a file installs, read with the quotes removed (`npx` of one of them runs a local binary)."""
    names: set[str] = set()
    for unit in units:
        for line in bare_lines(unit, _NPM_INSTALLS):
            for match in _NPM_INSTALLS.finditer(line):
                for token in _args(match.group(1)):
                    if not token.startswith("-"):
                        names.add("@" + token[1:].split("@", 1)[0] if token.startswith("@") else token.split("@", 1)[0])
    return frozenset(names)


def quoted_findings(package: Package, older: frozenset[tuple[str, int | None]],
                    tick: Callable[[int, str], None] | None = None) -> Iterator[Finding]:
    """The unit's findings on `package`, in reading order. `older` holds the `(path, line)` of every SW-SKL-009 finding the older
    readings kept in the result: a line in it is never given a second finding, but the names it reads count as reported for its
    file and family. `tick(weight, path)` is the scan's time meter, called with the characters of each command read."""
    units = package.scripts()
    by_path: dict[str, list] = {}
    for unit in units:
        by_path.setdefault(unit.path, []).append(unit)
    bins = {path: _bins(group) for path, group in by_path.items()}
    reported: dict[tuple[str, str], set[str]] = {}
    for unit in units:
        for path, number, line in commands_with(unit, _NPM, _NPX) if older else ():
            if (path, number) in older and (read := names_of(line, bins[path])) is not None:
                reported.setdefault((path, read[0]), set()).update(read[1])
    for unit in units:
        for path, number, line in commands_with(unit, _NPM, _NPX):
            if tick is not None:
                tick(len(line) + 1, path)
            if (path, number) in older or (read := names_of(line, bins[path])) is None:
                continue
            family, names = read
            seen = reported.setdefault((path, family), set())
            if names <= seen:
                continue
            seen |= names
            found = _finding(RULE_ID, "low", TITLES[RULE_ID], path, number, line)
            yield dataclasses.replace(found, lowered_from="medium") if named_sources.other_npm(package, line, family) else found
