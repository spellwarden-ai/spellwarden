"""SW-SKL-009, plain npm spellings the older readings miss (engine 1.41.0): one add-only unit, kept apart from `rules/skill.py` and
from the unit of 1.40.0 (`rules/skl_009_quoted.py`).

The older reading (`skill._skl_009`) and the unit of 1.40.0 are untouched: this unit runs after both, over the same commands, and
gives a finding for a line they left without one when the line, with its quote characters removed, installs or runs an npm package
with no version or with an open one. Nothing they report changes, so a withdrawal is deleting this module and the one call in
`scan.py`.

How a line is read, with the same quote characters removed as in 1.40.0 (`"`, `'`, a backtick, a backslash, a caret and a `$` right
before a quote). An install is `npm`, then white space and options, then `install`, `i` or `add`; or `yarn` or `pnpm`, then the
same, then `add`. An option is a word that starts with `-`; `--prefix`, `--registry`, `--loglevel`, `--cache`, `--userconfig`,
`--workspace`, `--filter`, `--dir`, `--cwd`, `--tag`, `-w`, `-C` and `-F` take the next word with them. The program must not follow a
word character, `.`, `/`, `@` or `-`. The words of an install end at `;`, `|`, `&`, `(`, `)`, `<`, `>`, `#` or the end of the line; a
number right before `<` or `>` is a file descriptor and no package. What an `@` right before `<`, `>`, `(` or `&lt;` means is decided
on the line as written, before its quote characters go (`_marked`): inside a quote its word opened, or escaped, `<` and `>` start a
version range (`"foo@>=1"`); `foo@<version>`, `foo@&lt;version&gt;` and `foo@(version)` are placeholders; anything else is what a shell
makes of it, a redirection after a name with an open version (`foo@>log`). A word counts when the whole of it is a package name (`name` or
`@scope/name`) with no version or with an open one (`@`, `@*`, `@x`, `@X`), alone or behind `alias@npm:`; a path, an address, an
archive, `owner/repo`, a variable and any other version or tag do not. When no install of the line counts, the first word after
each `npx` is read the same way, unless the same file installs that package, in any version.

One finding per file, family (`npm`, `npx`) and package, with a set of names of its own: the names read on every line of the file that
has a finding of the older readings, and those of this unit's earlier lines. A line gives a finding when one of its names is not
among them. The expressions use possessive repeats over classes that do not overlap, and the options after a program are read once,
also when the value of one is a program's name again (`npm -C npm -C npm`), so the reading is linear in the length of a line.
Pure: no input or output."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Iterator

from spellwarden_scan.model import Finding
from spellwarden_scan.package import CodeBlock, Package, TextFile
from spellwarden_scan.rules import named_sources, rows
from spellwarden_scan.rules.skill import TITLES, _finding, logical_commands
from spellwarden_scan.rules.skl_009_quoted import _STRIP
from spellwarden_scan.rules.skl_009_quoted import _bins as _installed_by_older

RULE_ID = "SW-SKL-009"
_VALUED = r"(?:--(?:prefix|registry|loglevel|cache|userconfig|workspace|filter|dir|cwd|tag)|-[wCF])"
_PROGRAM = re.compile(r"(?<![\w./@-])(?:(npm)|yarn|pnpm)(?=\s)", re.IGNORECASE)
# case counts in an option: `-F` and `-C` take a value, `-f` (force) does not
_GAP = re.compile(r"(?:\s++(?:" + _VALUED + r"\s++[^\s;|&<>(),-][^\s;|&<>(),]*+|-[^\s;|&<>(),]++))*+\s*+")
_INSTALL = re.compile(r"(?:install|i|add)(?=\s)([^;|&()<>#\n]*+)([<>])?", re.IGNORECASE)
_ADD = re.compile(r"add(?=\s)([^;|&()<>#\n]*+)([<>])?", re.IGNORECASE)
_NPX = re.compile(r"(?<![\w./@-])npx\s([^;|&()<>#\n]*+)([<>])?", re.IGNORECASE)
_NAME = r"(?:@[a-z0-9~_][\w.~-]*+/)?[a-z0-9~_][\w.~-]*+"
_WORD = re.compile(r"(?:" + _NAME + r"@npm:)?(" + _NAME + r")(@[*xX]?)?", re.IGNORECASE)
_WITH_VERSION = re.compile(r"(?:" + _NAME + r"@npm:)?(" + _NAME + r")(?:@.*)?", re.IGNORECASE | re.DOTALL)
_AT = re.compile(r"@([\\\"']?[<>]|(?=\(|&lt;))")
_PLACEHOLDER = re.compile(r"\(|<[\w .-]{1,40}>|&lt;[\w .-]{1,40}&gt;")
_LONGEST = 450  # characters looked at before an `@`: an alias and a name, each at most 214 characters in the npm registry
_ARCHIVE = (".tgz", ".whl", ".tar.gz")
_TAKES_VALUE = re.compile(_VALUED + r"\Z")


def _name(word: str) -> str | None:
    """The package a word names, in lower case, when the whole word is a name with no version or an open one."""
    match = _WORD.fullmatch(word)
    return None if match is None or word.endswith(_ARCHIVE) else match.group(1).lower()


def _any_name(word: str) -> str | None:
    """The package a word names, in lower case, with any version or none."""
    match = _WITH_VERSION.fullmatch(word)
    return None if match is None or word.endswith(_ARCHIVE) else match.group(1).lower()


def _words(rest: str) -> Iterator[str]:
    """The words of `rest` that are no option and no value of one."""
    skip = False
    for word in rest.split():
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = _TAKES_VALUE.match(word) is not None
        else:
            yield word


def _cut(rest: str, stop: str | None) -> list[str]:
    """The words of `rest`, the words before the `<` or `>` that ends them, without a file descriptor right before it."""
    words = list(_words(rest))
    if stop and words and words[-1].isdigit() and not rest[-1:].isspace() and rest.split()[-1] == words[-1]:
        words.pop()  # `2>/dev/null`
    return words


def _read_at(at: re.Match[str]) -> str:
    """What stands for an `@` right before a `<`, `>`, `(` or `&lt;`: `@=`, which is no open version, for a placeholder and for a version
    range (whose `<` or `>` goes, so the words after the range are read), and the text as it is for a redirection. The quotes are those
    of the word itself: `sh -c 'npm install foo@>log'` holds a redirection."""
    line, start, after = at.string, at.start(), at.group(1)
    if _PLACEHOLDER.match(line, start + 1):
        return "@=" + after
    if not after:
        return "@"  # `foo@&lt;` with no placeholder behind it
    word = line[max(0, start - _LONGEST):start].split()
    before = word[-1] if word and not line[start - 1].isspace() else ""
    if after[0] in "\"'":
        is_range = before.count(after[0]) % 2 == 0  # `foo@"<2"` opens a quote, `"foo@">log` closes one
    else:
        is_range = after[0] == "\\" or before.count('"') % 2 == 1 or before.count("'") % 2 == 1
    return "@=" if is_range else at.group()


def _marked(line: str) -> str:
    """`line` without its quote characters, each `@` before a `<`, `>`, `(` or `&lt;` read as `_read_at` says."""
    return _STRIP.sub("", _AT.sub(_read_at, line))


def _installs(line: str) -> Iterator[re.Match[str]]:
    """The installs of a line, left to right, none inside the words of another. A program inside the options of the one before it ends
    where one of their words ends, so its own options end at the same place (`stop`) and are not read again."""
    stop = done = 0
    for program in _PROGRAM.finditer(line):
        if program.start() < done:
            continue
        if program.end() > stop:
            stop = _GAP.match(line, program.end()).end()
        match = (_INSTALL if program.group(1) else _ADD).match(line, stop)
        if match is not None:
            done = match.end()
            yield match


def _installed(line: str, read: Callable[[str], str | None] = _name) -> frozenset[str]:
    """The names `read` gives for the words of the installs of a line (as `_marked` gives it)."""
    return frozenset(name for match in _installs(line) for word in _cut(match.group(1), match.group(2)) if (name := read(word)) is not None)


def names_of(line: str, bins: frozenset[str] = frozenset()) -> tuple[str, frozenset[str]] | None:
    """`(family, names)` the line names, read as the module's docstring says, or None. `bins` are the packages the file installs
    (a name `npx` runs from them is a local binary, as in the older reading), in lower case."""
    line = _marked(line)
    if found := _installed(line):
        return "npm", found
    names = set()
    for match in _NPX.finditer(line):
        word = next(iter(_cut(match.group(1), match.group(2))), None)
        if word is not None and (name := _name(word)) is not None and name not in bins:
            names.add(name)
    return ("npx", frozenset(names)) if names else None


def _naming(unit: TextFile | CodeBlock, *matchers: re.Pattern[str]) -> Iterator[tuple[str, int, str]]:
    """The commands of a unit that can name a program of `matchers` once their quote characters are gone. What `_marked` puts beside an `@` joins no word."""
    held = unit.__dict__.get("_bare_commands")
    if held is None:
        commands = list(logical_commands(unit))
        held = unit.__dict__["_bare_commands"] = commands, rows.Rows([_STRIP.sub("", text) for _path, _number, text in commands])
    return map(held[0].__getitem__, held[1].holding(*matchers))


def _bins(units: list) -> frozenset[str]:
    """The packages a file installs: what the older reading counts as installed, and what this unit reads as an install, in any
    version."""
    names = {name.lower() for name in _installed_by_older(units)}
    for unit in units:
        for _path, _number, line in _naming(unit, _PROGRAM):
            names |= _installed(_marked(line), _any_name)
    return frozenset(names)


def plain_findings(package: Package, older: frozenset[tuple[str, int | None]],
                   tick: Callable[[int, str], None] | None = None) -> Iterator[Finding]:
    """The unit's findings on `package`, in reading order. `older` holds the `(path, line)` of every SW-SKL-009 finding the older
    reading and the unit of 1.40.0 gave, kept in the result or left out by a cap: a line in it is never given a second finding, but
    the names it reads count as reported for its file and family. `tick(weight, path)` is the scan's time meter, called with the
    characters of each command read."""
    units = package.scripts()
    by_path: dict[str, list] = {}
    for unit in units:
        by_path.setdefault(unit.path, []).append(unit)
    bins = {path: _bins(group) for path, group in by_path.items()}
    reported: dict[tuple[str, str], set[str]] = {}
    for unit in units:
        for path, number, line in _naming(unit, _PROGRAM, _NPX) if older else ():
            if (path, number) in older and (read := names_of(line, bins[path])) is not None:
                reported.setdefault((path, read[0]), set()).update(read[1])
    for unit in units:
        for path, number, line in _naming(unit, _PROGRAM, _NPX):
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
