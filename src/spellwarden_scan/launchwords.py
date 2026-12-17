"""The packages of npm and PyPI a server entry names at one exact version, for the advisory check (1.37.0): those its launch lines
start (`rules.config.launched_packages`), and every word of its command, its arguments and the scripts inside them that is a
package at one version, whatever program reads the word. An option, a wrapper or a launcher the scanner does not know therefore
hides no package that is written out. Pure, and linear in the text: a word is read once and then looked up among the listed
packages, never compared with each of them.

The forms of a word: `name@version`, `alias@npm:name@version` and `npm:name@version`; a Python requirement (`name==version`, with
blanks and extras); a range that admits one version only (`>=1.2.3 <=1.2.3`, `^0.0.3`); and the file names of the registries
(`/name/-/name-1.2.3.tgz`, a wheel, a source archive), alone or at the end of an address. The word has to be the whole name: `a`
is not read in `my-a@1.0.0`, `@scope/a@1.0.0` or `owner/a@1.0.0`."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidSdistFilename, InvalidWheelFilename, parse_sdist_filename, parse_wheel_filename

from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.model import McpServerEntry
from spellwarden_scan.rules.config import launched_packages
from spellwarden_scan.shellwords import sh_tokens
from spellwarden_scan.versions import pep440_key, semver_key

Package = tuple[str, str, str]  # (ecosystem, name, version)
_DEPTH = 6  # scripts inside scripts
_WORD_MAX = 4096  # characters of one word; no name and version is longer, and no address of a package file
_NPM_NAME = r"(?:@[A-Za-z0-9~_][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_][A-Za-z0-9._~-]*"
_NPM = re.compile(rf"({_NPM_NAME})@(.+)", re.S)
_NPM_ALIAS = re.compile(rf"(?:{_NPM_NAME}@)?npm:/?", re.I)
_PYPI = re.compile(r"\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\[\]]*\]\s*)?(.*)", re.S)
_PLAIN = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]*")  # also a version PEP 440 does not read, compared as written
_ASSIGNED = re.compile(r"(?<![=!<>~])=(?!=)")
_SCRIPT = re.compile(r"[\s;&|()\"']")
_COMPARATOR = re.compile(r"(>=|<=|>|<|=|\^)?\s*v?=?([0-9][0-9A-Za-z.+-]*)(?:\s+|$)")
_RANGE_PART = re.compile(r"\s*(?:\|\||-(?=\s)|(?:[<>]=?|[~^=])?\s*v?(?:[0-9][0-9A-Za-z.+-]*|[xX*])(?=[\s|]|$))")
_HYPHEN = re.compile(r"\s*(\S+)\s+-\s+(\S+)\s*")
_AT_DIGIT = re.compile(r"-(?=[0-9])")
_BRACKETS = "[]{}()`"
_PROGRAM_END = (".exe", ".cmd", ".js")
_NODE = frozenset({"npx", "npm", "pnpm", "pnpx", "yarn", "bun", "bunx", "node", "deno", "corepack", "npx-cli", "npm-cli"})
_PYTHON = re.compile(r"uvx?|pipx|pip[0-9.]*|py|python[0-9.]*")


def pinned_packages(entry: McpServerEntry) -> tuple[Package, ...]:
    """Every `(ecosystem, name, version)` the entry names at an exact version, each once. A launch that may hide the guard
    (`guardline.hidden_guard`) is read by its words only."""
    found: dict[Package, None] = {}
    if not (entry.command and hidden_guard(entry.command, entry.args)):
        for package in launched_packages(entry):
            # an alias (`other@npm:name@1.2.3`) is the package it names, which the words give
            if package.version is not None and package.ecosystem != "docker" and "@" not in package.name[1:]:
                found[(package.ecosystem, package.name, package.version)] = None
    for package in word_packages([entry.command or "", *entry.args]):
        found[package] = None
    return tuple(found)


def word_packages(texts: Sequence[str]) -> Iterator[Package]:
    """The packages the words of a command line name (the module docstring). `name@version` is a package of npm after a program
    that reads npm, one of PyPI after a program that reads PyPI, and may be either when the line has both or neither."""
    units = list(dict.fromkeys(_units(texts)))
    programs = {_program(unit) for unit in units}
    node = not programs.isdisjoint(_NODE)
    python = any(_PYTHON.fullmatch(program) for program in programs)
    npm, pypi = node or not python, python or not node
    for unit in units:
        for word in _readings(unit):
            yield from _read(word, npm, pypi)


def _units(texts: Sequence[str]) -> Iterator[str]:
    """Each text, and every word of a text that is a script, down to the words of a script that is a word of one."""
    pending = [text for text in texts if text]
    seen = set(pending)
    for depth in range(_DEPTH):
        inner: list[str] = []
        for text in pending:
            if len(text) <= _WORD_MAX:
                yield text
            if _SCRIPT.search(text) is None or _is_range(text):
                continue
            words = sh_tokens(text, operators=True)
            if depth == 0 and "\\" in text:  # a Windows path, whose separators a shell would read as escapes
                words += sh_tokens(text.replace("\\", "/"), operators=True)
            for word in words:
                if word and word not in seen:
                    seen.add(word)
                    inner.append(word)
        pending = inner
    for text in pending:
        if len(text) <= _WORD_MAX:
            yield text


def _is_range(text: str) -> bool:
    """Whether the text is one package of npm with a range of several parts (`name@1.0.0 || 2.0.0`), which is no script."""
    named = _NPM.fullmatch(text.strip()) if len(text) <= _WORD_MAX else None
    if named is None:
        return False
    spec, position = named.group(2), 0
    while position < len(spec):
        part = _RANGE_PART.match(spec, position)
        if part is None:
            return False
        position = part.end()
    return True


def _program(unit: str) -> str:
    name = unit.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return next((name[:-len(end)] for end in _PROGRAM_END if name.endswith(end)), name)


def _readings(unit: str) -> Iterator[str]:
    """The unit, the value of `--option=value` and `NAME=value`, the value glued to a one-letter option, the parts of a list."""
    words = [unit]
    assigned = _ASSIGNED.search(unit)
    if assigned is not None:
        words.append(unit[assigned.end():])
    if unit[:1] == "-" and unit[1:2] not in ("", "-"):
        words.append(unit[2:])
    for word in words:
        yield word
        if word.strip(_BRACKETS) != word:
            yield word.strip(_BRACKETS)
        if "," in word:
            yield from (part.strip(_BRACKETS) for part in word.split(","))


def _read(word: str, npm: bool, pypi: bool) -> Iterator[Package]:
    word = word.strip()
    alias = _NPM_ALIAS.match(word)
    if alias is not None:
        named = _NPM.fullmatch(word[alias.end():])
        if named is not None:
            spec = named.group(2)
            version = _npm_version(spec) or _npm_version(spec.partition("/")[0])  # `npm:name@1.2.3/sub/path`
            if version is not None:
                yield "npm", named.group(1), version
        return
    named = _NPM.fullmatch(word) if npm else None
    if named is not None:
        version = _npm_version(named.group(2))
        if version is not None:
            yield "npm", named.group(1), version
    required = _PYPI.fullmatch(word)
    if required is not None:
        name, rest = required.groups()
        if pypi and rest[:1] == "@" and _PLAIN.fullmatch(rest[1:]):
            yield "PyPI", name, rest[1:]
        version = _pypi_version(rest)
        if version is not None:
            yield "PyPI", name, version
    yield from _file(word)


def _file(word: str) -> Iterator[Package]:
    """The package of a registry's file name, alone, at the end of a path or of an address."""
    address = "://" in word
    path = re.split(r"[?#]", word, maxsplit=1)[0] if address else word.partition("#")[0]
    path = path.replace("\\", "/")
    lower = path.lower()
    if lower.endswith(".tgz"):
        parts = re.sub("%2f", "/", re.sub("%40", "@", path, flags=re.I), flags=re.I).split("/")
        base = parts[-1][:-4].removeprefix("file:").replace("%2B", "+").replace("%2b", "+")
        if len(parts) >= 3 and parts[-2] == "-":
            name = parts[-3]
            version = base[len(name) + 1:]
            if name and base.startswith(name + "-") and semver_key(version) is not None:
                scope = parts[-4] if len(parts) >= 4 and parts[-4][:1] == "@" else ""
                yield "npm", f"{scope}/{name}" if scope else name, version
        elif not address:
            for dash in _AT_DIGIT.finditer(base):
                if semver_key(base[dash.end():]) is not None and re.fullmatch(_NPM_NAME, base[:dash.start()]):
                    yield "npm", base[:dash.start()], base[dash.end():]
                    break
        return
    name = path.rsplit("/", 1)[-1].replace("%2B", "+").replace("%2b", "+")
    try:
        if lower.endswith(".whl"):
            project, version, _build, _tags = parse_wheel_filename(name)
            yield "PyPI", str(project), str(version)
        elif lower.endswith((".tar.gz", ".zip")) and (not address or "/packages/" in path):
            project, version = parse_sdist_filename(name)
            yield "PyPI", str(project), str(version)
    except (InvalidWheelFilename, InvalidSdistFilename):
        return


def _pypi_version(rest: str) -> str | None:
    """The one version the specifiers of a requirement admit, else None."""
    spec = rest.partition(";")[0].strip()
    if spec[:1] == "(" and spec[-1:] == ")":
        spec = spec[1:-1]
    parts = [part.strip() for part in spec.split(",") if part.strip()]
    if not parts or parts[0][:1] not in ("=", "<", ">", "!", "~"):
        return None
    exact = next((part for part in parts if part.startswith("==")), None)
    if exact is not None:
        version = exact.lstrip("=").strip()
        if pep440_key(version) is None and _PLAIN.fullmatch(version) is None:
            return None
        others = [part for part in parts if part is not exact]
        return version if not others or _admits(others, version) else None
    bounds = {part[:2]: part[2:].strip() for part in parts}
    low, high = pep440_key(bounds.get(">=", "")), pep440_key(bounds.get("<=", ""))
    return bounds[">="] if low is not None and low == high and _admits(parts, bounds[">="]) else None


def _admits(parts: Sequence[str], version: str) -> bool:
    if pep440_key(version) is None:
        return False
    try:
        return SpecifierSet(",".join(parts)).contains(version, prereleases=True)
    except InvalidSpecifier:
        return False


def _npm_version(spec: str) -> str | None:
    """The one version an npm range admits, else None: every alternative of the range has to admit that version only."""
    if semver_key(spec) is not None:
        return spec
    if len(spec) > 256:
        return None
    found: dict[tuple, str] = {}
    for alternative in spec.split("||"):
        version = _single(alternative.strip())
        key = semver_key(version) if version is not None else None
        if key is None:
            return None
        found.setdefault(key, version)
    return next(iter(found.values())) if len(found) == 1 else None


def _single(text: str) -> str | None:
    """The version that one comparator set admits, else None."""
    hyphen = _HYPHEN.fullmatch(text)
    if hyphen is not None:
        text = f">={hyphen.group(1)} <={hyphen.group(2)}"
    lows, highs, position = [], [], 0
    while position < len(text):
        match = _COMPARATOR.match(text, position)
        if match is None:
            return None
        operator, version = match.group(1) or "=", match.group(2)
        key = semver_key(version)
        if key is None:
            return None
        major, minor, patch, released, pre = key
        if operator == "^":
            if (major, minor) != (0, 0) or not released:
                return None
            operator = "="
        if operator in ("=", ">="):
            lows.append((key, version))
        if operator in ("=", "<="):
            highs.append(key)
        if operator == ">":
            if not released:
                return None
            lows.append(((major, minor, patch + 1, 1, ()), f"{major}.{minor}.{patch + 1}"))
        if operator == "<":
            if not patch or (not released and pre != ((0, 0, ""),)):  # npm writes `<1.2.4-0` for "below 1.2.4"
                return None
            highs.append((major, minor, patch - 1, 1, ()))
        position = match.end()
    if not lows or not highs:
        return None
    key, version = max(lows, key=lambda row: row[0])
    return version if key == min(highs) else None


__all__ = ["Package", "pinned_packages", "word_packages"]
