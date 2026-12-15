"""Engine 1.35.0 (spec 5.4): command strings in JSON. A string a tool runs as a shell command is text the reading map had no row for:
every string of a `package.json`'s top-level `scripts` object (npm runs each with a shell; the install-time ones run without anyone
typing them) and every `command` of every hook of a file that holds `hooks` (an agent runs it when the event fires). Each string is
one `bash` unit of its own, in a text whose first row is the line of the string's key; a file that does not parse, is too deep, is
refused by the bounded reader or has a `scripts` that is no object is read by the floor (spec 3.5) string by string, so a form and a
sink on one line are never silent. The `scripts` of a `package.json` under `node_modules` are not read (the package reader keeps none, and a vendored
dependency's scripts are no part of the skill); hook documents are read wherever they are. Add-only (D108): nothing here removes a reading.

`sources(unit, package)` is the one entry point the reading map calls for each text file; `label(package, path, line)` is the
evidence prefix that says which kind of string a finding was read from."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from spellwarden_scan import agentconfig
from spellwarden_scan._json import Obj, Refused, load_json
from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import SEPARATOR, Package, TextFile
from spellwarden_scan.rules import environment, textmap

FILE_MAX = 10 * 1024 * 1024  # the package reader's text limit (an over-limit file is `unreadable` before it reaches here)
LIFECYCLE = frozenset(("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "prepack"))
_HOOKS_HINT = re.compile(r"hooks|\\u[0-9a-fA-F]{4}", re.IGNORECASE)
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
STRINGS_MAX = 4096  # quoted strings of a refused file read as shell, at most; the rest are filtered on words (spec 9: a budget, never a skip)
CHARS_MAX = 1 << 20  # and at most this many characters of them
_QUOTED = re.compile(r"['\"\\$`]")  # a character that shell quoting or expansion can hide a word behind
_LABELS = "json_command_labels"
# the commands the environment reader can read a whole-environment form from (its own list: `environment._FORM_NAMES`), as words
_FORM_WORD = re.compile(r"\b(?:" + "|".join(sorted(environment._FORM_NAMES)) + r")\b")
_OTHER_WORD = re.compile(r"\b(?:" + "|".join(sorted(environment._FORM_NAMES - {"env", "printenv"})) + r")\b")  # `env` has the floor's forms


def _name(unit: TextFile) -> str:
    return unit.path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()


def _under_node_modules(unit: TextFile) -> bool:
    return "node_modules" in unit.path.replace(SEPARATOR, "/").split("/")


def _note(package: Package, path: str, line: int, label: str) -> None:
    held: dict[tuple[str, int], list[str]] = package.shared.setdefault(_LABELS, {})
    labels = held.setdefault((path, line), [])
    if label not in labels:
        labels.append(label)


def label(package: Package, path: str, line: int) -> str:
    """The evidence prefix of a finding on `line` of `path` when that line holds a command string of a JSON file (`npm install-time
    script postinstall: `, `npm script build: `, `agent hook PreToolUse: `), else the empty string."""
    held = package.shared.get(_LABELS)
    labels = held.get((path, line)) if held else None
    return "; ".join(labels) + ": " if labels else ""


_JOINERS = ("&&", "||", "|", ";", "&", "(", "{", "then", "do", "else", "elif", "!")


def _one_row(text: str) -> str:
    """A command string in one row, so that every finding of it is on the line of its key (a row of a longer text would land on the
    lines after it): a backslash-newline is removed, a newline after an operator or a keyword that goes on is a blank, any other
    newline is `; `."""
    text = text.replace("\r\n", "\n").replace("\\\n", "")
    if "\n" not in text:
        return text
    rows = text.split("\n")
    out = rows[0]
    for row in rows[1:]:
        before = out.rstrip()
        out += (" " if before.endswith(_JOINERS) or not before else "; ") + row
    return out


def _unit(path: str, text: str, line: int, meter: Meter | None) -> Iterator[textmap.Source]:
    """One command string as a `bash` unit, through the long-line floor as every other text."""
    text, long_lines = textmap._without_long_lines(_one_row(text))
    yield textmap.Source(path, "bash", "bash", text, line, meter, "json")
    for row, found in long_lines:
        yield textmap.Source(path, "floor", "long", found, line + row, meter, "json")


def _floor(unit: TextFile, meter: Meter | None) -> Iterator[textmap.Source]:
    """The reading of a file with no tree: each string literal of each line, decoded as JSON says (an invalid escape is kept as
    written). A string that holds `env` (so `printenv`, `environ`, `process.env`) is a text of its own for the floor's loose forms of
    every language; a string that holds a command of the environment reader's list (`export -p`, `set`, `declare -x`,
    `compgen -e`) is read as shell by the reader itself, which has the forms of them (an error region falls to its floor). A string
    with a quote, a backslash, a dollar sign or a backtick is read as shell whatever it says (quoting hides a word from a filter on
    text), up to a budget (`STRINGS_MAX`, `CHARS_MAX`); past it, and for a plain string, the words decide. A plain string that holds
    none of the words can hold no whole-environment form and is not kept."""
    strings = chars = 0
    for number, line in enumerate(unit.lines, start=1):
        if meter is not None:
            meter.tick(len(line) + 1, unit.path)
        for found in _STRING.finditer(line):
            body = found.group(1)
            if "\\" in body:
                try:
                    body = json.loads(f'"{body}"')
                except ValueError:
                    pass
            if "env" in body:
                yield textmap.Source(unit.path, "floor", "long", _one_row(body), number, meter, "json")
            if _QUOTED.search(body) and strings < STRINGS_MAX and chars + len(body) <= CHARS_MAX:
                strings += 1  # quoting hides words from a filter on text: the tree of the reader reads the string
                chars += len(body)
                yield from _unit(unit.path, body, number, meter)
            elif _OTHER_WORD.search(body):
                yield from _unit(unit.path, body, number, meter)


def _parse(unit: TextFile, meter: Meter | None) -> Any:
    """The bounded reader's tree of the file, None when it refuses it."""
    if meter is not None:
        meter.tick(len(unit.text) + 1, unit.path)
    try:
        return load_json(unit.text.encode("utf-8", "replace"), strict=False, max_depth=agentconfig.MAX_DEPTH, max_bytes=FILE_MAX)
    except (Refused, RecursionError):
        return None


def _scripts(unit: TextFile, root: Any, package: Package) -> Iterator[textmap.Source] | None:
    """The `scripts` strings of a parsed `package.json`, None when `scripts` is present but no object (the floor reads the file)."""
    scripts = root.get("scripts") if isinstance(root, Obj) else None
    if scripts is None:
        return iter(())
    if not isinstance(scripts, Obj):
        return None

    def each() -> Iterator[textmap.Source]:
        for key, value in scripts.items():
            if not isinstance(value, str):
                continue
            line = scripts.lines[key]
            kind = "npm install-time script" if key in LIFECYCLE else "npm script"
            _note(package, unit.path, line, f"{kind} {key}")
            yield from _unit(unit.path, value, line, package.meter)
    return each()


def _hooks(unit: TextFile, package: Package) -> tuple[Iterator[textmap.Source], bool]:
    """The hook commands of a file that holds `hooks`, and whether the floor must read the file too: the document is refused, or it
    holds more hooks than the document reader keeps (`agentconfig.MAX_HOOKS`)."""
    document = agentconfig.parse_document("hooks", unit.path, unit.text.encode("utf-8", "replace"))

    def each() -> Iterator[textmap.Source]:
        for hook in document.hooks:
            _note(package, unit.path, hook.line, f"agent hook {hook.event}")
            yield from _unit(unit.path, hook.command, hook.line, package.meter)
    return each(), document.error is not None


def sources(unit: TextFile, package: Package) -> Iterator[textmap.Source]:
    """The command strings of `unit` as `Source`s, in the order of the file; nothing for a file that is neither a `package.json` nor
    holds `hooks`, nor for the `scripts` of a `package.json` under `node_modules` (hook documents are read wherever they are). Linear in the text; the scan's meter weighs every file it parses."""
    name = _name(unit)
    if not name.endswith(".json"):
        return
    meter = package.meter
    manifest = name == "package.json" and not _under_node_modules(unit)  # a vendored manifest's scripts are no part of the skill
    if not manifest and _HOOKS_HINT.search(unit.text) is None:
        return
    root = _parse(unit, meter)
    if root is None:  # a file the reader refuses: every file that passed the gate has its strings read by the floor
        yield from _floor(unit, meter)
        return
    floor = manifest and not isinstance(root, Obj)
    readings: list[Iterator[textmap.Source]] = []
    if manifest and isinstance(root, Obj):
        scripts = _scripts(unit, root, package)
        if scripts is None:
            floor = True
        else:
            readings.append(scripts)
    if isinstance(root, Obj) and "hooks" in root:
        hooks, refused = _hooks(unit, package)
        readings.append(hooks)
        floor = floor or refused
    if floor:
        yield from _floor(unit, meter)
    for reading in readings:
        yield from reading
