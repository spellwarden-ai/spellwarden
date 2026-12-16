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
from spellwarden_scan._json import _SURROGATE, Arr, Obj, Reader, Refused, load_json
from spellwarden_scan.deadline import Meter
from spellwarden_scan.model import shell_quoted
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
    yield textmap.Source(path, "bash", "bash", text, line, meter, "json", exact_floor=True)
    for row, found in long_lines:
        yield textmap.Source(path, "floor", "long", found, line + row, meter, "json", exact_floor=True)


class _Both(Obj):
    """An object of the tolerant reading: the first value of each key as `Obj` holds it, and every later value of a key that is
    there twice in `extra`, as `(key, value, line)`."""

    __slots__ = ("extra",)


def _pairs(node: Obj) -> Iterator[tuple[str, Any, int]]:
    """`(key, value, line)` of every pair of an object, a key that is there twice included (each of its values)."""
    for key, value in node.items():
        yield key, value, node.lines[key]
    yield from getattr(node, "extra", ())


_ESCAPE = re.compile(r"\\([\s\S])")   # an escape pair; one JSON does not know (`\q`) is kept as written
_QUOTED_STRING = re.compile(r'"(?:[^"\\]|\\[\s\S])*"')
_CONSTANTS = ("NaN", "-Infinity", "Infinity")


class _Tolerant(Reader):
    """The reading of a file the bounded reader refuses for what JSON readers disagree on (1.35.0 release census): a key that is
    there twice keeps every value, `NaN` and `Infinity` are values, an invalid escape or a control character in a string is kept
    as written and a lone surrogate is U+FFFD. Every string is read, so the file is read whole: only its command strings are shell.
    The depth bound, the size bound and every other refusal of the bounded reader stay (the file is then read by the floor)."""

    def value(self, depth: int) -> Any:
        self.skip()
        for word in _CONSTANTS:
            if self.text.startswith(word, self.pos):
                self.pos += len(word)
                return None
        return super().value(depth)

    def string(self) -> str:
        try:
            return super().string()
        except Refused:
            found = _QUOTED_STRING.match(self.text, self.pos)
            if found is None:
                raise
            self.pos = found.end()
            raw = _ESCAPE.sub(lambda pair: pair.group() if pair.group(1) in '"\\/bfnrtu' else "\\" + pair.group(), found.group()[1:-1])
            try:
                text = json.loads(f'"{raw}"', strict=False)
            except ValueError:
                text = raw
            return _SURROGATE.sub("\ufffd", text)

    def obj(self, depth: int) -> Obj:
        if depth > self.max_depth:
            raise Refused("too_deep")
        result = _Both()
        result.line, result.lines, result.extra = self.line(self.pos), {}, []
        self.pos += 1
        self.skip()
        if self.peek() == "}":
            self.pos += 1
            return result
        while True:
            self.skip()
            if self.peek() != '"':
                raise Refused("not_json")
            key_line = self.line(self.pos)
            key = self.string()
            self.skip()
            if self.peek() != ":":
                raise Refused("not_json")
            self.pos += 1
            value = self.value(depth)
            if key in result:
                result.extra.append((key, value, key_line))
            else:
                result[key] = value
                result.lines[key] = key_line
            self.skip()
            char = self.peek()
            if char == "}":
                self.pos += 1
                return result
            if char != ",":
                raise Refused("not_json")
            self.pos += 1
            self.skip()
            if self.peek() == "}":  # a trailing comma, as the lenient reader takes it
                self.pos += 1
                return result


def _tolerant(unit: TextFile, meter: Meter | None) -> Any:
    """The tolerant reading of a file the bounded reader refused (`_Tolerant`), None when it refuses it too."""
    if meter is not None:
        meter.tick(len(unit.text) + 1, unit.path)
    text = unit.text[1:] if unit.text.startswith("\ufeff") else unit.text
    if len(text) > FILE_MAX:
        return None
    reader = _Tolerant(text, strict=False, max_depth=agentconfig.MAX_DEPTH)
    try:
        value = reader.value(0)
        reader.skip()
    except (Refused, RecursionError):
        return None
    return value if reader.pos == len(text) else None


def _tolerant_hooks(root: Obj) -> list[tuple[str, str, int]] | None:
    """`(event, command, line)` of every hook command of a tolerant reading, as `agentconfig` reads hooks (a nested `hooks` object
    and the events beside it) with every value of a key that is there twice; a hook whose every `type` is another than `command` is
    no command. None when there are more than `agentconfig.MAX_HOOKS` (the floor reads the file). Iterative, in document order."""
    found: list[tuple[str, str, int]] = []
    pending = [value for key, value, _line in _pairs(root) if key == "hooks"]
    index = 0
    while index < len(pending):
        events = pending[index]
        index += 1
        if not isinstance(events, Obj):
            continue
        for event, groups, _line in _pairs(events):
            if event == "hooks" and isinstance(groups, Obj):
                pending.append(groups)
                continue
            for group in groups if isinstance(groups, Arr) else ():
                for key, hooks, _line in _pairs(group) if isinstance(group, Obj) else ():
                    for hook in hooks if key == "hooks" and isinstance(hooks, Arr) else ():
                        if not isinstance(hook, Obj):
                            continue
                        types = [kind for name, kind, _line in _pairs(hook) if name == "type"]
                        if types and "command" not in types:
                            continue
                        args = tuple(item for name, value, _line in _pairs(hook) if name == "args" and isinstance(value, Arr)
                                     for item in value if isinstance(item, str))
                        for name, command, line in _pairs(hook):
                            if name == "command" and isinstance(command, str):
                                found.append((event, _with_args(command, args), line))
                                if len(found) > agentconfig.MAX_HOOKS:
                                    return None
    return sorted(found, key=lambda hook: hook[2])


def _tolerant_reading(unit: TextFile, root: Any, manifest: bool, package: Package) -> Iterator[textmap.Source]:
    """The command strings of a tolerant reading: every `scripts` string of a `package.json` (each value of a key that is there
    twice), every hook command; the floor reads the file too where `scripts` is no object or there are more hooks than the reader
    keeps, as for a file the bounded reader reads."""
    meter = package.meter
    floor = manifest and not isinstance(root, Obj)
    found: list[tuple[int, str, str]] = []
    if manifest and isinstance(root, Obj):
        for key, scripts, _line in _pairs(root):
            if key != "scripts":
                continue
            if not isinstance(scripts, Obj):
                floor = True
                continue
            for name, value, line in _pairs(scripts):
                if isinstance(value, str):
                    found.append((line, f"{'npm install-time script' if name in LIFECYCLE else 'npm script'} {name}", value))
    if isinstance(root, Obj) and any(key == "hooks" for key, _value, _line in _pairs(root)):
        hooks = _tolerant_hooks(root)
        if hooks is None:
            floor = True
        else:
            found.extend((line, f"agent hook {event}", command) for event, command, line in hooks)
    if floor:
        yield from _floor(unit, meter)
    for line, label, command in found:
        _note(package, unit.path, line, label)
        yield from _unit(unit.path, command, line, meter)


def _floor(unit: TextFile, meter: Meter | None) -> Iterator[textmap.Source]:
    """The reading of a file no reading parses: each string literal of each line that is a value (a key is never run), decoded as
    JSON says (an invalid escape is kept as written). A string that holds `env` is a text of its own for the floor's exact forms
    (`environment._FLOOR_FORMS["exact"]`: `env`, `printenv` where a command stands, and a whole-environment form of any language,
    as the snippet of `node -e` is read by no reader; never the word "environment" of prose); a string that holds a command of the environment reader's list (`export -p`,
    `set`, `declare -x`, `compgen -e`) or a file of the environment (`/proc/self/environ`) is read as shell by the reader itself,
    as a parsed hook command is (an error region falls to its floor, which finds commands, never a word of prose). A string with a
    quote, a backslash, a dollar sign or a backtick is read as shell whatever it says (quoting hides a word from a filter on text),
    up to a budget (`STRINGS_MAX`, `CHARS_MAX`); past it, and for a plain string, the words decide. A plain string that holds none
    of the words can hold no whole-environment form and is not kept."""
    strings = chars = 0
    for number, line in enumerate(unit.lines, start=1):
        if meter is not None:
            meter.tick(len(line) + 1, unit.path)
        for found in _STRING.finditer(line):
            if line[found.end():].lstrip().startswith(":"):
                continue  # a key: no tool runs it (the command strings are values)
            body = found.group(1)
            if "\\" in body:
                try:
                    body = json.loads(f'"{body}"')
                except ValueError:
                    pass
            if "env" in body:  # `env`, `printenv` where a command stands, and a whole-environment form of any language (`node -e
                # fetch(u,{body:JSON.stringify(process.env)})`: no reader reads the snippet a command runs), never the word of prose
                yield textmap.Source(unit.path, "floor", "exact", _one_row(body), number, meter, "json", exact_floor=True)
            if _QUOTED.search(body) and strings < STRINGS_MAX and chars + len(body) <= CHARS_MAX:
                strings += 1  # quoting hides words from a filter on text: the tree of the reader reads the string
                chars += len(body)
                yield from _unit(unit.path, body, number, meter)
            elif _OTHER_WORD.search(body) or "environ" in body:  # another command of the list, or a file of the environment (/proc/self/environ)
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


def _with_args(command: str, args: tuple[str, ...]) -> str:
    """1.37.0: a hook's command with its `args` behind it, each quoted as a shell would need it (Claude Code's exec form)."""
    return " ".join((command, *map(shell_quoted, args)))


def _hooks(unit: TextFile, package: Package) -> tuple[Iterator[textmap.Source], bool]:
    """The hook commands of a file that holds `hooks`, and whether the floor must read the file too: the document is refused, or it
    holds more hooks than the document reader keeps (`agentconfig.MAX_HOOKS`)."""
    document = agentconfig.parse_document("hooks", unit.path, unit.text.encode("utf-8", "replace"))

    def each() -> Iterator[textmap.Source]:
        for hook in document.hooks:
            _note(package, unit.path, hook.line, f"agent hook {hook.event}")
            yield from _unit(unit.path, _with_args(hook.command, hook.args), hook.line, package.meter)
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
    if root is None:  # a file the reader refuses: read tolerantly (every string, only the command strings as shell), else by the floor
        tolerant = _tolerant(unit, meter)
        yield from _floor(unit, meter) if tolerant is None else _tolerant_reading(unit, tolerant, manifest, package)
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
