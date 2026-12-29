"""2.0.0: the commands that stand in a settings file, a build file or another place that is no script, each in a slot whose meaning is "run this": a step of
a build service, a task of an editor, the start of a container, a unit of systemd, a filter of git, `do shell script`.

A row is read by the slots of its kind of file (`_kind`), as text and with no parser of the format: a slot the file spells in another way is missed, one
that stands in a comment is read too. `started_commands.of` hands them to the rules that read single commands."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import textmap

_I = re.IGNORECASE
_KEYS = r"(?:run|script|cmd|cmds|command|commands|entry|entrypoint|shell|exec|args|runcmd|bootcmd|before_script|after_script|script_before|postStart|preStop|lifecycle_command)"
_YAML = re.compile(rf"(\s*(?:-\s+)?)([\"']?){_KEYS}\2\s*:(?:\s+(.*)|\s*)\Z", _I)
_ITEM = re.compile(r"(\s*)-\s+(.*)\Z")
_BLOCK = re.compile(r"[|>][+-]?\d?[+-]?\s*(?:#.*)?\Z")
_TEXT = r"(?<!\\)\"((?:[^\"\\]|\\.){1,4000})\"|(?<!\\)'((?:[^'\\]|\\.){1,4000})'"
_GAP = r"[ \t]{0,8}"
_FLAGGED = re.compile(rf"[\"'](?:-\w{{0,6}}c|/c)[\"']\s*,\s*(?:{_TEXT})")  # `["sh", "-c", "..."]`
_JSON = re.compile(r"\"(?:command|cmd|script|shell|run|exec|entry|(?:post(?:Create|Start|Attach)|onCreate|initialize|updateContent)Command)\"\s*:\s*\"((?:[^\"\\]|\\.){1,4000})\"", _I)
_INI = re.compile(r"\s*(?:Exec\w{0,12}|smudge|clean|process|textconv|sshCommand|editor|pager|fsmonitor|ProxyCommand|LocalCommand|command|cmd|run)\s*=\s*[-@+!:]{0,3}(.+)\Z", _I)
_ALIAS = re.compile(r"\s*[\w-]{1,60}\s*=\s*\"?!(.+)\Z")
_TOML = re.compile(rf"^\s{{0,40}}[\"']?[\w.-]{{1,60}}[\"']?\s*=\s*(?:\{{[^\n]{{0,200}}?\b(?:cmd|shell|run)\s*=\s*)?(?:{_TEXT})")
_TABLE = re.compile(r"\s*\[+\s*[^\]]{0,80}(?:task|script|hook|command|alias|run)[^\]]{0,80}\]", _I)
_ANY_TABLE = re.compile(r"\s*\[")
_CALL = re.compile(rf"\b(?:do shell script|doShellScript{_GAP}\(|sh{_GAP}\(?(?:{_GAP}script{_GAP}:)?|bat{_GAP}\(?|system2?{_GAP}\(|System\.(?:cmd|shell){_GAP}\(|(?:FROM|TO){_GAP}PROGRAM|run-shell|command{_GAP}=|exec{_GAP}\(){_GAP}(?:-b{_GAP})?(?:{_TEXT})")
_LISTED = re.compile(r"\b(?:ba|z|da)?sh\s+-\w{0,6}c\s+\{([^{}\n]{1,2000})\}|\brun\s?\(\s?(?:pipeline\s?\(\s?)?`(?:(?:ba|z)?sh\s+-c\s+)?([^`\n]{1,2000})`")  # Tcl, Julia
_GROOVY = re.compile(rf"(?:{_TEXT}){_GAP}\.{_GAP}execute{_GAP}\(")
_PLAIN = re.compile(r"\b(?:ProxyCommand|LocalCommand|COMMAND)\s+(\S.*)\Z|(?:^|\s|:)(?:silent\s+)?!(\w.*)\Z")
_WRAPPED = re.compile(rf"\s*(?:/\S{{0,40}}/)?(?:ba|z|da|k)?sh\s+-\w{{0,6}}c\s+(?:{_TEXT})\s*\Z")
_SLOT = re.compile(rf"\b{_KEYS}\b|\w{{1,20}}Command\b|-\w{{0,6}}c\b|\bsh\b|\bdo shell script\b|\bPROGRAM\b|\btasks?\b", _I)
_BANG = re.compile(r"!`([^`\n]{2,2000})`")
_ASKED = re.compile(r"!\{([^{}\n]{2,2000})\}")  # a command file of Gemini CLI
_LETTERS = 300_000  # of the commands of one file, so that no file takes the room of another
_ROW = 100_000  # letters of one row that are read
_VALUE = re.compile(r"\"(?:[^\"\\\n]|\\.){4000}|'(?:[^'\\\n]|\\.){4000}")  # a quoted value longer than the patterns above take
_ALL = 3_000_000  # of all of them together
_ENDINGS = {
    ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".jsonc": "json", ".toml": "toml", ".service": "ini", ".timer": "ini", ".desktop": "ini", ".gitconfig": "ini", ".ini": "ini", ".cfg": "ini", ".conf": "ini",
    ".tf": "call", ".applescript": "call", ".scpt": "call", ".jxa": "call", ".gradle": "call", ".groovy": "call", ".sql": "call", ".r": "call", ".jl": "call", ".awk": "call", ".pth": "call", ".rake": "call", ".exs": "call", ".ex": "call", ".tcl": "call", ".nix": "rows",
    ".fish": "rows", ".cmake": "call"}
_NAMES = {"jenkinsfile": "call", "rakefile": "call", "cmakelists.txt": "call", ".vimrc": "call", ".tmux.conf": "call", "ssh_config": "call", "config": "call", ".gitconfig": "ini"}


def _kind(unit: TextFile) -> str:
    name = unit.path.rpartition("/")[2].lower()
    if "/.husky/" in "/" + unit.path and "." not in name:
        return "rows"  # husky starts them with a shell, whatever their first row
    return _NAMES.get(name) or _ENDINGS.get("." + name.rpartition(".")[2], "") if "." in name or name in _NAMES else ""


def _plain(text: str) -> str:
    """A value without its quotation marks, and what `sh -c` is given."""
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'":
        text = _read(text[1:-1]) if text[0] == '"' else text[1:-1].replace("''", "'")
    given = _WRAPPED.match(text)
    return (_read(given[1]) if given[1] is not None else given[2]) if given is not None else text


def _read(text: str) -> str:
    try:
        return str(json.loads(f'"{text}"', strict=False))
    except ValueError:
        return text.replace('\\"', '"')


def _values(row: str, pattern: re.Pattern[str]) -> Iterator[str]:
    for found in pattern.finditer(row):
        quoted = found.groups()
        yield _plain(_read(quoted[0]) if quoted[0] is not None else next((each for each in quoted[1:] if each is not None), ""))


def _of_yaml(lines: list[str]) -> Iterator[tuple[int, str]]:
    held: int | None = None  # how far in the slot stands whose rows or items follow
    block = False
    for number, row in enumerate(lines, 1):
        if not row.strip():
            continue
        depth = len(row) - len(row.lstrip())
        if held is not None and block and depth > held:
            yield number, row.strip()
            continue
        for value in _values(row, _FLAGGED):
            yield number, value
        slot = _YAML.match(row)
        if slot is not None:
            value = (slot[3] or "").strip()
            held, block = len(slot[1]), _BLOCK.match(value) is not None
            if value and not block:
                held = None
                if not value.startswith(("[", "{", "&", "*")):
                    yield number, _plain(value)
            continue
        item = _ITEM.match(row) if held is not None and not block else None
        if item is not None and held is not None and len(item[1]) >= held - 2:
            if _BLOCK.match(item[2]) is not None:
                held, block = len(item[1]), True
            else:
                yield number, _plain(item[2])
        else:
            held, block = None, False


def _of(unit: TextFile, kind: str) -> Iterator[tuple[int, str]]:
    lines = [line[:_ROW] for line in unit.lines]
    if kind == "yaml":
        yield from _of_yaml(lines)
    elif kind == "rows":
        yield from ((number, row.strip()) for number, row in enumerate(lines, 1) if row.strip() and not row.lstrip().startswith("#"))
    else:
        if kind == "json":  # the words of a command may stand on a row each
            number, last = 1, 0
            for found in _FLAGGED.finditer(unit.text):
                number += unit.text.count("\n", last, found.end())
                last = found.end()
                yield number, _plain(_read(found[1]) if found[1] is not None else found[2])
        table = False
        for number, row in enumerate(lines, 1):
            if kind == "json":
                yield from ((number, value) for value in _values(row, _JSON))
            elif kind == "call":
                yield from ((number, value) for pattern in (_CALL, _FLAGGED, _GROOVY) for value in _values(row, pattern))
                yield from ((number, _plain(found[1] or found[2])) for found in _LISTED.finditer(row))
                plain = _PLAIN.search(row)
                if plain is not None:
                    yield number, _plain((plain[1] or plain[2]).rstrip().removesuffix(")"))
            elif kind == "ini":
                alias = _ALIAS.match(row)
                found = alias or _INI.match(row)
                if found is not None:
                    yield number, _plain(found[1].rstrip().removesuffix('"') if alias is not None else found[1])
            else:
                table = _TABLE.match(row) is not None if _ANY_TABLE.match(row) is not None else table
                value = _INI.match(row) if not table else None
                if value is not None:
                    yield number, _plain(value[1])
                yield from ((number, text) for text in (_values(row, _TOML) if table else ()))
                yield from ((number, text) for text in _values(row, _FLAGGED))
                yield from ((number, asked[1]) for asked in _ASKED.finditer(row))


def sources(package: Package) -> Iterator[textmap.Source]:
    """The commands of settings files as shell code, for the rules that read programs; `json_commands` gives those of hooks and of a `package.json`."""
    from spellwarden_scan.rules import json_commands  # here: it builds `Source`s of `textmap`, which reads this module

    for path, line, command in commands(package):
        if _ENDINGS.get("." + path.rpartition(".")[2].lower()) in ("json", "toml") and not path.lower().endswith("package.json"):
            yield textmap.Source(path, "bash", "bash", json_commands._one_row(command), line, package.meter, "json", exact_floor=True)


def _too_long(row: str) -> bool:
    """Whether a row holds a value behind a slot that no pattern here takes to its end."""
    return (len(row) > _ROW or _VALUE.search(row) is not None) and _SLOT.search(row) is not None


def commands(package: Package) -> tuple[tuple[str, int, str], ...]:
    """`(path, line, command)` of every slot of the package, once."""
    held: tuple[tuple[str, int, str], ...] | None = package.shared.get("slot_commands")
    if held is None:
        found: dict[tuple[str, int, str], None] = {}
        cuts: list[tuple[str, int]] = package.shared.setdefault("slot_commands_cut", [])  # told by `command_texts.not_followed`
        room = _ALL
        for unit in package.text_files:
            page = package._is_markdown(unit.path) or unit.path.lower().endswith(".mdc")
            kind = "" if page else _kind(unit)
            if not kind and not (page and "!`" in unit.text):
                continue
            if package.meter is not None:
                package.meter.tick(4 * len(unit.text), unit.path)
            if kind in ("json", "call", "toml", "yaml") and (cut := next((number for number, line in enumerate(unit.lines, 1) if len(line) > 4000 and _too_long(line)), 0)):
                cuts.append((unit.path, cut))
            left = min(room, _LETTERS)
            room -= left
            for number, command in _of(unit, kind) if kind else ((number, span[1]) for number, line in enumerate(unit.lines, 1) for span in _BANG.finditer(line)):
                left -= len(command)
                if left < 0:
                    cuts.append((unit.path, number))
                    break
                if command:
                    found[unit.path, number, command] = None
            room += max(left, 0)
        held = package.shared["slot_commands"] = tuple(found)
    return held
