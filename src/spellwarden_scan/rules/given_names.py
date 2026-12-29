"""2.0.0: what a settings or build file sets for a name that its own commands use: `env:`, `variables:`, a list of a matrix, the default of an input, `Environment=`,
a name that an earlier step hands on (`>> $GITHUB_ENV`).

`C: rm -rf ~/x` with a step `$C` is the same command as `C='rm -rf ~/x'; $C` in a script, which the shell reader knows. The rows are read as they stand, since a
file that no parser takes still has them. One name can be set in several places, and which of them holds is not worked out: each value is read."""
from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import put_in

VALUES = 8  # of one name that are read
_KNOWN = 40  # of one name that are kept
_LONG = 4_000  # letters of one value
_CUT = "\0cut"  # among the values of a name: there is more than is kept
_NAME = r"[A-Za-z_][\w-]{0,80}"
_TEXT = r"\"(?:[^\"\\\n]|\\.)*+\"|'(?:[^'\n]|'')*+'"
_LIST = r"\[[^\]\[{\n]*+\]"
_ROW = re.compile(rf"^(?P<indent>[ \t]*(?:-[ \t]+)?)[\"']?(?P<name>{_NAME})[\"']?[ \t]*(?P<sign>[:=])(?P<value>[ \t]*(?:{_TEXT}|{_LIST})|(?![ \t]*[{{\[])[^\n]*+)"
                  rf"|[{{,]\s*[\"']?(?P<name2>{_NAME})[\"']?[ \t]*[:=][ \t]*(?P<value2>{_TEXT}|{_LIST}|[^\s\"'{{\[][^\n,}}]*+)", re.M)
_HANDED_ON = re.compile(r">>[ \t]*[\"']?\$\{?GITHUB_(?:ENV|OUTPUT)\b")
_SETS = re.compile(rf"(?<![\w-])({_NAME})=")
_ITEM = re.compile(rf"{_TEXT}|[^,\[\]]++")
_MARK = r"(?:!\S*+[ \t]++|&(?P<anchor>[^\s,\]}]{1,80})[ \t]*+)*+"  # `!!str`, `&name`
_MARKED = re.compile(rf"[ \t]*+{_MARK}")
_BLOCK = re.compile(r"[ \t]*[|>][-+\d]*[ \t]*(?:#[^\n]*)?\Z")
_ALIAS = re.compile(r"[ \t]*\*([^\s,\]}]{1,80})[ \t]*(?:#[^\n]*)?\Z")
_CLOSED = re.compile(rf"[ \t]*(?:{_TEXT})")
_OF_AN_INPUT = frozenset({"default", "value"})
_ONE = re.compile(rf"({_NAME})=(.*)\Z", re.S)
_IS_READ = re.compile(r"\$\{?([A-Za-z_]\w{0,120})")


def _bare(value: str) -> str:
    value = value.strip()
    quoted = re.match(_TEXT, value)
    if quoted is None:
        return re.split(r"[ \t]#", value, maxsplit=1)[0].rstrip(" \t,")
    text = quoted[0][1:-1]
    return re.sub(r"\\(.)", lambda found: {"n": "\n", "t": "\t"}.get(found[1], found[1]), text) if quoted[0][0] == '"' else text.replace("''", "'")


def _depth(row: str) -> int:
    return len(row) - len(row.lstrip())


def _below(rows: list[str], first: int, indent: int, most: int = _LONG) -> list[str]:
    """The rows that stand further in than the name above them, and one letter more than a value may have where there are more."""
    held, left = list[str](), most
    for at in range(first, len(rows)):
        if left < -1 or rows[at].strip() and _depth(rows[at]) <= indent:
            break
        held.append(rows[at])
        left -= len(rows[at].strip()) + 1
    while left >= -1 and held and not held[-1].strip():
        held.pop()
    return held


def _folded(rows: list[str]) -> str:
    """The rows as `>` joins them: a blank for each end of a row, but for an empty row and those that stand further in than the first."""
    base = min((_depth(row) for row in rows if row.strip()), default=0)
    text = ""
    for before_it, row in zip(["", *rows], rows, strict=False):
        further = _depth(row) > base or _depth(before_it) > base
        text += ("" if not text else "\n" if not row.strip() or further else "" if text.endswith("\n") else " ") + row.strip()
    return text


def _whole(value: str, rows: list[str], row: int, indent: int, most: int = _LONG) -> list[str]:
    """What a value that goes on in the rows below it can be: a block, or a text that is folded without a sign for it."""
    if _BLOCK.match(value) is not None:
        held = _below(rows, row + 1, indent, most)
        plain = "\n".join(each.strip() for each in held)
        return [plain, _folded(held)] if ">" in value.partition("#")[0] else [plain]
    if not value.strip() or row + 1 >= len(rows) or not rows[row + 1].strip() or _depth(rows[row + 1]) <= indent or _CLOSED.match(value) is not None:
        return [_bare(value)]
    held = [value.strip(), *(each.strip() for each in _below(rows, row + 1, indent, most))]
    return [_bare(value), _bare(" ".join(held))]


_ANCHORED = re.compile(r"([ \t]*(?:-[ \t]+)?)(?:[^\s:&][^:&\n]{0,80}:[ \t]+|(?<=[ \t]))(?=(?:!\S*+[ \t]++)?&)")


def without_marks(value: str) -> tuple[str, str]:
    """The value without its tag and its anchor, and the name of the anchor."""
    marks = _MARKED.match(value)
    return (value[marks.end():], marks["anchor"] or "") if marks is not None else (value, "")


def _items(rows: list[str], first: int, indent: int, most: int) -> str:
    """The commands of a list below its name, each on its row; empty for a list of anything else."""
    held, left = list[str](), most
    for row in rows[first:]:
        text, depth = row.strip(), _depth(row)
        if left < -1 or text and (depth < indent or depth == indent and not text.startswith("- ")):
            break
        if text and not held and re.match(r"- (?![\w-]+:(?:\s|\Z))", text) is None:
            return ""
        text = re.sub(r"\A- +(?:[|>][-+\d]*\Z)?", "", text)
        held.append(text)
        left -= len(text) + 1
    return "\n".join(held).strip()


Known = dict[str, list[tuple[int, list[str]]]]  # of each name the rows that set it, with what it stands for from there on


def anchors(rows: list[str], most: int = _LONG) -> Known:
    """What each `&name` of a YAML file stands for."""
    held: Known = {}
    for number, row in enumerate(rows):
        found = _ANCHORED.match(row) if "&" in row else None
        value, name = without_marks(row[found.end():]) if found is not None else ("", "")
        if name and found is not None:
            texts = [] if value.lstrip()[:1] in ("[", "{") else _whole(value, rows, number, len(found[1]), most) if value.strip() else [_items(rows, number + 1, len(found[1]), most)]
            held.setdefault(name, []).append((number, [text for text in texts if text]))
    return held


def _named_before(alias: str, number: int, known: Known) -> list[str] | None:
    """What an alias stands for on this row: the last anchor of its name before it. None where the file shows none."""
    places = known.get(alias, [])
    at = bisect.bisect_right(places, number, key=lambda place: place[0])
    return places[at - 1][1] if at else None


def stands_for(value: str, rows: list[str], number: int, indent: int, known: Known, most: int) -> list[str] | None:
    """What a value is when it is an alias, or goes on in the rows below it; empty for one that is what it shows, None for one that is not known to its end."""
    alias = _ALIAS.match(value)
    texts = _named_before(alias[1], number, known) if alias is not None else _whole(value, rows, number, indent, most)[1:]
    return None if texts is None or any(len(text) > most for text in texts) else texts


def _pairs(text: str) -> Iterator[tuple[str, str]]:
    """Each name with what is set for it, as the commands name it."""
    rows = text.split("\n")
    row = at = 0
    known = anchors(rows) if "&" in text else {}
    above: list[tuple[int, str]] = []  # the names that a row stands below, each with how far in it begins
    for found in _ROW.finditer(text):
        if found["name"] is None:
            name, value = found["name2"], found["value2"]
        else:
            name, value = found["name"], found["value"]
            row, at = row + text.count("\n", at, found.start()), found.start()
            indent = len(found["indent"])
            while above and above[-1][0] >= indent:
                above.pop()
            if name in _OF_AN_INPUT and above:
                yield above[-1][1], _bare(value)
                yield "inputs_" + above[-1][1], _bare(value)
            above.append((indent, name))
            del above[:-20]
            marks = _MARKED.match(value)
            value = value[marks.end():] if marks is not None else value
            alias = _ALIAS.match(value)
            named = _named_before(alias[1], row, known) if alias is not None else None
            whole = (named if named is not None else [_CUT]) if alias is not None else [] if value.lstrip()[:1] == "[" else _whole(value, rows, row, indent) if found["sign"] == ":" else [_bare(value)]
            if len(whole) > 1 or alias is not None or _BLOCK.match(value) is not None:
                for each in whole:
                    yield name, each
                    yield "matrix_" + name, each
                continue
        if value.lstrip()[:1] == "[":
            for item in _ITEM.findall(value.strip()[1:-1]):
                yield "matrix_" + name, _bare(item)
            continue
        value = _bare(value)
        yield name, value
        yield "matrix_" + name, value
        one = _ONE.match(value)  # `Environment="A=b"`
        if one is not None:
            yield one[1], _bare(one[2])
    for each in rows if "GITHUB_" in text else ():
        end = 0
        for found in _HANDED_ON.finditer(each):
            part, end = each[end:found.start()].rstrip(" \t\"'"), found.end()
            names = list(_SETS.finditer(part))
            for name in {names[0], names[-1]} if names else ():  # the value can hold one, and so can a command before it
                yield name[1], part[name.end():]
                yield "outputs_" + name[1], part[name.end():]


def _quoted(part: str) -> str:
    """The part as one word on one row: a real end of a row would move every row behind it."""
    if "\n" in part:
        return "$'" + part.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"
    return "'" + part.replace("'", "'\\''") + "'"


def _word(value: str, pattern: re.Pattern[str], put: Callable[[re.Match[str]], str], room: put_in.Room) -> tuple[list[str], bool]:
    """The value as a word of the shell, in which nothing but what a workflow puts in is worked out."""
    filled = put_in.readings(value, pattern, lambda found: f"\0{put(found)}\0", room)
    return ["".join(f'"{part}"' if number % 2 else _quoted(part) for number, part in enumerate(text.split("\0")) if part) or "''" for text in filled.texts], filled.whole


def _of(package: Package, path: str) -> dict[str, dict[str, None]]:
    held: dict[str, dict[str, dict[str, None]]] = package.shared.setdefault("given_names", {})
    if path not in held:
        held[path] = {}
        text = next((unit.text for unit in package.text_files if unit.path == path), "")
        if "$" in text:
            if package.meter is not None:
                package.meter.tick(4 * len(text), path)
            for name, value in _pairs(text):
                values = held[path].setdefault(name.replace("-", "_"), {})
                if len(value) > _LONG or len(values) >= _KNOWN and value not in values:
                    values[_CUT] = None
                if value and len(values) < _KNOWN:
                    values[value[:_LONG]] = None
    return held[path]


def before(package: Package, path: str, command: str, pattern: re.Pattern[str], put: Callable[[re.Match[str]], str]) -> tuple[list[str], bool]:
    """What stands in front of the command so that a shell knows its names, once for each value, and whether these are all."""
    given = _of(package, path)
    whole, words = True, dict[str, list[str]]()
    for name in dict.fromkeys(_IS_READ.findall(command)):
        values = given.get(name) or (given.get("outputs_" + name.rpartition("_outputs_")[2]) if "_outputs_" in name else None)
        if not values:
            continue
        found = dict[str, None]()
        whole = whole and _CUT not in values
        for value in values:
            if value == _CUT:
                continue
            texts, all_of_them = _word(value, pattern, put, put_in.room(package, path))
            whole = whole and all_of_them
            found.update(dict.fromkeys(texts))
        found.pop(f'"${{{name}}}"', None)
        if found:
            whole = whole and len(found) <= VALUES
            words[name] = list(found)[:VALUES]
    many = max(map(len, words.values()), default=0)
    return ["".join(f"{name}={each[number % len(each)]}; " for name, each in words.items()) for number in range(many)] or [""], whole
