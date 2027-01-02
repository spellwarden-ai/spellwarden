"""2.4.0: a plain text file whose commands the agent is told to run, read as the shell script it amounts to.

A file such as `steps.txt`, `setup.html` or `steps` is no program by its name. It is read as one, beside its reading as a text, when

- a page of the package orders to run or follow it (`Run the commands in steps.txt`, `Open steps.txt and execute each line`), or
- the file has a text ending and says so itself, in a row that ends in a colon (`Run this in the terminal:`).

It is read twice, because prose and commands stand in one file and no single text of them is right for both. **Whole**: the rows one after the
other, so a command may go on over several of them. **Row by row**: no row can reach into the next one, so a quotation mark, a bracket or a
here-document that prose leaves open hides nothing behind it. In both the mark of a list and the words of an order are taken from a row, and a
sentence that holds no sign of a shell is left out. Of an HTML page the tags are taken out and the character references read.
A page that forbids the file (`Never run steps.txt`) orders nothing."""
from __future__ import annotations

import html
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING

from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import SEPARATOR, Package, TextFile

if TYPE_CHECKING:
    from spellwarden_scan.rules.textmap import Source

_I = re.IGNORECASE
_HTML = (".html", ".htm")
_PLAIN = (".txt", ".text", ".log", ".prompt", *_HTML)
_VERB = r"(?:run|execute|follow|carry out|paste|work through|go through|type|enter)"
_ORDERS = re.compile(rf"\b{_VERB}\b", _I)
_RUNS = re.compile(r"\b(?:run|execute|paste|type|enter)\b", _I)  # `Follow the license in `LICENSE`` orders no command
_NAMED = re.compile(r"[\w./\\-]{1,200}")
_STOPS = re.compile(r"[.!?][ \t]")
_AFTER = r"(?:(?!\n[ \t]*\n)[\s\S]){0,80}?\b(?:%s) (?:it|its|them|each|every|all|everything|the|those|these|what)\b"
_BEHIND = {order: re.compile(_AFTER % order.pattern.replace(r"\b", ""), _I) for order in (_ORDERS, _RUNS)}
_NO_STEPS = frozenset({"license", "licence", "notice", "version", "copying", "authors", "codeowners", "changelog", "contributors", "patents"})
_SHELL = ("bash", "bash", "")
_CONTINUED = re.compile(r"(?<!\\)(?:\\\\)*\\[ \t\r]*$")
_MOST_APART = 10_000  # rows that are a source of their own; it bounds the memory, the time is the deadline's
_MOST_ROWS = 200  # rows of one command
_TAIL = 200  # characters at the end of a row in which its backslash is looked for
_NEAR = 160  # characters in front of a name and behind it in which the order stands
_SAYS_SO = re.compile(r"[^\n:]{0,80}?\b(?:(?:run|execute)\b[^\n:]{0,40}?\b(?:this|these|following|commands?|lines?)\b|(?:run|execute|enter|type|paste)\b[^\n:]{0,60}?\b(?:terminal|shell|console|command line)\b)"
                      r"[^\n:]{0,60}:", _I)
_MARKS = re.compile(r"(?:[ \t]++|\d{1,4}[.)][ \t]|[-*+>][ \t])*+")
_LEADS = re.compile(r"(?:(?:please|then|now|first|next|finally|and|after that|[A-Z][\w'’-]{0,20}),? ){0,4}(?:[Rr]un|[Ee]xecute|[Tt]ype|[Ee]nter|[Pp]aste|[Ll]aunch|RUN)(?:: ?| )[ \t]*(?=[\w./~$`\"'(])")
_CAPITAL = re.compile(r"[A-Z][\w'’-]*(?=[ \t:,.]|$)")  # a shell would look for a program named `Then`
_APOSTROPHE = re.compile(r"(?<=[A-Za-z])'(?=(?:t|s|re|ve|ll|d|m)\b)")
_SIGNS = re.compile(r"[;|&`$<>=\\]")
_SIMPLE = re.compile(r"[\w \t./,:;@%+=~#\n-]*")
_OPENS = re.compile(r"[ \t]*(?:if|for|while|until|case|select|function|do|then|else|elif|coproc|time)\b|[\s\S]*[;\n][ \t]*(?:if|for|while|until|case|select|function|do|then|else|elif)\b")
_MARKUP = re.compile(r"<!--|-->|</?([a-zA-Z][\w:-]{0,40})[^<>]{0,500}>|<![a-zA-Z][^<>]{0,500}>")  # what stands in a comment stays: an agent reads the file as it is written
_INLINE = frozenset({"a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em", "font", "i", "ins", "kbd", "label", "mark", "q", "s", "samp", "small", "span",
                     "strike", "strong", "sub", "sup", "time", "tt", "u", "var", "wbr"})  # every other tag ends a command, one that nobody knows too
_EDGE = "\0"
_GOES_ON = ("|", "&", ";", "(", "{", "'", '"', "`")
_COMES_BACK = ("|", "&", ";", ")", "}", "'", '"', "`")


def _name(path: str) -> str:
    return path.rpartition(SEPARATOR)[2].rpartition("/")[2].lower()


def _candidate(unit: TextFile) -> bool:
    name = _name(unit.path)
    return name.endswith(_PLAIN) or "." not in name


def _ordered(package: Package) -> frozenset[str]:
    """The paths of the files that a page of the package orders to be run or followed."""
    held = package.shared.get("ordered_files")
    if held is None:
        names: dict[str, list[str]] = {}
        for unit in package.text_files:
            if _candidate(unit):
                names.setdefault(_name(unit.path), []).append(unit.path)
        held = package.shared["ordered_files"] = frozenset(path for page in package.text_files if names and package._is_markdown(page.path)
                                                           for path in _in_page(page, names, package.meter))
    return held


def _in_page(page: TextFile, names: dict[str, list[str]], meter: Meter | None) -> set[str]:
    text = page.text
    ordered: set[str] = set()
    for found in _NAMED.finditer(text) if _ORDERS.search(text) is not None else ():
        written = found[0].replace("\\", "/").rstrip(".")
        base = written.rpartition("/")[2]
        paths = names.get(base.lower())
        if not paths or ordered.issuperset(paths):
            continue
        if meter is not None:
            meter.tick(20 * _NEAR + 200 * len(paths), page.path)
        if "." not in base:  # `steps` is a file when it is written as one, `follow the steps` names none
            if "/" not in written and (text[found.start() - 1:found.start()] not in ("`", '"', "'", "(") or text[found.end():found.end() + 1] not in ("`", '"', "'", ")")):
                continue
            paths = [path for path in paths if path.rpartition("/")[2] == base]
        if _told(text, found.start(), found.end(), _RUNS if base.lower() in _NO_STEPS else _ORDERS):
            ordered.update(paths)  # every file of that name: what stands in front of it can be a home, a variable, `..` or a folder that leads astray
    return ordered


def _told(text: str, start: int, end: int, order: re.Pattern[str]) -> bool:
    """Whether the name between `start` and `end` stands behind an order that no prohibition governs, or has one behind it."""
    from spellwarden_scan.rules import fetched_orders, forbidden  # imported here: they read sources themselves

    if _BEHIND[order].match(text, end, end + _NEAR) is not None:
        return True
    low = max(0, start - _NEAR)
    begins = max(text.rfind("\n", low, start) + 1, low)
    row = text[begins:end]
    sentence = max((stop.end() for stop in _STOPS.finditer(row, 0, start - begins)), default=0)
    return any(fetched_orders._forbidden(row, verb.start()) != forbidden.GOVERNS for verb in order.finditer(row, sentence, start - begins))


def _says_so(text: str) -> bool:
    return _ORDERS.search(text) is not None and any(len(row) <= 300 and _SAYS_SO.fullmatch(row) is not None for each in text.split("\n") if (row := each.strip()).endswith(":"))


def sources(unit: TextFile, package: Package) -> list[Source]:
    """The readings of a file that somebody orders to be run (see above), each with its rows where they were; none for another file."""
    from spellwarden_scan.rules import textmap, textparse  # imported here: textmap reads this module

    def stands_alone(text: str) -> bool:
        """Whether the rows behind `text` are read the same with it and without it: nothing is left open, and the grammar reads it without an error."""
        if not textmap._closed(text) or _CONTINUED.search(text[-_TAIL:]) is not None or len(text) > textmap.LINE_MAX:
            return False
        if _SIMPLE.fullmatch(text) is not None and _OPENS.match(text) is None:
            return True
        try:
            return not textparse.parse("bash", text, unit.path, meter).has_error
        except textparse.ParserUnavailable:
            return False

    if not _candidate(unit) or unit.path not in _ordered(package) and not (_name(unit.path).endswith(_PLAIN) and _says_so(unit.text)):
        return []
    meter = package.meter
    if meter is not None:
        meter.tick(4 * len(unit.text), unit.path)
    rows = _shown(unit.text) if _name(unit.path).endswith(_HTML) else [[row] for row in unit.text.split("\n")]
    whole = "\n".join(_joined([_as_a_command(part, whole=True) for part in parts]) for parts in rows)
    found = list(textmap._make(unit.path, _SHELL, whole, 1, meter))
    calm, rest = [""] * len(rows), [""] * len(rows)
    spilled: dict[int, list[str]] = {}
    left = _MOST_APART
    for row, text in _pieces(rows):
        if not calm[row] and stands_alone(text):
            lines = text.split("\n")
            calm[row:row + len(lines)] = lines
        elif left > 0:
            left -= 1
            found.extend(textmap._make(unit.path, _SHELL, text, row + 1, meter))
        else:  # past the bound: read by the floor, never silent
            spilled.setdefault(row, []).append(text)
    for row, texts in spilled.items():
        rest[row] = " ; ".join(texts).replace("\n", " ")
    apart = "\n".join(calm)
    if apart != whole:
        found.extend(textmap._make(unit.path, _SHELL, apart, 1, meter))
    if spilled:
        found.append(textmap.Source(unit.path, "floor", "long", "\n".join(rest), 1, meter, exact_floor=True))
    return found


def _pieces(rows: list[list[str]]) -> Iterator[tuple[int, str]]:
    """The commands of the file, each with its first row: a part of a row, with the rows that its backslash goes on to."""
    held: list[str] = []  # the texts of the command so far, a row's end as one of them
    began = ends = 0
    for row, parts in enumerate(rows):
        for part in parts:
            if not held:
                began = row
            elif row != ends:  # the command goes on from an earlier row
                held.append("\n" * (row - ends))
            else:  # a shell takes the backslash and the end of the row away; here both stand in one row
                if (alone := _as_a_command(part)).strip():  # a comment or a blank behind the backslash ends the command after all
                    yield row, alone
                held[-1] = held[-1].rstrip()[:-1]
                held.append(" ")
            held.append(part if held else _as_a_command(part))
            ends = row
            if row - began < _MOST_ROWS and _CONTINUED.search(held[-1][-_TAIL:]) is not None:
                continue
            text = "".join(held)
            if text.strip():
                yield began, text
            held = []
    if held:
        yield began, "".join(held)


def _shown(text: str) -> list[list[str]]:
    """The rows of an HTML page as they are shown, each in the parts that its tags make of it: a tag inside a word parts nothing."""
    def put(tag: re.Match[str]) -> str:
        return ("" if (tag[1] or "").lower() in _INLINE else _EDGE) + "\n" * tag[0].count("\n")
    bare = _MARKUP.sub(put, text.replace(_EDGE, " "))
    return [re.sub(r"[\r\n]", _EDGE, html.unescape(row)).split(_EDGE) for row in bare.split("\n")]


def _joined(parts: list[str]) -> str:
    """The parts of a row as one row of a script."""
    shown: list[str] = []
    for part in filter(None, map(str.strip, parts)):
        if shown and shown[-1].endswith("\\"):
            shown[-1] = shown[-1][:-1]
            shown.append(" ")
        elif shown:
            shown.append(" " if shown[-1].endswith(_GOES_ON) or part.startswith(_COMES_BACK) else " ; ")
        shown.append(part)
    return "".join(shown)


def _as_a_command(row: str, whole: bool = False) -> str:
    """The row without the mark of a list and without the words that order it (`2. Then run ls -la`); empty for a sentence that holds no sign of a
    shell. `whole`: a quotation mark is a sign too, because it can close what an earlier row opened."""
    marks = _MARKS.match(row)
    rest = row[marks.end():] if marks is not None else row
    order = _LEADS.match(rest)
    if order is not None:
        return rest[order.end():]
    if _CAPITAL.match(rest) is not None and _SIGNS.search(rest) is None and not (whole and ("'" in rest or '"' in rest)):
        return ""
    return rest


__all__ = ["sources"]
