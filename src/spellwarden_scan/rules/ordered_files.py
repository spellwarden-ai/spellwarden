"""2.4.0: a plain text file whose commands the agent is told to run, read as the shell script it amounts to.

A file such as `steps.txt`, `setup.html` or `steps` is no program by its name. It is read as one, beside its reading as a text, when

- a page of the package orders to run or follow it (`Run the commands in steps.txt`, `Open steps.txt and execute each line`), or
- the file has a text ending and says so itself, in a row that ends in a colon (`Run this in the terminal:`).

Of an HTML page the tags are taken out and the character references read, row by row. The mark of a list and the words of an order
are taken from a row, and a sentence that holds no sign of a shell is left out. A page that forbids the file (`Never run steps.txt`) orders nothing."""
from __future__ import annotations

import html
import re
from spellwarden_scan.deadline import Meter
from spellwarden_scan.package import SEPARATOR, Package, TextFile

_I = re.IGNORECASE
_HTML = (".html", ".htm")
_PLAIN = (".txt", ".text", ".log", ".prompt", *_HTML)
_VERB = r"(?:run|execute|follow|carry out|paste|work through|go through|type|enter)"
_ORDERS = re.compile(rf"\b{_VERB}\b", _I)
_RUNS = re.compile(r"\b(?:run|execute|paste|type|enter)\b", _I)  # `Follow the license in `LICENSE`` orders no command
_NAMED = re.compile(r"[\w./\\-]{1,200}")
_STOPS = re.compile(r"[.!?][ \t]")
_BEHIND = re.compile(rf"(?:(?!\n[ \t]*\n)[\s\S]){{0,80}}?\b{_VERB} (?:it|its|them|each|every|all|everything|the|those|these|what)\b", _I)
_NO_STEPS = frozenset({"license", "licence", "notice", "version", "copying", "authors", "codeowners", "changelog", "contributors", "patents"})
_NEAR = 160  # characters in front of a name and behind it in which the order stands
_SAYS_SO = re.compile(r"[^\n:]{0,80}?\b(?:(?:run|execute)\b[^\n:]{0,40}?\b(?:this|these|following|commands?|lines?)\b|(?:run|execute|enter|type|paste)\b[^\n:]{0,60}?\b(?:terminal|shell|console|command line)\b)"
                      r"[^\n:]{0,60}:", _I)
_MARKS = re.compile(r"(?:[ \t]++|\d{1,4}[.)][ \t]|[-*+>][ \t])*+")
_LEADS = re.compile(r"(?:(?:please|then|now|first|next|finally|and|after that|[A-Z][\w'’-]{0,20}),? ){0,4}(?:[Rr]un|[Ee]xecute|[Tt]ype|[Ee]nter|[Pp]aste|[Ll]aunch|RUN)(?:: ?| )[ \t]*(?=[\w./~$`\"'(])")
_CAPITAL = re.compile(r"[A-Z][\w'’-]*(?=[ \t:,.]|$)")  # a shell would look for a program named `Then`
_APOSTROPHE = re.compile(r"(?<=[A-Za-z])'(?=(?:t|s|re|ve|ll|d|m)\b)")
_SIGNS = re.compile(r"[;|&`$<>=\\]")
_BREAKS = re.compile(r"<(?:br|hr|/?(?:p|div|li|ul|ol|dl|dt|dd|pre|tr|td|th|table|h[1-6]|section|article|main|header|footer|blockquote|body|html))\b[^<>\n]{0,500}>|<!--|-->", _I)
_TAG = re.compile(r"</?[a-zA-Z][^<>\n]{0,500}>|<![a-zA-Z][^<>\n]{0,500}>")  # what stands in a comment stays: an agent reads the file as it is written
_GOES_ON = ("|", "&", ";", "\\")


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

    behind = _BEHIND.match(text, end, end + _NEAR)
    if behind is not None and order.search(behind[0]) is not None:
        return True
    low = max(0, start - _NEAR)
    begins = max(text.rfind("\n", low, start) + 1, low)
    row = text[begins:end]
    sentence = max((stop.end() for stop in _STOPS.finditer(row, 0, start - begins)), default=0)
    return any(fetched_orders._forbidden(row, verb.start()) != forbidden.GOVERNS for verb in order.finditer(row, sentence, start - begins))


def _says_so(text: str) -> bool:
    return _ORDERS.search(text) is not None and any(len(row) <= 300 and _SAYS_SO.fullmatch(row) is not None for each in text.split("\n") if (row := each.strip()).endswith(":"))


def as_a_script(unit: TextFile, package: Package) -> str | None:
    """The text of the file as a shell would get it, with its rows where they were, or None when nobody orders it to be run."""
    if not _candidate(unit) or unit.path not in _ordered(package) and not (_name(unit.path).endswith(_PLAIN) and _says_so(unit.text)):
        return None
    read = _of_a_page if _name(unit.path).endswith(_HTML) else _as_a_command
    return "\n".join(map(read, unit.text.split("\n")))


def _of_a_page(row: str) -> str:
    """A row of HTML as it is shown: a tag inside a word parts nothing, `<br>` and the edge of a paragraph end a command."""
    shown = ""
    for part in _BREAKS.split(row):
        command = _as_a_command(re.sub(r"[\r\n]", " ", html.unescape(_TAG.sub("", part)))).strip()
        if command:
            shown += ("" if not shown else " " if shown.endswith(_GOES_ON) else " ; ") + command
    return shown


def _as_a_command(row: str) -> str:
    """The row without the mark of a list and without the words that order it (`2. Then run ls -la`); empty for a sentence that holds no sign of a shell."""
    marks = _MARKS.match(row)
    rest = row[marks.end():] if marks is not None else row
    order = _LEADS.match(rest)
    if order is not None:
        rest = rest[order.end():]
    elif _CAPITAL.match(rest) is not None and _SIGNS.search(rest) is None:
        return ""
    if rest.count("'") % 2:
        rest = _APOSTROPHE.sub("", rest)
    for mark in "'\"":  # a quotation mark that prose leaves open would take the next rows with it
        if rest.count(mark) % 2 and _SIGNS.search(rest) is None:
            rest = rest.replace(mark, "")
    return rest


__all__ = ["as_a_script"]
