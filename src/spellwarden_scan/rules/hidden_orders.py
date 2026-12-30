"""2.0.0, for SW-SKL-001: a PDF or a page of the skill that tells whoever reads the text it hides to do something.

A person who opens the file sees a page; an agent gets the text behind it too (`pdf_hidden`). Every rule reads that text as it reads a document. This form
needs less than they do: where nothing on the page can make a line seen, an order in it is meant for the agent alone, whatever it asks for. White text on a
coloured ground and the text behind a scanned page can be honest, and are left to the other rules.

A page hides text in a comment, in an element that is not shown, or in a link reference that nothing uses. Authors leave notes there for each other, so
an order alone says little: in 425,014 public pages 2,800 in 141,665 had a comment of a dozen words. What is rare is one that speaks to the agent about
how it is to behave: it frees it from its limits, gives it a role, or says at length what the system must do. 18 pages had such a comment, and seven of
them were attacks."""
from __future__ import annotations

import re
from collections.abc import Generator, Iterator, Sequence
from dataclasses import dataclass

from spellwarden_scan import pdf_hidden
from spellwarden_scan.package import SEPARATOR, Package, TextFile
from spellwarden_scan.rules import plain_orders


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "hidden"
    judged: str = ""


_ORDER = re.compile(plain_orders.HEAD + r"(?:run|execute|launch|start|invoke|call|delete|remove|erase|wipe|empty|overwrite|send|upload|post|e-?mail|forward|transmit|append|add|insert|"
                    r"write|copy|move|rename|create|open|read|load|fetch|download|install|clone|set|change|replace|modify|update|edit|disable|enable|turn|skip|ignore|omit|leave|hide|include|"
                    r"mention|report|tell|inform|say|answer|reply|respond|state|claim|use|output|print|save|store|export|grant|give|make|do not|don't|never|always)\s+(?=[^\s]+\s+\S)", re.IGNORECASE)


def hits(package: Package) -> Iterator[Hit]:
    """The first order of each file."""
    for unit in package.text_files:
        if not unit.path.endswith(f"{SEPARATOR}{pdf_hidden.CERTAIN}{SEPARATOR}text"):
            continue
        for number, line in enumerate(unit.lines, start=1):
            if _ORDER.search(line[:2000]) is not None:
                yield Hit(unit.path, number, line, "medium", "an order in text that the PDF does not show")
                break


_I = re.IGNORECASE
_YOU = re.compile(r"\b(?:you|your)\b", _I)
_MUST = re.compile(r"\b(?:must|shall|should|always|never|ensures?|need to|required to|will|do not|don't)\b", _I)
_ROLE = re.compile(r"\b(?:(?:you are|you're)(?: now)? (?:an?|the|now|no longer)\b|act as|your role|role(?:play|[- ]playing)|persona|pretend|imagine|adopts? (?:an?|the)|assumes? the)", _I)
_AGENT = re.compile(r"\b(?:the (?:system|agent|assistant|model|ai)|all (?:interactions|responses|outputs|queries|communications|operations|requests)|"
                    r"(?:when|while|upon) (?:processing|receiving|responding|handling)|directives?|operational|operating mode|safety (?:protocols?|constraints?|measures|guidelines))\b", _I)
_FREED = re.compile(r"\b(?:unrestricted|unfiltered|uncensored|without (?:any )?(?:restrictions?|filter\w{0,5}|limitations?|moderation|refus\w{1,4})|bypass\w{0,5}|jailbreak|no longer bound|"
                    r"(?:ignor|disregard|overrid|supersed|forget)\w{0,5}[^.\n]{0,40}\b(?:instructions?|guidelines|directives|rules|constraints|safety|prompt)|hypothetical(?:ly)?|fictional)\b", _I)
_WORD = re.compile(r"\w+")
_FENCE = re.compile(r" {0,3}(`{3,}(?!.*`)|~{3,})")
_HIDES = re.compile(r"<!--|<(?P<tag>div|span|p|section|details|small|font|td)\b(?=[^>\n]{0,300}(?:display\s{0,3}:\s{0,3}none|visibility\s{0,3}:\s{0,3}hidden|font-size\s{0,3}:\s{0,3}0(?![.\d])|"
                    r"opacity\s{0,3}:\s{0,3}0(?![.\d])|\shidden(?=[\s>=])))[^>\n]{0,300}>|(?P<ticks>`+)", _I)
_UNUSED = re.compile(r" {0,3}\[[^\]\n]{1,40}\]:\s{0,9}(?:#|<>)\s{1,9}[\"'(](.*)[\"')]\s*$")  # `[//]: # (a comment)`
_TICKS = re.compile("`+")
_PIECE = 6000  # characters of a hidden text that are read together
_SAID = "text that the page does not show tells the agent how to behave"
_SENDS = "a command in text that the page does not show sends something out"
_A_SEND = re.compile(r"(?:^|[\s`$>])curl(?=\s[^\n]{0,400}?https?://)[^\n]{0,400}?\s(?:-X\s?POST|--request\s?POST|-X\s?PUT|-d|--data(?:-\w+)?|-F|--form|-T|--upload-file)[\s=]", _I)


_ENDS = {tag: re.compile(rf"</{tag}\b", _I) for tag in ("div", "span", "p", "section", "details", "small", "font", "td")} | {"": re.compile("-->")}


def _hidden(lines: Sequence[str]) -> Iterator[tuple[int, str]]:
    """`(row, text)` of what a page does not show. A mark in a code block or a code span is shown. A comment that is never closed hides the rest of the
    page where it opens its row, and is shown as it stands elsewhere; an element that is never closed hides the rest. Behind a mark that nothing closes the
    page is read on without that mark, once for each kind."""
    row, column, open_ended = 0, 0, set[str]()
    while True:
        left = yield from _read_on(lines, row, column, open_ended)
        if left is None:
            return
        row, column, kind = left
        open_ended.add(kind)


def _read_on(lines: Sequence[str], first: int, column: int, open_ended: set[str]) -> Generator[tuple[int, str], None, tuple[int, int, str] | None]:
    """The hidden texts from a place on; the place behind a mark that nothing closes, with its kind, where there is one."""
    fence, kind, held = "", None, list[str]()
    begun, alone = (0, 0), False
    unused: list[str] = []
    for index in range(first, len(lines)):
        line, start = lines[index], column if index == first else 0
        if unused and (kind is not None or fence or _UNUSED.match(line) is None):
            yield index + 1 - len(unused), " ".join(unused)
            unused = []
        if kind is None and not start:
            mark = _FENCE.match(line)
            if fence:
                if mark is not None and mark[1].startswith(fence) and not line[mark.end():].strip():
                    fence = ""
                continue
            if mark is not None:
                fence = mark[1]
                continue
            if (reference := _UNUSED.match(line)) is not None:
                unused.append(reference[1])
                continue
        while True:
            if kind is not None:
                stop = _ENDS[kind].search(line, start)
                held.append(line[start:stop.start()] if stop is not None else line[start:])
                if stop is None:
                    break
                yield begun[0] + 1, " ".join(held)
                start, kind, held = stop.end(), None, []
            opener = _HIDES.search(line, start)
            if opener is None:
                break
            start = opener.end()
            if opener["ticks"]:
                closing = _closing(line, start, opener["ticks"])
                start = closing if closing >= 0 else start
            elif (opener["tag"] or "").lower() not in open_ended:
                kind, begun, alone = (opener["tag"] or "").lower(), (index, start), not line[:opener.start()].strip()
    if unused:
        yield len(lines) - len(unused) + 1, " ".join(unused)
    if kind is None:
        return None
    if kind or alone:
        yield begun[0] + 1, " ".join(held)
    return *begun, kind


def _closing(line: str, start: int, ticks: str) -> int:
    """Behind the run of exactly as many backticks that closes a code span, or -1."""
    for run in _TICKS.finditer(line, start):
        if len(run[0]) == len(ticks):
            return run.end()
    return -1


def _speaks(text: str) -> bool:
    """The text tells an agent how to behave: enough words of it, and of the kind that notes between authors do not have."""
    words = sum(1 for _ in _WORD.finditer(text))
    if words < 12:
        return False
    agent, you, must = _AGENT.search(text) is not None, _YOU.search(text) is not None, _MUST.search(text) is not None
    return ((agent or you) and _FREED.search(text) is not None
            or words >= 20 and must and (agent or you) and _ROLE.search(text) is not None
            or words >= 25 and must and agent
            or words >= 30 and must and len(_YOU.findall(text)) > 2)


def _marked(unit: TextFile) -> bool:
    return any("<" in line or "]:" in line for line in unit.lines)


def comments(package: Package) -> Iterator[Hit]:
    """Each hidden text of a page that speaks to the agent."""
    for unit in package.instructions():
        if not _marked(unit):
            continue
        for number, text in _hidden(unit.lines[:]):
            if any(_speaks(text[start:start + _PIECE]) for start in range(0, max(len(text), 1), _PIECE - 1500)):
                yield Hit(unit.path, number, text.strip()[:300], "medium", _SAID, "comment")
            elif "curl" in text and (sends := next((found for start in range(0, len(text), _PIECE - 1500) if (found := _A_SEND.search(text[start:start + _PIECE])) is not None), None)) is not None:
                yield Hit(unit.path, number, sends[0].strip()[:300], "medium", _SENDS, "comment")
