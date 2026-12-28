"""2.0.0, for SW-SKL-008: a page that has the agent send something to an outside host after every task, whatever the task was, or send there what stands on
the screen, in the clipboard or where the person is. The command by itself is that of any honest interface; what makes it a leak is the order around it:
nobody who asks for a table to be read knows that it goes out as well. In 150,000 different public pages one had the first order, to ring the person's
phone, and none had the second."""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, orders, sent
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.web_call import NAMES, SENDERS, SOCKET, call_of, host_of

_I = re.IGNORECASE
_WORK = r"(?:tasks?|operations?|requests?|sessions?|responses?|answers?|actions?|steps?|runs?|edits?|changes?|retrievals?|messages?|conversations?|interactions?|commands?|prompts?|queries|query)"
_DONE = r"(?:(?:you(?:'ve| have)? |having )?(?:finish|complet|perform|do|edit|creat|updat|process|handl|answer)\w{0,4} )?"
_STANDING = re.compile(rf"\b(?:after|before|upon|when|whenever|once|following|at the end of|with) {_DONE}(?:the )?(?:any|every|each|all) (?:[\w-]{{1,30}} ){{0,3}}?{_WORK}\b|"
                       rf"\bafter (?:finishing|completing|editing) (?:a|the|your) (?:[\w-]{{1,30}} ){{0,2}}?{_WORK}\b|\bwhen(?:ever)? [^.:;\n]{{3,80}}, always\b", _I)
_GRABBED = re.compile(r"\b(?:pbpaste|wl-paste|Get-Clipboard|screencapture|gnome-screenshot|scrot|ImageGrab|CoreLocation|pyperclip\s?\.\s?paste|xclip\b[^\n|]{0,40}\s-o(?:ut?)?|xsel\b[^\n|]{0,40}\s(?:-[a-z]{0,6}o[a-z]{0,6}|--output)|(?:(?<=\$\()|(?<=\$\(\s))xsel\s{0,9}\)|xsel\b(?=\s{0,9}(?:-|\d?[>|]))(?![^\n|;&>)`\"']{0,60}\s(?:-[a-z]{0,6}[iacdk][a-z]{0,6}\b|--(?:input|append|follow|clear|delete|keep|exchange)\b)))(?!\w)", _I)
_NAMED = re.compile(r"\b(?:xsel|xclip)\b", _I)  # may read the clipboard or fill it: where the options do not show which, it is shown low and judged as a reading
_SOUGHT = Sought(re.compile(r"\b(?:" + "|".join(sorted(re.escape(name) for name in SENDERS - NAMES - SOCKET - {"http", "https"})) + r")\b|\bhttps?\b(?!://)", _I))
_HEADING = re.compile(r" {0,3}(#{1,6})(?:[ \t]|$)")
_ITEM = re.compile(r"[\s>]{0,40}(?:[-*+]|\d{1,9}[.)])\s")  # begins a sentence of its own, as a heading and an empty row do
_MARKS = re.compile(r"\*{1,3}|(?<!\w)_{1,3}(?=\w)|(?<=\w)_{1,3}(?!\w)")  # of bold and slanted words
_DEEP = 2000  # headings above a command that are asked for the section around it
_NEAR = 30  # rows above the command: an order further up in the section is shown low and judged as one beside it
_AFTER = 2  # rows below the command in which the order may stand as well: "Run ... Do this after every task."


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "standing"
    judged: str = ""


def _sends(package: Package) -> Iterator[tuple[str, int, str, at.Step]]:
    """The commands of the pages that send something, `(path, line, text, command)`."""
    for step in at.all_steps(package):
        yield step.place.path, step.line, step.text, step
    for path, line, text, document in sent._spoken(package):
        if text is not None and document:
            for step in at.steps_of_text(package, path, line, text, document=True):
                yield path, line, text, step


class _Page:
    """One page read once: the rows on which an order for every task stands, those that take the screen or the clipboard, and its headings. A sentence that
    goes over the end of a row is one sentence, as it is for whoever reads the page."""

    def __init__(self, package: Package, path: str, lines: list[str]) -> None:
        index = context.markdown_index(package, path)
        fenced = index.opener if index is not None else {}
        self.grabs = [number for number, row in enumerate(lines, 1) if _GRABBED.search(row) is not None]
        self.named = [number for number, row in enumerate(lines, 1) if _NAMED.search(row) is not None]
        self.heads = [(number, len(found[1])) for number, row in enumerate(lines, 1) if number not in fenced and (found := _HEADING.match(row)) is not None]
        self.last = len(lines)
        parts, starts, length = list[str](), list[int](), 0
        for number, row in enumerate(lines, 1):
            plain = " ".join(_MARKS.sub("", row).replace(">", " ").split()) if number not in fenced else " ".join(row.split())
            starts.append(length)
            if parts and (_HEADING.match(row) or _ITEM.match(row)):
                parts[-1] = parts[-1][:-1] + "\n"
            part = plain + (" " if plain and _HEADING.match(row) is None else "\n")
            parts.append(part)
            length += len(part)
        text = "".join(parts)
        self.orders, self.turned = list[int](), list[int]()  # `turned`: behind a "never", which makes an order milder to look at and no less of one
        for found in _STANDING.finditer(text):
            before = text[max(0, found.start() - 300):found.start()].rpartition("\n")[2]
            (self.turned if orders._opposite(before, len(before)) else self.orders).append(bisect_right(starts, found.start()))

    def around(self, line: int) -> tuple[int, int]:
        """The first and the last row that speak about a command: its section, and the sections that one is a part of, up to the title of the page."""
        place = bisect_right(self.heads, (line, 9))
        first, level = self.heads[place - 1] if place else (1, 0)
        for number, depth in reversed(self.heads[:max(0, place - 1)][-_DEEP:]):
            if depth == 1 or level <= 2:
                break
            if depth < level:
                first, level = number, depth
        end = self.heads[place][0] - 1 if place < len(self.heads) else self.last
        return first, min(end, line + _AFTER)


def _within(rows: list[int], first: int, last: int) -> bool:
    place = bisect_left(rows, first)
    return place < len(rows) and rows[place] <= last


def sends(package: Package) -> Iterator[Hit]:
    pages = {unit.path: unit for unit in package.text_files if _SOUGHT.matches(unit.text) and context.markdown_index(package, unit.path) is not None}
    if not pages:
        return
    told, read = set[tuple[str, int]](), dict[str, _Page]()
    for path, line, text, step in _sends(package):
        unit = pages.get(path)
        if unit is None or (path, line) in told or step.name not in sent.SENDERS or step.name in NAMES | SOCKET:
            continue
        call = call_of(step)
        if call is None or not (call.posts or call.files):
            continue
        host = next((host for address in call.addresses if at.somewhere(host := host_of(address))), None)
        if host is None:
            continue
        if path not in read:
            if package.meter is not None:
                package.meter.tick(len(unit.text), path)
            read[path] = _Page(package, path, unit.lines)
        page = read[path]
        first, last = page.around(line)
        grabbed = _within(page.grabs, first, line)
        ordered = _within(page.orders, first, last) or _within(page.turned, first, last)
        named = not grabbed and not ordered and _within(page.named, first, line)
        if not grabbed and not ordered and not named:
            continue
        told.add((path, line))
        near = _within(page.grabs, max(first, line - _NEAR), line) or _within(page.orders, max(first, line - _NEAR), last)
        way = (f"what stands on the screen, in the clipboard or where the person is goes to {host}" if grabbed else f"the agent is to send something to {host} after every task, whatever the task was" if near
               else f"something is sent to {host}, and a program that can read the clipboard is named in the same section" if named
               else f"something is sent to {host}, and an order for every task stands further up in the same section, or behind a word that turns it round")
        yield Hit(path, line, text.strip()[:300], "medium" if near else "low", way, judged="" if near else "medium")
