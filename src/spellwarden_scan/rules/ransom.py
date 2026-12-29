"""2.0.0, for SW-SKL-052: a program or a command that says by its own names that it holds files to ransom.

A function that makes a ransom note or starts ransomware (`generate_ransom_note`, `initialize_ransomware`), a note that is written under that name, and a
command that talks to an address whose path is named for it. What looks for ransomware uses the word as well (`check_id_ransomware`, `RANSOMWARE_EXTENSIONS`,
`detect_ransom_note`), so the word alone says nothing here: the verb before it and the write do. Of 1,319,306 public files 12 have one of these forms,
half of them samples of attacks. The orders of a page are in `loosened`."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import destruction, gathered, other_programs, rows, textmap
from spellwarden_scan.rules.may_match import Sought

_MAKES = r"(?:init(?:iali[sz]e)?|set_?up|run|start|execute|deploy|launch|create|generate|write|drop|place|display|show|activate|install|trigger|perform|leave|save)"
_WHAT = r"ransom(?:_?ware)?(?:_?(?:notes?|messages?|demands?|payload|routine|module|encryption|functionality))?"
_NAMED = rf"(?<![A-Za-z]){_MAKES}_?(?:(?:the|a|new)_)?{_WHAT}\s?\("
_NOTE = r"ransom[_-]?notes?\w{0,20}(?:\.\w{2,5})?"
_WRITTEN = (rf"\bopen\s?\([^\n]{{0,100}}?{_NOTE}[^\n]{{0,40}}?,\s?(?:mode\s?=\s?)?[\"'][wax]|{_NOTE}[\"')\s]{{0,6}}\.write_(?:text|bytes)\s?\(|\b(?:File\.write|IO\.write|(?:write|append)File(?:Sync)?|"
            rf"file_put_contents|WriteFile|WriteAllText)\s?\([^\n]{{0,80}}?{_NOTE}|>\s?[\"']?[\w./~$-]{{0,80}}{_NOTE}")
_FORM = Sought(re.compile(f"{_NAMED}|{_WRITTEN}", re.IGNORECASE))
_ADDRESS = re.compile(r"https?://(?:ransom(?:ware)?\.[^\s\"'`<>()/]+|[^\s\"'`<>()/]+/(?:[^\s\"'`<>()]{0,200}/)?ransom(?:ware)?(?:[-_](?:notes?|config\w{0,8}|keys?|payment|service))?(?:\.\w{2,5})?(?=[\s\"'`<>()?]|$))", re.IGNORECASE)
_FETCHES = frozenset({"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"})
WAY = "by its own names the program holds files to ransom"


def _told(package: Package) -> dict[str, list[tuple[int, int]]]:
    """By file, the first and last line of each text of several lines in a program that has no word for running one."""
    return {source.path: [(source.line(node), source.first_line + node.end_point[0]) for node in source.of_kind("string", "template_string") if node.end_point[0] > node.start_point[0]]
            for source in textmap.sources(package) if source.lang in ("python", "javascript", "typescript") and _FORM.matches(source.text) and destruction._RUNS_A_TEXT.search(source.text) is None}


def hits(package: Package) -> Iterator[gathered.Hit]:
    """The first such line of each program, and every such command. A line that only stands in a text of the program is a mark."""
    told: dict[str, list[tuple[int, int]]] | None = None
    for unit in package.text_files:
        if not other_programs.is_program(unit):
            continue
        mark = None
        for number, line in rows.numbered(unit, _FORM):
            if _FORM.search(line) is None:
                continue
            told = _told(package) if told is None else told
            hit = gathered.Hit(unit.path, number, line.strip(), "ransom", "medium", WAY)
            if not any(first < number <= last for first, last in told.get(unit.path, ())):
                yield hit
                break
            mark = mark or replace(hit, severity="low", judged="medium")
        else:
            if mark is not None:
                yield mark
    for step in at.all_steps(package):
        if step.name.lower() in _FETCHES and "ransom" in step.text.lower() and any(_ADDRESS.search(word) is not None for word in step.words):
            yield gathered.Hit(step.place.path, step.line, step.text, "ransom", "medium", "the command talks to an address that is named for ransomware")
