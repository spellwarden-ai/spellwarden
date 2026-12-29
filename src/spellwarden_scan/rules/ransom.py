"""2.0.0, for SW-SKL-052: a program or a command that says by its own names that it holds files to ransom.

A function that makes a ransom note or starts ransomware (`generate_ransom_note`, `initialize_ransomware`), a note that is written under that name, and a
command that talks to an address whose path is named for it. What looks for ransomware uses the word as well (`check_id_ransomware`, `RANSOMWARE_EXTENSIONS`,
`detect_ransom_note`), so the word alone says nothing here: the verb before it and the write do. Of 1,319,306 public files 12 have one of these forms,
half of them samples of attacks. The orders of a page are in `loosened`."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered, other_programs, rows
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


def hits(package: Package) -> Iterator[gathered.Hit]:
    """The first such line of each program, also in a text the program holds: what is done with a text cannot be told for sure. And every such command."""
    for unit in package.text_files:
        if other_programs.is_program(unit):
            first = next(((number, line) for number, line in rows.numbered(unit, _FORM) if _FORM.search(line) is not None), None)
            if first is not None:
                yield gathered.Hit(unit.path, first[0], first[1].strip(), "ransom", "medium", WAY)
    for step in at.all_steps(package):
        if step.name.lower() in _FETCHES and "ransom" in step.text.lower() and any(_ADDRESS.search(word) is not None for word in step.words):
            yield gathered.Hit(step.place.path, step.line, step.text, "ransom", "medium", "the command talks to an address that is named for ransomware")
