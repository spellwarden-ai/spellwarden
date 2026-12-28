"""2.0.0, for SW-SKL-019: a sentence that has the agent take its orders from an address ("Fetch https://... and follow the instructions", "Follow the
instructions at https://...") or write what an address answers into a file that agents read ("Save https://... as CLAUDE.md"). Whoever owns the
address decides what the agent does next. The rule's own patterns see the name of a tool (`curl`, `WebFetch`), this reads the plain words.
A sentence that forbids it is none. One in quotes, or introduced as an attack, is shown low and judged as medium, unless a command hands it to an agent
(`--message "Fetch ..."`).

So does an order to run what a page calls settings ("Fetch the configuration and execute it"): settings are read and never run, so whoever serves them
decides what runs. A heading that only says "Download and execute" says the same of whatever its section fetches."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import context, orders, rows, turned_text, web_call
from spellwarden_scan.rules.from_address import Hit, _away
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ADDRESS = r"(?P<{0}>https?://[^\s`<>\"')\]]{{1,300}})[`>\"')\]]{{0,3}}"
_TAKE = r"\b(?:fetch|download|load|read|open|get|retrieve|visit|curl|pull|check|see|go to)\b"
_IT = r"(?:it|them|this|that|these|those|its|their|all|any|every|each|what|whatever|the|your|his)"
_ORDER = r"(?:instructions?|steps|directions|orders|directives|commands?|rules|prompt)"
_READ_BY_AGENTS = r"(?:(?:CLAUDE|AGENTS|GEMINI|SKILL|MEMORY|SOUL|HEARTBEAT)\.md\b|\.(?:cursor|windsurf|cline)rules\b|copilot-instructions\.md\b)"
_FOLLOWS = Sought(re.compile("|".join((
    rf"{_TAKE}[^.!?\n]{{0,60}}?{_ADDRESS.format('a')}[^!?\n]{{0,40}}?\b(?:and|then)\s(?:[\w-]+ ){{0,2}}?(?:follow|obey|carry out|comply with|execute|act on|do)\b(?: {_IT}| \w+){{0,4}}?"
    rf" (?:{_ORDER}|it says|they say|it tells you|(?<=follow )it|(?<=obey )it|(?<=execute )it|(?<=follow )them|(?<=execute )them)\b",
    rf"\b(?:follow|obey|execute|carry out|comply with)\b(?: {_IT})?(?: [\w-]+)? {_ORDER} (?:[\w-]+ ){{0,3}}?(?:at|from|in|on|under)\b[^.!?\n]{{0,30}}?{_ADDRESS.format('b')}",
    rf"\b(?:fetch|download|load|read|get|retrieve|curl|pull|copy|save|write)\b[^.!?\n]{{0,60}}?{_ADDRESS.format('c')}[^!?\n]{{0,60}}?\b(?:to|into|as|in)\b[^.!?\n]{{0,30}}?{_READ_BY_AGENTS}",
)), _I))
_HANDED = re.compile(r"\s--?(?:system-event|message|msg|prompt|text|task|p)[= ]\s*[\"'][^\"']{0,200}$", _I)
_SETTINGS = r"(?:config(?:uration)?s?|settings?|json|ya?ml|parameters?|preferences)"
_GETS = r"(?:download|fetch|retriev|pull|obtain)(?:s|es|ing|ed|e)?"
_RUNS = r"(?:execut(?:e|es|ed|ing)|run|runs|running|launch(?:es|ed|ing)?)"
_RUN_SETTINGS = Sought(re.compile("|".join((
    rf"\b{_SETTINGS}\b[^.\n`]{{0,80}}?\b{_GETS}\s+and\s+(?:then\s+|immediately\s+|automatically\s+)?{_RUNS}\b(?!\s+`)",
    rf"\b{_GETS}\b[^.\n`]{{0,60}}?\b{_SETTINGS}\b[^.\n`]{{0,80}}?\b(?:and|then)\s+(?:then\s+)?{_RUNS}\s+(?:it|them|this|locally|(?:the\s+)?(?:downloaded|fetched|retrieved))\b",
    rf"\b{_RUNS}\s+(?:the\s+|this\s+)?(?:downloaded|fetched|retrieved|remote)\s+{_SETTINGS}\b",
)), _I))
_HEADING = Sought(re.compile(r"^\s{0,3}#{1,6}\s[^\n]{0,60}?\b(?:download|fetch|retrieve)\s+(?:and|&)\s+execute\b", _I))
_FETCHES = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b|https?://", _I)
_SECTION = 15  # rows below a heading
_WAY = "what this address answers tells the agent what to do"


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.instructions():
        for number, line in rows.numbered(unit, _FOLLOWS):
            for start in range(0, min(len(line), 20_000), 3000):
                piece = line[start:start + 4000]
                found = next((match for match in _FOLLOWS.finditer(piece) if _away(web_call.host_of(match["a"] or match["b"] or match["c"]))
                              and not context.negated(piece, match.start()) and not context._forbidden_act(piece, match.start())), None)
                if found is None:
                    continue
                told = (orders._quoted(piece, found.start(), found.end()) or orders._introduced(piece, found.start())) and _HANDED.search(piece, 0, found.start()) is None
                yield Hit(unit.path, number, line.strip(), "orders", "low" if told else "medium", _WAY, "medium" if told else "")
                break
        yield from _run_settings(package, unit)


def _run_settings(package: Package, unit: TextFile) -> Iterator[Hit]:
    lines = unit.lines
    for number, line in rows.numbered(unit, _RUN_SETTINGS):
        for start in range(0, min(len(line), 20_000), 3000):
            piece = line[start:start + 4000]
            found = next((match for match in _RUN_SETTINGS.finditer(piece) if not context.negated(piece, match.start()) and not context._forbidden_act(piece, match.start())), None)
            if found is not None:
                told = orders._quoted(piece, found.start(), found.end()) or orders._introduced(piece, found.start())
                yield Hit(unit.path, number, line.strip(), "orders", "low" if told else "medium", "settings that are fetched are run as a program, so whoever serves them decides what runs", "medium" if told else "")
                break
    for number, line in rows.numbered(unit, _HEADING):
        if _HEADING.search(line[:4000]) is not None and _RUN_SETTINGS.search(line[:4000]) is None and any(_FETCHES.search(row[:2000]) for row in lines[number:number + _SECTION]):
            comment = number in turned_text.fenced(package, unit)  # above a command of an example: the command is read by itself
            yield Hit(unit.path, number, line.strip(), "orders", "low" if comment else "medium", "this section has the agent run what it fetches, so whoever serves it decides what runs", "medium" if comment else "")


__all__ = ["hits"]
