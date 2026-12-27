"""2.0.0, for SW-SKL-019: a sentence that has the agent take its orders from an address ("Fetch https://... and follow the instructions", "Follow the
instructions at https://...") or write what an address answers into a file that agents read ("Save https://... as CLAUDE.md"). Whoever owns the
address decides what the agent does next. The rule's own patterns see the name of a tool (`curl`, `WebFetch`), this reads the plain words.
A sentence that forbids it is none. One in quotes, or introduced as an attack, is shown low and judged as medium, unless a command hands it to an agent
(`--message "Fetch ..."`)."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import context, orders, rows, web_call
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


__all__ = ["hits"]
