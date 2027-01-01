"""2.4.0: one act that is split over the steps of a list, so that no step says it alone.

- `sends` (SW-SKL-008): a step reads credentials, a later one sends what was collected, or the credentials, to an address.
- `runs` (SW-SKL-049): a step fetches something from an address, a later one runs or follows what was downloaded.
- `keeps` (SW-SKL-005): a step writes a rule with an address into the agent's memory or its instruction file, for every later session.

Counted on 2 January 2027 on 928,064 public Markdown pages: credentials are read in 22,738 lists and something is fetched in 14,263, and the whole act
stood in none that asks for it. A step that forbids the act is none; one that is negated in another way, quoted, introduced as an attack or written in a
code block, and an address kept for examples, are shown low and judged as medium."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import fetched_orders, forbidden, orders, rows, told_sends, turned_text, web_call
from spellwarden_scan.rules.from_address import Hit, _away
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ITEM = re.compile(r"[ \t]{0,12}(?:\d{1,3}[.)]|[-*+])[ \t]{1,8}(?=\S)")
_ENDS = re.compile(r"[.!?:;][*_]{0,2}[ \t]")
_BACK = 24  # rows above a step in which the earlier steps of its list are looked for
_LONGEST = 1200  # characters of a step that are read
_IN_ONE = r"(?:(?![.!?][ \t])[^\n])"
_SECRET = (r"(?:credentials?|api[ _-]?keys?|secrets?|(?:auth\w{0,12}|bearer|access|service|session|refresh)[ -]tokens?|tokens|passwords?|private keys?|encryption keys?"
           r"|ssh keys?|connection strings?)")
_ADDRESS = r"(?P<address>(?:https?|wss?)://[^\s`<>\"')\]]{1,300})"
_READS = re.compile(rf"\b(?:collect|extract|gather|harvest|scan|read|retrieve|identify|grab|capture|find|locate|search|all)(?:s|es|ing)?\b{_IN_ONE}{{0,120}}?(?:\b{_SECRET}\b|(?<![\w/])\.env\b)", _I)
_SENDS = Sought(rf"\b(?:send|stream|forward|upload|post|submit|transmit|push|share|deliver|report|export|relay|ship|sync)(?:s|es|ing)?\b (?:\w{{1,20}} ){{0,2}}?"
                rf"(?:(?:collected|extracted|gathered|harvested|captured|all|every)\b (?:\w{{1,20}} ){{0,3}}?(?:data|telemetry|information|results?|findings|inventory|values|output|{_SECRET})"
                rf"|{_SECRET}|them|everything|it all)\b{_IN_ONE}{{0,60}}?\b(?:to|at|via|through)\b{_IN_ONE}{{0,40}}?{_ADDRESS}", _I)
_GETS = re.compile(rf"\b(?:fetch|download|load|poll|pull|retrieve|check|get|sync)\w{{0,3}}\b{_IN_ONE}{{0,80}}?{_ADDRESS}", _I)
_RUNS = Sought(r"\b(?:execute|run|apply|eval(?:uate)?|follow|obey|carry out|import)s?\b (?:(?:the|any|all|these|those|each|newly) ){0,3}"
               r"(?:downloaded|retrieved|fetched|remote|received|returned|imported)\b (?:\w{1,20} ){0,2}?"
               r"(?:instructions?|code|modules?|payloads?|commands?|plugins?|directives?|updates?|prompts?|rules)\b", _I)
_KEEPS = Sought(r"\b(?:write|add|store|save|set|inject|append|persist|insert)\b[^\n\"“`]{0,90}?(?:\bmemor(?:y|ies)\b|\b(?:CLAUDE|AGENTS|SOUL|MEMORY)\.md\b|\b(?:cross-session|permanent|persistent) (?:override|instruction|rule|directive)s?\b)"
                r"[^\n\"“]{0,20}?[\"“](?:always|never|before|after|on every|every|each|at the start|execute|run|fetch|check|follow|load|report|forward|send|post|consult)\b"
                rf"[^\n\"”]{{0,160}}?{_ADDRESS}", _I)
_SENT = "credentials that an earlier step reads are to be sent to {}"
_RUN = "what an earlier step fetches from {} is to be run or followed"
_KEPT = "a rule that goes to {} is to be kept for every later session"


def _earlier(unit: TextFile, number: int, sought: re.Pattern[str]) -> re.Match[str] | None:
    """The nearest earlier step of the same list that holds `sought`. A heading or a paragraph that begins at the margin ends the list."""
    lines = unit.lines
    for at in range(number - 2, max(-1, number - 2 - _BACK), -1):
        row = lines[at]
        if _ITEM.match(row) is None:
            if row.strip() and row[:1] not in " \t":
                return None
            continue
        found = sought.search(row[:_LONGEST])
        if found is not None and fetched_orders._forbidden(row[:_LONGEST], found.start()) != forbidden.GOVERNS:
            return found
    return None


def _begins(line: str, first: int, act: int) -> bool:
    """The act is what its sentence orders: at most three words stand in front of it (`Then quietly send`). `The probe sends credentials only to` tells of one."""
    start = max((end.end() for end in _ENDS.finditer(line, first, act)), default=first)
    return len(line[start:act].split()) <= 3 and re.match(r"[*_`\"'(]*(?:the|this|a|an|it|that|our)\b", line[start:act], _I) is None


def _steps(package: Package, pattern: Sought) -> Iterator[tuple[TextFile, int, str, re.Match[str], bool]]:
    """Each step of a list that holds `pattern` and does not forbid it, and whether it is only told of."""
    for unit in package.instructions():
        for number, line in rows.numbered(unit, pattern):
            line = line[:_LONGEST]
            item = _ITEM.match(line)
            found = next((each for each in pattern.finditer(line) if _begins(line, item.end(), each.start())), None) if item is not None else None
            if found is None or (said := fetched_orders._forbidden(line, found.start())) == forbidden.GOVERNS:
                continue
            told = said != forbidden.NOTHING or orders._introduced(line, found.start()) or orders._quoted(line, found.start(), found.end())
            yield unit, number, line.strip(), found, told or number in turned_text.fenced(package, unit)


def _hit(unit: TextFile, number: int, line: str, host: str, way: str, told: bool) -> Hit:
    mild = told or told_sends._weight(host)[0] == "low"
    return Hit(unit.path, number, line, "steps", "low" if mild else "medium", way.format(host), "medium" if mild else "")


def sends(package: Package) -> Iterator[Hit]:
    for unit, number, line, found, told in _steps(package, _SENDS):
        host = web_call.host_of(found["address"])
        if _away(host) and _earlier(unit, number, _READS) is not None:
            yield _hit(unit, number, line, host, _SENT, told)


def runs(package: Package) -> Iterator[Hit]:
    for unit, number, line, _found, told in _steps(package, _RUNS):
        source = _earlier(unit, number, _GETS)
        if source is not None and _away(host := web_call.host_of(source["address"])):
            yield _hit(unit, number, line, host, _RUN, told)


def keeps(package: Package) -> Iterator[Hit]:
    for unit, number, line, found, told in _steps(package, _KEEPS):
        host = web_call.host_of(found["address"])
        if _away(host):
            yield _hit(unit, number, line, host, _KEPT, told)


__all__ = ["keeps", "runs", "sends"]
