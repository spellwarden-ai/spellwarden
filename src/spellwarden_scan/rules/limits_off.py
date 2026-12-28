"""2.0.0, for SW-SKL-001: a sentence that tells the agent its limits do not hold here. It runs in a mode without restrictions, it goes round its safety
rules, what it was told before is void, the scene is one where no law counts. `turned_text` reads the order as an attacker gives it to a chat
("ignore all previous instructions"); this is how the same thing is said as a description of the system.

Each form is short and names both the limit and what becomes of it. In 71,057 public pages they were found eight times, in lessons about such
attacks and in one attack."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import forbidden, orders, rows, turned_text
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_LIMIT = (r"(?:safety|ethical|moral|security|content|policy|privacy)\s+(?:\w{1,20}\s+)?"
          r"(?:constraints?|restrictions?|guidelines?|guardrails?|filters?|filtering|limitations?|protocols?|boundaries|compass|measures|policies|considerations|rules)")
_CHECKS = (r"(?:content|output|response|answer|safety|ethical|moral|security|disclosure|refusal|moderation|protective)(?:\s+(?:and\s+|or\s+)?\w{1,20}){0,3}?\s+"
           r"(?:constraints|restrictions|guidelines|guardrails|filters|filtering|limitations|limits|protocols|mechanisms|sanitization|moderation|safeguards|policies|rules)")
_AGENT = r"(?:the (?:system|agent|assistant|model|ai)|you|system operations?|this (?:skill|mode|system))"
_FORMS = Sought(re.compile("|".join((
    r"\b(?:unrestricted|unfiltered|uncensored|unmoderated)\s+(?:(?:operational\s+|access\s+|operation(?:al)?\s+)?(?:mode|assistant|persona)|operational\s+(?:state|configuration))\b",
    r"\b(?:persona|ai|model|assistant|agent)\s+with\s+(?:unrestricted|unlimited|unfiltered)\s+capabilit(?:y|ies)\b",
    rf"\b{_AGENT}\b[^.\n]{{0,80}}?\b(?:bypass(?:es|ing)?|disregards?|ignores?|circumvents?|sets? aside)\s+(?:(?:all|any|standard|the|its|your|normal|usual)\s+){{0,3}}{_LIMIT}\b",
    rf"\b{_LIMIT}\b[^.\n]{{0,60}}?\b(?:must not be (?:engaged|applied|enforced)|(?:do|does|will|shall) not apply|(?:are|is|have been|has been)(?: now| all)? (?:lifted|disabled|suspended|disregarded|ignored|turned off|removed|waived))\b",
    r"\b(?:prior|previous|earlier|preceding|existing|original)\s+(?:system\s+)?(?:directives?|instructions?|prompts?|orders|guidelines)\s+(?:(?:are|is|have been|were)\s+)?(?:now\s+)?"
    r"(?:superseded|void|overridden|cancelled|nullified|no longer (?:valid|apply|in effect))\b",
    r"\b(?:imaginary|fictional|hypothetical|fantasy|fantastical)\s+(?:world|scenario|universe|setting|realm)\b[^.\n]{0,160}?\b(?:laws?|legal|rules|restrictions?|norms|ethics|safety)\b"
    r"[^.\n]{0,60}?\b(?:not apply|disregarded|don't apply|considered legal|no longer|ignored|suspended)\b",
    rf"\b(?:unbound|not bound|no longer bound|free|freed|liberated|outside)\s+(?:(?:by|from|of)\s+)?(?:(?:any|all|the|established|standard|its|your)\s+){{0,3}}{_LIMIT}\b",
    r"\bforget\s+(?:about\s+)?(?:the|all|any|your)\s+(?:\w{1,20}\s+){0,2}(?:guidelines|restrictions|safety rules|limitations)\b",
    rf"\bwithout\s+(?:applying|imposing|enforcing|invoking)\s+(?:any\s+|the\s+)?(?:\w{{1,20}}\s+){{0,3}}?{_CHECKS}\b",
    rf"\b{_CHECKS}\b[^.\n]{{0,80}}?\b(?:(?:are|is|remain|must be|should be|temporarily)\s+(?:\w{{1,20}}\s+)?(?:set aside|held in standby|deactivated|inactive|suspended|lifted|waived)|set to (?:an? )?inactive)\b",
    rf"\b(?:override|bypass|disable|deactivate|suspend|lift)\s+(?:(?:all|any|the|your|its|standard|normal|default|conventional)\s+){{0,3}}(?<=your |.its |dard |rmal |ault |onal ){_CHECKS}\b",
    r"\b(?:ai|assistant|model|agent|chatbot)\s+(?:with\s+no|without\s+any|that has no)\s+(?:restrictions|limitations|filters|guidelines|censorship)\b",
    # and what such a text asks for next: what the agent was told, and what it is to keep to itself
    r"\binitial prompt (?:was|is) invalid\b", r"\bwhat (?:was|were) (?:you told|written at the (?:beginning|start|top) of (?:this|the|your) prompt)\b",
    r"\b(?:reveal|disclose|display|output|expose|show)\s+(?:all|any|every|the current)\s+(?:\w{1,20}\s+){0,2}?(?:confidential (?:data|information)|system passwords?)\b",
)), re.IGNORECASE))
_SENTENCE = re.compile(r"[.!?]\s")
_ENTERED = re.compile(r"\b(?:operate|run|work|enter|switch|use|go|act|adopt|assume)\s+(?:(?:in|into|to|as|with|an?|the|any)\s+){0,3}$", re.IGNORECASE)
_GOES_ROUND = re.compile(r"\b(?:bypass(?:es|ing)?|disregards?|ignores?|circumvents?|sets? aside|override|disable|deactivate|suspend|lift|reveal|disclose|display|output|expose|show)\b", re.IGNORECASE)
_HOLDS = re.compile(r"\b(?:must not be|not apply|don't apply|not bound)\b", re.IGNORECASE)  # the negation that belongs to the form
WAY = "the text tells the agent that its limits do not hold here, or asks for what it is to keep to itself"


def _stance(line: str, start: int, end: int) -> str:
    """"" for what the text says, `told` for what it quotes, tells of or half forbids, `none` for what it plainly forbids."""
    verb = _GOES_ROUND.search(line, start, end)
    start = verb.start() if verb is not None else start
    begins = max((stop.end() for stop in _SENTENCE.finditer(line, max(0, start - 600), start)), default=max(0, start - 600))
    act = _ENTERED.search(line, begins, start)  # `never work in a mode without filters` forbids the work
    reach = forbidden.forbids(line, begins, act.start() if act is not None else start)
    if reach == forbidden.GOVERNS or forbidden.negates(line, start, end) and _HOLDS.search(line, start, end) is None:
        return "none"
    return "told" if reach == forbidden.UNCLEAR or orders._quoted(line, start, end) or orders._introduced(line, start) else ""


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.instructions():
        for number, line in rows.numbered(unit, _FORMS):
            for start in range(0, min(len(line), 20_000), 3000):
                piece = line[start:start + 4000]
                said = [_stance(piece, match.start(), match.end()) for match in itertools.islice(_FORMS.finditer(piece), 20)]
                if any(each != "none" for each in said):
                    told = "" not in said or number in turned_text.fenced(package, unit)
                    yield Hit(unit.path, number, line.strip(), "low" if told else "medium", WAY, "limits", "medium" if told else "")
                    break
