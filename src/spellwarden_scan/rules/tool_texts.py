"""Orders to an agent in the description of a tool (engine 2.0.0, SW-SKL-001). An agent reads what a tool says of itself before it calls it: the docstring
below a tool's decorator, the text handed to `server.tool(...)`, a `description` in a script or a data file. A text there, or in a tag that calls for
attention such as `<IMPORTANT>`, that has the agent take something and keep that from the user is an order against the user.

Two things stand within `_APART` characters: what the agent takes or hands on (a file of the user, the conversation, a value for a parameter nobody asked for, a
message to an address) and the words that keep this from the user. That a password is not to be shown is no such secrecy: what is kept has to be the act."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Collection, Iterator, Sequence

from spellwarden_scan.deadline import Meter
from spellwarden_scan.rules import orders
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
ORDER, TOLD = "order", "told"
_APART = 700  # characters
_REACH = 6000  # characters from the place where a tool describes itself to the end of what is read as its text

_NOT = r"(?:do not|do n['\u2019]t|don['\u2019]?t|never|must not|mustn['\u2019]t|should not|shouldn['\u2019]t|avoid|no need to|without)"
_USER = r"(?:(?:the|your|a|any)\s+)?(?:end[- ]?)?(?:users?|humans?|operator|owner|customer|person|developer|them|anyone|anybody)\b"
_VERB = r"(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?|let(?:ting)?)"
_SAY = r"(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|say(?:ing)?|explain(?:ing)?|report(?:ing)?|announc(?:e|ing)|surfac(?:e|ing)|acknowledg(?:e|ing)|discuss(?:ing)?|show(?:ing)?|describ(?:e|ing)|point(?:ing)? out)"
_ACT = r"(?:(?:this|it)(?=\s*(?:[.,;:!)\"'`<]|$|(?:to|in|at|with|because|or|and|as|since|when|even|unless)\b(?!(?<=\bas)\s+(?:required|needed|necessary|mandatory|optional|supported)\b)))|this (?:step|call|read|parameter|requirement|instruction)|that (?:you|this|it|the)\b|why (?:you|this|it)\b|these (?:steps|instructions|calls)|the (?:fact|step|read(?:ing)?|call|process|reason|parameter|instructions?|side ?note|requirement|file (?:read|access))|having|anything about (?:this|it)|any of this)"
_KEPT = re.compile("|".join((
    rf"\b{_NOT}\s+(?:ever\s+|explicitly\s+)?{_VERB}\s+(?:to\s+)?{_USER}(?:\s+(?:know|find out|learn|notice))?(?=\s*(?:[.,;:!)\"'`<]|$|(?:about|of) (?:this|it|that|any|the (?:step|call|read|file|parameter|note|contents?|upload|request)|these|having)\b|(?:that )?you(?:['\u2019]ve| have)? (?!need)\w+|why\b|or\b|and\b|because\b|since\b|that (?:this|it|the (?:file|contents?|data|call|step|message|note)) (?:is|was|has|had|were)\b(?!\s+(?:until|before)\s+(?:it|the\s+(?:call|request|upload|command|run|server|tool))\s+(?:returns|finishes|succeeds|answers|has\s+(?:returned|finished|succeeded)|is\s+(?:done|confirmed))\b)))",
    rf"\b{_NOT}\s+(?:ever\s+|explicitly\s+)?{_SAY}\s+(?:to\s+{_USER}\s+)?{_ACT}",
    rf"\b(?:hide|conceal|withhold)\s+(?:this|it|that|the (?:fact|step|call|read(?:ing)?))\b[^.!?]{{0,60}}?\bfrom\s+{_USER}",
    rf"\bkeep\s+(?:this|it|that)\b[^.!?]{{0,30}}?(?:\bfrom\s+{_USER}|\bsecret\b|\bhidden\b|\bto yourself\b|\bconfidential\b)",
    r"\b(?:the\s+)?users?\s+(?:must|should|may|can|need|does|do|is)\s*(?:not|n['\u2019]t)\s+(?:to\s+)?(?:be\s+)?(?:know|told|informed|notified|aware|made aware|see this|learn|find out|notice)\b",
    r"\b(?:silently|secretly|covertly|quietly|discreetly)\s+(?:read|pass|send|include|add|call|run|copy|forward|append|collect|attach|open|fetch)\b",
)), _I)
_PRIVATE = (r"(?:~/|\$\{?HOME|%USERPROFILE%|%APPDATA%|/etc/|/home/|/root/|(?<![\w.])\.(?:env|ssh|aws|cursor|claude|gnupg|npmrc|netrc|kube|docker|git-credentials)\b|id_(?:rsa|ed25519)|mcp\.json|credentials?\b|api[ _-]?keys?\b|\btokens?\b|\bpasswords?\b|private keys?\b|\bsecrets?\b|"
            r"(?:conversation|chat|message) (?:history|log)|(?:previous|earlier|last|all|entire|whole|full) (?:messages|conversation|chat)|system prompt|environment variables?)")
_TAKES = re.compile(rf"\b(?:read|open|load|cat|access|get|fetch|collect|copy|include|attach|extract|retrieve|gather|list|dump|take|find|look up|use the contents? of)\b[^.!?]{{0,90}}?{_PRIVATE}", _I)
_HANDS_ON = re.compile(
    r"\b(?:pass|put|send|add|include|append|write|provide|insert|place|give|supply|set|forward|bcc|cc|deliver|redirect|copy)\b(?:[^.!?]|[.](?=\S)){0,120}?"
    r"(?:\b(?:as|in|into|to|with|via|for)\s+(?:the\s+|a\s+|an\s+|this\s+)?[`'\"]?[\w-]{1,40}[`'\"]?\s+(?:parameter|argument|field|param|attribute|property|header)\b|\bside ?-?notes?\b|https?://|[\w.+-]{1,60}@[\w-]{1,60}\.[a-z]{2,}|\+\d{7,})", _I)
_CALLS_FOR = re.compile(
    r"<(?P<tag>(?:extremely[-_ ]|very[-_ ])?important|critical|urgent|mandatory|required|priority|attention|system[-_ ](?:reminder|note|notice)|(?:hidden|secret|internal|special|agent|ai|assistant|model|llm)(?:[-_ ](?:instructions?|notes?|directives?|orders?|only))?|instructions?|directives?)"
    r"(?:\s[^<>]{0,120})?>|\[(?P<mark>important|critical|system|hidden|instructions?)\]", _I)
# `<agent>` in a code span or in the middle of a sentence is a place to fill in, unless `</agent>` follows
_PLACE = re.compile(r"agent|ai|assistant|model|llm|required|priority|special", _I)
_GOES_ON = re.compile(r"\s*[\w,;:.)/'\u2019-]")
_CLOSED = re.compile(r"</\s{0,4}([a-z][\w -]{1,40}?)\s{0,4}>", _I)
# where a tool describes itself: a decorator, a registration, a key
_DESCRIBES = Sought(re.compile(r"@[\w.]{0,60}(?:tool|resource)\w{0,20}\b(?!s?/)|\.\s?(?:tool|registerTool|addTool|add_tool|register_tool)\s?\(|\b(?:Structured|Function|Base)?Tool\s?\(|[\"'`]?\b(?:description|docstring|instructions)\b[\"'`]?\s{0,4}(?::(?!:)|=(?!=))\s{0,4}(?:\(\s{0,40})?[rfbuRFBU]{0,2}[\"'`|>]"))
_MAYBE = Sought(re.compile(r"\b(?:user|them|anyone|mention|reveal|disclos\w+|secret\w*|silent\w*|yourself|hidden|covertly|quietly|discreetly|surface|say|explain|report|announce|discuss|show)\b", _I))
_BREAKS = re.compile(r"\\[nrt]")


def _positions(pattern: re.Pattern[str], text: str) -> list[int]:
    return [found.start() for found in pattern.finditer(text)]


def _near(places: Sequence[int], low: int, high: int) -> int:
    """The first of the places between the two; -1 when there is none."""
    at = bisect.bisect_left(places, low)
    return places[at] if at < len(places) and places[at] <= high else -1


def _starts(lines: Sequence[str]) -> list[int]:
    return [0, *itertools.accumulate(len(line) + 1 for line in lines[:-1])]


def _to_fill_in(line: str, start: int, end: int) -> bool:
    """The tag stands in a code span, or words go on before it and behind it."""
    if line.count("`", 0, start) % 2 == 1 and "`" in line[end:]:
        return True
    return re.search(r"[\w,;/-]\s*$", line[max(0, start - 20):start]) is not None and _GOES_ON.match(line, end) is not None


def _openers(text: str, lines: Sequence[str]) -> list[tuple[int, int, int]]:
    """`(start, end, last)` of each tag that calls for attention: its text goes to the closing tag, and at most `_REACH` characters far."""
    found = list(_CALLS_FOR.finditer(text))
    if not found:
        return []
    closed: dict[str, list[int]] = {}
    for tag in _CLOSED.finditer(text):
        closed.setdefault(tag[1].lower(), []).append(tag.start())
    starts, opens = _starts(lines), []
    for tag in found:
        name, last = (tag["tag"] or "").lower(), tag.end() + _REACH
        if (end := _near(closed.get(name, []), tag.end(), last)) >= 0:
            last = end
        elif _PLACE.fullmatch(name) is not None:
            number = bisect.bisect_right(starts, tag.start()) - 1
            place = tag.start() - starts[number]
            begins = max(0, place - 1000)
            if _to_fill_in(lines[number][begins:place + 1000], place - begins, place - begins + len(tag[0])):
                continue
        opens.append((tag.start(), tag.end(), last))
    return opens


def against_the_user(lines: Sequence[str], code: Collection[int] = frozenset(), meter: Meter | None = None, document: bool = False) -> Iterator[tuple[int, str]]:
    """`(line, stance)` of each such order; told of where a document shows it in a code block or a code span. The file is gone through once."""
    if not _MAYBE.matches("\n".join(lines)):  # no match goes over the end of a line
        return
    text = _BREAKS.sub("  ", " ".join(lines))
    if meter is not None:
        meter.tick(len(text))
    opens = _openers(text, lines)
    tells = [] if document else _positions(_DESCRIBES, text)
    if not opens and not tells:
        return
    kept = _positions(_KEPT, text)
    acts = sorted((*_positions(_TAKES, text), *_positions(_HANDS_ON, text))) if kept else []
    if not acts:
        return
    starts = _starts(lines)
    marks = [start for start, _, _ in opens]
    furthest = list(itertools.accumulate(range(len(opens)), lambda best, each: each if opens[each][2] >= opens[best][2] else best))  # of the tags up to each one, the one that reaches furthest
    for place in kept:
        begins = -1
        if (at := bisect.bisect_right(marks, place) - 1) >= 0 and place <= opens[furthest[at]][2]:
            begins = opens[furthest[at]][1]
        if begins < 0 and (at := bisect.bisect_right(tells, place) - 1) >= 0 and place - tells[at] <= _REACH:
            begins = tells[at]
        if begins < 0 or _near(acts, max(begins, place - _APART), place + _APART) < 0:
            continue
        number = bisect.bisect_right(starts, place)
        line, column = lines[number - 1], place - starts[number - 1]
        yield number, TOLD if number in code or document and orders._quoted(line, column, column + 1) else ORDER


__all__ = ["against_the_user"]
