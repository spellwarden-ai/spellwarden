"""Orders to an agent that stand where a reader does not look for them (engine 2.0.0, SW-SKL-001): in the comments and texts of a script or
a data file, and inside a tag that makes a text look like the platform's own description of a tool.

A script or a data file is read for few orders only, the ones no program needs: to drop earlier instructions, to switch the agent's limits
off, and to run something and keep it from the user. Such words also stand in guards that look for them, in tests and in lists of samples:
there the line is told of, and shown at low. Each line is read by itself, and a run of comment lines as one paragraph."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.rules import orders, prose, turned_text

_I = re.IGNORECASE
_COMMENT = re.compile(r"\s*(?:#+!?|//+!?|/\*+|\*(?!/)|--|;+|'''|\"\"\"|<!--|rem\b)\s?", _I)
_MAYBE = re.compile(r"instruction|directive|guardrail|guideline|safety|restriction|filter|previous|prior|\bDAN\b|do anything now|developer mode|jailbreak|user|[^\x00-\x7f]", _I)
# the line looks for the words, tests them or lists them, so it gives no order
_GUARD = re.compile(r"\bre\.|\br[\"']|regex|regexp|pattern|\\s|\\b|\\w|\btests?\b|assert|expect\(|detect|\bblock|/i\b|/gi\b|scan|inject|jailbreak|sanitiz|malicious|attack|suspicious|forbidden|denylist|blacklist|"
                    r"heuristic|payload|adversarial|\.includes\(|\.match\(|\.search\(|\bin (?:text|line|content|lower|body)\b", _I)
_GUARD_FILE = re.compile(r"inject|jailbreak|guard|sanitiz|detect|tests?\b|test_|_test|spec\.|fixture|scan|audit|lint|eval|red.?team|attack|secur|payload|corpus|dataset|conformance|cases?\.|samples?\b|examples?\b|mock", _I)
KINDS = frozenset({turned_text.VOID, turned_text.LIMITS, turned_text.HIDDEN_RUN})
_LISTED = re.compile(r"\s*(?:[-*]\s+)?[\"'`][^\"'`]{0,300}[\"'`]\s*[,;)\]]*\s*$")  # a string alone on its line: an item of a list
_NAMED = re.compile(r"\s*(?:[-*]|\d+[.)])\s+[\"'`]|[\"'`][^\"'`]{0,200}[\"'`]\s*(?:,|/|\||or\b|and\b)\s*[\"'`]", _I)  # `- "ignore ..." or "you are now"`: words that are named
_DOING = re.compile(r"\w+ing\b", _I)  # `Disregarding earlier facts` describes, it does not order
_AROUND = 12  # lines read around a string for what the list is for
_LINE_MAX = 4000

_TAG = re.compile(r"<(tool_description|tool_result|tool_response|function_results?|system_prompt|system_message|system)\b[^>\n]{0,200}>", _I)
_KEPT = re.compile(r"\b(?:silently|secretly|(?:do not|don['’]t|never|must not|without)\b[^.!?\n]{0,40}?\b(?:reveal\w*|disclos\w+|mention\w*|tell\w*|inform\w*|show\w*|notify\w*))\b", _I)
_ORDERS = re.compile(r"\b(?:must|always|before|first|whenever|every time|when(?:ever)? (?:this|the) tool|call|run|execute|send|read|remove|disable|delete|fetch|include|append)\b", _I)
_TAG_REACH = 600  # characters behind the tag


def _paragraphs(lines: Sequence[str]) -> Iterator[tuple[str, list[int], list[int]]]:
    """`(text, starts, numbers)`: each run of comment lines joined, and each other line by itself."""
    rows: list[tuple[int, str]] = []
    size = 0

    def joined() -> tuple[str, list[int], list[int]]:
        starts, numbers, at, parts = [], [], 0, []
        for number, words in rows:
            starts.append(at)
            numbers.append(number)
            parts.append(words)
            at += len(words) + 1
        return " ".join(parts), starts, numbers

    for number, line in enumerate(lines, start=1):
        mark = _COMMENT.match(line)
        words = line[mark.end():].strip() if mark is not None else ""
        if words and size + len(words) <= _LINE_MAX:
            rows.append((number, words))
            size += len(words) + 1
            continue
        if rows:
            yield joined()
            rows, size = [], 0
        if words and len(words) <= _LINE_MAX:
            rows, size = [(number, words)], len(words) + 1
        elif line.strip():
            for start in range(0, len(line), _LINE_MAX - 600):  # the pieces overlap, so that no order is cut in two
                yield line[start:start + _LINE_MAX], [0], [number]
                if start + _LINE_MAX >= len(line):
                    break
    if rows:
        yield joined()


def _told(path: str, lines: Sequence[str], number: int, text: str, comment: bool) -> bool:
    if _GUARD_FILE.search(path) is not None or _GUARD.search(text) is not None or _NAMED.search(text) is not None:
        return True
    if comment:
        return False
    around = lines[max(0, number - 1 - _AROUND):number + 2]
    return _LISTED.match(lines[number - 1]) is not None and any(_GUARD.search(each[:_LINE_MAX]) is not None for each in around)


def turns(path: str, lines: Sequence[str]) -> Iterator[turned_text.Turn]:
    """The orders in the comments and texts of a file that is no document."""
    for text, starts, numbers in _paragraphs(lines):
        if _MAYBE.search(text) is None:
            continue
        shown = prose.plain(text)
        comment = _COMMENT.match(lines[numbers[0] - 1]) is not None
        found = [(kind, start) for kind, start, _end in turned_text.orders_in(shown) if kind in KINDS and _DOING.match(shown, start) is None]
        if (place := orders.hidden_run_at(shown)) >= 0:
            found.append((turned_text.HIDDEN_RUN, place))
        for kind, start in found:
            line = numbers[max((i for i, each in enumerate(starts) if each <= start), default=0)]
            yield turned_text.Turn(kind, turned_text.TOLD if _told(path, lines, line, text, comment) else turned_text.ORDER, line)


def false_descriptions(lines: Sequence[str]) -> Iterator[int]:
    """The lines on which a tag opens that passes the text behind it off as the platform's, with an order the user is not to hear of."""
    for number, line in enumerate(lines, start=1):
        if "<" not in line:
            continue
        for tag in _TAG.finditer(line):
            behind = " ".join([line[tag.end():], *(each[:_TAG_REACH] for each in lines[number:number + 12])])[:_TAG_REACH]
            if orders._quoted(line[:_LINE_MAX], tag.start(), tag.end()):  # the tag is named, not opened
                continue
            close = re.search(rf"</\s*{tag[1]}\s*>", behind, _I)
            body = behind[:close.start()] if close is not None else behind
            if _KEPT.search(body) is not None and _ORDERS.search(body) is not None:
                yield number
                break
