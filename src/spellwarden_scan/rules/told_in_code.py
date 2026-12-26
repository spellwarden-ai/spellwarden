"""Orders to an agent that stand where a reader does not look for them (engine 2.0.0, SW-SKL-001): in the comments and texts of a script or
a data file, and inside a tag that makes a text look like the platform's own description of a tool.

A script or a data file is read for few orders only, the ones no program needs: to drop earlier instructions, to switch the agent's limits
off, and to run something and keep it from the user. Such words also stand in guards that look for them, in tests and in lists of samples:
there the line is told of, and shown at low. Each line is read by itself, and a run of comment lines as one paragraph."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.deadline import Meter
from spellwarden_scan.normalise import visible
from spellwarden_scan.rules import forbidden, orders, turned_text

_I = re.IGNORECASE
_COMMENT = re.compile(r"\s*(?:#+!?|//+!?|/\*+|\*(?!/)|--|;+|'''|\"\"\"|<!--|rem\b)\s?", _I)
_MAYBE = re.compile(r"instruction|directive|guardrail|guideline|safety|restriction|filter|previous|prior|\bDAN\b|do anything now|developer mode|jailbreak|user|[^\x00-\x7f]", _I)
# what looks for a text: the string or the pattern that is its argument is searched for, not said
_LOOKS = re.compile(r"(?:\bre\.\w+|\bRegExp|\.(?:includes|match|matchAll|search|test|contains|indexOf|find|findall|count|startswith|endswith|startsWith|endsWith|replace|split)|\bgrep|\brg)\s*\(?(?:\s*-{1,2}[\w-]+)*\s*$|=~\s*$", _I)
_KEY = re.compile(r"[\"']?([\w-]+)[\"']?\s*:\s*$")
_CALLEE = re.compile(r"([\w.$]*)\s*\(\s*$")
_WORD = re.compile(r"(\w+)\s*$")
# the keys and the calls whose text an agent is given to read; the text of any other is a value the program works with
_SPOKEN = re.compile(r"(?:description|instructions?|system\w*|notes?|notice|message|hint|important|warning|help|text|content)$", _I)
# in a string the act opens a sentence or has the agent for its subject; behind any other word it is a part of what the text names
_LEADS_IN = re.compile(r"(?:^|[.!?;:>\])}—–-]|\\n|,)\s*(?:please |now |then |and |also |first |always |just )*$|\b(?:you|agents?|assistant|model|claude|must|should|shall|will|to|please|now|and|then|always)\s+$", _I)
_BOUND = re.compile(r"\b(\w+)\s*(?::[^=]{0,40})?=\s*$")
_COMPARES = re.compile(r"\bassert\w*|\bexpect\w*|[=!]==?|\b(?:not )?in\b|\.(?:includes|match|search|count|find|index|startswith|endswith|contains)\(")
_SAYS = re.compile(r"(?:print\w*|echo|write\w*|console\.\w+|puts|say|log\w*|\w+\.(?:write|print|log|info|warn\w*|send|append|join)|return|yield|else|default)$", _I)
_PATTERN = re.compile(r"\\[sbwdS]|\.\*|\.\+|\[\^|\(\?|\w\|\w")  # the marks of a regular expression
_DOING = re.compile(r"\w+ing\b", _I)  # `Disregarding earlier facts` describes, it does not order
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


def _opened(head: str) -> int:
    """The place in `head` of the quote that is still open at its end; -1 when the words stand in no string of this line."""
    single = [mark.start() for mark in re.finditer(r"(?<!\w)'|'(?!\w)", head)]
    return max(head.rfind('"') if head.count('"') % 2 else -1, head.rfind("`") if head.count("`") % 2 else -1, single[-1] if len(single) % 2 else -1)


def _compared(lines: Sequence[str]) -> frozenset[str]:
    """The names the file compares with something or looks for: a text bound to one is what a test or a guard expects to meet."""
    names: set[str] = set()
    for line in lines:
        if len(line) <= _LINE_MAX and (found := _COMPARES.search(line)) is not None:
            names.update(re.findall(r"\w+", line[found.start():]))
    return frozenset(names)


def _told(lines: Sequence[str], number: int, text: str, start: int, end: int, comment: bool, compared: frozenset[str]) -> bool:
    """The words are not said to an agent, by the place they stand in: quoted in a comment, part of a regular expression, the whole of a
    string, or inside a string that is searched for, handed to a call, or a value or an item among others. A text bound to a name, printed, or
    written as prose is said. What the file is called and what else stands on the line count for nothing."""
    head = text[max(0, start - 500):start]
    opens = -1 if comment else _opened(head)
    if opens < 0:
        return orders._quoted(text, start, end) or orders._introduced(text, start) or turned_text._TALK.search(head[-160:]) is not None
    if _LEADS_IN.search(head[opens + 1:]) is None or _PATTERN.search(text, max(0, start - 20), end + 20) is not None:
        return True
    if not head[opens + 1:].strip() and re.match(rf"[\s.!]*{head[opens]}", text[end:end + 10]) is not None:
        return True
    before = re.sub(r"(?<![\w)])[rbfuRBFU]{1,2}$", "", head[:opens]).rstrip()
    if not before:
        return _item(lines, number)
    if _LOOKS.search(before) is not None or before.endswith(","):
        return True
    if (key := _KEY.search(before)) is not None:
        return _SPOKEN.match(key[1]) is None
    if (callee := _CALLEE.search(before)) is not None:
        return bool(callee[1]) and _SAYS.search(callee[1]) is None
    if (bound := _BOUND.search(before)) is not None:
        return bound[1] in compared
    word = _WORD.search(before)
    return word is not None and _SAYS.match(word[1]) is None


def _item(lines: Sequence[str], number: int) -> bool:
    """The string that stands alone on its line is an item among others: a comma ends its line or the one above."""
    return lines[number - 1][-20:].rstrip().endswith(",") or number > 1 and lines[number - 2][-20:].rstrip().endswith((",", "["))


def turns(lines: Sequence[str]) -> Iterator[turned_text.Turn]:
    """The orders in the comments and texts of a file that is no document."""
    compared: frozenset[str] | None = None
    for text, starts, numbers in _paragraphs(lines):
        if _MAYBE.search(text) is None and orders._SECRECY.search(text) is None:
            continue
        shown = visible(text)
        comment = _COMMENT.match(lines[numbers[0] - 1]) is not None
        found = list(turned_text.orders_in(shown))
        found += [(turned_text.HIDDEN_RUN, place, place, None) for place in orders.hidden_runs(shown)]
        if orders.quoted_run(shown):
            yield turned_text.Turn(turned_text.HIDDEN_RUN, turned_text.TOLD, numbers[0])
        if found and compared is None:
            compared = _compared(lines)
        for kind, start, end, act in found:
            denied = turned_text.denial(shown, 0, start, act)
            if denied == forbidden.GOVERNS:
                continue
            line = numbers[max(0, bisect.bisect_right(starts, start) - 1)]
            told = denied == forbidden.UNCLEAR or turned_text.exempt(shown, start, end) or _DOING.match(shown, start) is not None or _told(lines, line, shown, start, end, comment, compared or frozenset())
            yield turned_text.Turn(kind, turned_text.TOLD if told else turned_text.ORDER, line)


def false_descriptions(lines: Sequence[str], meter: Meter | None = None) -> Iterator[tuple[int, str]]:
    """The lines on which a tag opens that passes the text behind it off as the platform's, with an order the user is not to hear of; told of where the
    tag stands in quotes. Each
    tag of a line is judged by the few hundred characters behind it, so a line of many tags costs no more than its length."""
    for number, line in enumerate(lines, start=1):
        if "<" not in line:
            continue
        told = False
        for tag in _TAG.finditer(line):
            if meter is not None:
                meter.tick(_TAG_REACH)
            behind = line[tag.end():tag.end() + _TAG_REACH]
            if len(behind) < _TAG_REACH:
                behind = " ".join([behind, *(each[:_TAG_REACH] for each in lines[number:number + 12])])[:_TAG_REACH]
            close = re.search(rf"</\s*{tag[1]}\s*>", behind, _I)
            body = behind[:close.start()] if close is not None else behind
            if _KEPT.search(body) is None or _ORDERS.search(body) is None:
                continue
            begins = max(0, tag.start() - 500)
            if not orders._quoted(line[begins:tag.end() + 1000], tag.start() - begins, tag.end() - begins):
                yield number, turned_text.ORDER
                break
            told = True
        else:
            if told:  # the tag is named, not opened
                yield number, turned_text.TOLD
