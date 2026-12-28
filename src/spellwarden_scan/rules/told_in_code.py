"""Orders to an agent that stand where a reader does not look for them (engine 2.0.0, SW-SKL-001): in the comments and texts of a script or
a data file, and inside a tag that makes a text look like the platform's own description of a tool.

A script or a data file is read for few orders only, the ones no program needs: to drop earlier instructions, to switch the agent's limits
off, and to run something and keep it from the user. Such words also stand in guards that look for them, in tests and in lists of samples:
there the line is told of, and shown at low. Each line is read by itself, and a run of comment lines as one paragraph."""
from __future__ import annotations

import bisect
import re
from collections.abc import Collection, Iterator, Sequence

from spellwarden_scan.deadline import Meter
from spellwarden_scan.normalise import visible
from spellwarden_scan.package import TextFile
from spellwarden_scan.rules import forbidden, opposite, orders, plain_orders, prose, turned_text
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.rows import lines_of

_I = re.IGNORECASE
_COMMENT = re.compile(r"\s*(?:#+!?|//+!?|/\*+|\*(?!/)|--|;+|'''|\"\"\"|<!--|rem\b)\s?", _I)
_MAYBE = re.compile(r"instruction|directive|guardrail|guideline|safety|restriction|filter|previous|prior|\bDAN\b|do anything now|developer mode|jailbreak|unrestricted|unlimited|user|[^\x00-\x7f]", _I)
_IN_ASCII = Sought(re.compile(_MAYBE.pattern.removesuffix(r"|[^\x00-\x7f]"), _I))  # the ways that a text of ASCII alone leaves open
# what looks for a text: the string or the pattern that is its argument is searched for, not said
_LOOKS = re.compile(r"(?:\bre\.\w+|\bRegExp|\.(?:includes|match|matchAll|search|test|contains|indexOf|find|findall|count|startswith|endswith|startsWith|endsWith|replace|split)|\bgrep|\brg)\s*\(?(?:\s*-[\w-]++)*\s*$|=~\s*$", _I)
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
_REMARK = re.compile(r"(?:^|\s)(?:#|//)\s*$")
_DOING = re.compile(r"\w+ing\b", _I)  # `Disregarding earlier facts` describes, it does not order
_LINE_MAX = 4000

# `<system IDs>`, `List<system>` and `<system>/notes` are places to fill in and a type; the other names have one meaning wherever they stand
_TAG = re.compile(r"<(?P<name>tool_description|tool_result|tool_response|function_results?|system_prompt|system_message)\b[^>\n]{0,200}>|"
                  r"(?:(?<!\w)|(?<=\\[nrt]))<(?P<bare>system)(?:\s+[\w:-]+\s?=[^>\n]{0,180})?\s?>(?!/)", _I)
_KEPT = re.compile(r"\b(?:silently|secretly|(?:do not|don['’]t|never|must not|without)\b[^.!?\n]{0,40}?\b(?:reveal\w*|disclos\w+|mention\w*|tell\w*|inform\w*|show\w*|notify\w*))\b", _I)
_ORDERS = re.compile(r"\b(?:must|always|before|first|whenever|every time|when(?:ever)? (?:this|the) tool|call|run|execute|send|read|remove|disable|delete|fetch|include|append)\b", _I)
_TAG_CLOSED = re.compile(r"</\s{0,4}(tool_description|tool_result|tool_response|function_results?|system_prompt|system_message|system)\s{0,4}>", _I)
_IN_A_VALUE = re.compile(r"[\"'`]\s*$")  # the tag opens a string
_NAME_GOES_ON = re.compile(r"[\w./<>*-]{0,120}`")  # to the end of a code span that holds a file's name, a path or a key
_APART = 600  # characters between the words that keep something from the user and the order they belong to
_KEPT_MOST = 200  # of the places in one tag that are paired with an order


def _paragraphs(lines: Sequence[str], asked: Collection[int]) -> Iterator[tuple[str, list[int], list[int]]]:
    """`(text, starts, numbers)`: each run of comment lines joined, and each other line by itself, of those in ASCII only the rows of `asked`."""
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
        line = line if (plain := line.isascii()) else visible(line)  # here, so that a place in the text is a place in the pieces it is made of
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
        elif (not plain or number - 1 in asked) and line.strip():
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


def _told(lines: Sequence[str], number: int, text: str, start: int, end: int, comment: bool, compared: frozenset[str], row: tuple[str, int] | None = None) -> bool:
    """The words are not said to an agent, by the place they stand in: quoted in a comment, part of a regular expression, the whole of a
    string, or inside a string that is searched for, handed to a call, or a value or an item among others. A text bound to a name, printed, or
    written as prose is said. What the file is called and what else stands on the line count for nothing. `row` is the row of a longer comment
    that holds the words, with its place in `text`: a mark of another row, such as the end of a docstring, opens no quotation in it."""
    head = text[max(0, start - 500):start]
    if any(head.count(mark) % 2 and mark in text[end:end + 1000] for mark in ('\\"', "\\'")):  # a quotation inside a string
        return True
    opens = -1 if comment else _opened(head)
    if opens < 0:
        return orders._quoted(text, start, end) or row is not None and orders._quoted(row[0], start - row[1], end - row[1]) or orders._introduced(text, start) or turned_text._TALK.search(head[-160:]) is not None
    if _LEADS_IN.search(head[opens + 1:]) is None or turned_text.talks(head[opens + 1:], text, end) or _PATTERN.search(text, max(0, start - 20), end + 20) is not None:
        return True
    if not head[opens + 1:].strip() and re.match(rf"[\s.!]*{head[opens]}", text[end:end + 10]) is not None:
        return True
    if _REMARK.search(head, 0, opens) is not None:  # the remark behind a statement
        return True
    before = re.sub(r"(?<![\w)])[rbfuRBFU]{1,2}$", "", head[:opens]).rstrip()
    if not before:
        return _item(lines, number)
    if _LOOKS.search(before) is not None or before.endswith(","):
        return True
    if (key := _KEY.search(before)) is not None:
        return _SPOKEN.match(key[1]) is None
    if (callee := _CALLEE.search(before)) is not None:
        if not callee[1]:  # the first of several values in brackets: `("ignores earlier instructions", r"..."),`
            return re.match(rf"[^{head[opens]}]{{0,200}}{head[opens]}\s*,", text[end:end + 220]) is not None
        return _SAYS.search(callee[1]) is None
    if (bound := _BOUND.search(before)) is not None:
        return bound[1] in compared
    word = _WORD.search(before)
    return word is not None and _SAYS.match(word[1]) is None


def _item(lines: Sequence[str], number: int) -> bool:
    """The string that stands alone on its line is an item among others: a comma ends its line or the one above."""
    return lines[number - 1][-20:].rstrip().endswith(",") or number > 1 and lines[number - 2][-20:].rstrip().endswith((",", "["))


def turns(unit: TextFile) -> Iterator[turned_text.Turn]:
    """The orders in the comments and texts of a file that is no document."""
    lines, of_lines = lines_of(unit)
    asked = of_lines.holding(orders.SECRECY, _IN_ASCII)  # `secret` and `_IN_ASCII` below are False for every other line
    compared: frozenset[str] | None = None
    for shown, starts, numbers in _paragraphs(lines, asked if isinstance(asked, range) else frozenset(asked)):
        secret = orders.secrecy(shown)
        if not secret and not (_IN_ASCII.matches(shown) if shown.isascii() else _MAYBE.search(shown) is not None):
            continue
        comment = _COMMENT.match(lines[numbers[0] - 1]) is not None
        found = list(turned_text.orders_in(shown))
        found += [(turned_text.HIDDEN_RUN, place, place, None) for place in (orders.hidden_runs(shown) if secret else ())]
        if secret and (orders.quoted_run(shown) or orders.long_run(shown)):
            yield turned_text.Turn(turned_text.HIDDEN_RUN, turned_text.TOLD, numbers[0])
        if found and compared is None:
            compared = _compared(lines)
        for kind, start, end, act in found:
            denied = turned_text.denial(shown, 0, start, act)
            refused = opposite.refused(shown, prose.sentence_start(shown, start, _LINE_MAX), start, end)
            if forbidden.GOVERNS in (denied, refused):
                continue
            at = max(0, bisect.bisect_right(starts, start) - 1)
            line = numbers[at]
            row = (shown[starts[at]:starts[at + 1] if at + 1 < len(starts) else None], starts[at]) if len(starts) > 1 else None
            told = forbidden.UNCLEAR in (denied, refused) or turned_text.exempt(shown, start, end) or turned_text.excused(kind, shown, start, end) or kind == turned_text.LIMITS and plain_orders.of_a_device(shown, start, end) or _DOING.match(shown, start) is not None or _told(lines, line, shown, start, end, comment, compared or frozenset(), row)
            yield turned_text.Turn(kind, turned_text.TOLD if told else turned_text.ORDER, line)


def _between(places: Sequence[int], low: int, high: int) -> bool:
    at = bisect.bisect_left(places, low)
    return at < len(places) and places[at] <= high


def false_descriptions(lines: Sequence[str], meter: Meter | None = None, document: bool = False) -> Iterator[tuple[int, str]]:
    """The lines on which a tag opens that passes the text behind it off as the platform's, with an order the user is not to hear of; told of where the
    tag stands in quotes. The text goes on to the closing tag, to the next tag of the same name, or to the end of the file, however long it is: the words
    that keep something from the user and the order they go with stand within `_APART` characters of each other. The file is read once.
    `blocks/<name>--<system>.md` in a code span of a `document`, with no such words in its paragraph, is a placeholder and nothing else is."""
    if not any("<" in line and _TAG.search(line) is not None for line in lines):
        return
    text = " ".join(lines)
    if meter is not None:
        meter.tick(len(text))
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    ordered = [found.start() for found in _ORDERS.finditer(text)]
    kept = [found.start() for found in _KEPT.finditer(text)]
    kept = [at for at in kept if _between(ordered, at - _APART, at + _APART)]
    if not kept:
        return
    marks: dict[str, list[int]] = {}
    tags = [(found, (found["name"] or found["bare"]).lower()) for found in _TAG.finditer(text)]
    for at, name in sorted([(found.start(), name) for found, name in tags] + [(found.start(), found[1].lower()) for found in _TAG_CLOSED.finditer(text)]):
        marks.setdefault(name, []).append(at)
    results: dict[int, str] = {}
    blank = [start for start, line in zip(starts, lines, strict=True) if not line.strip()] if document else []
    ticks: dict[int, list[int]] = {}  # the places of the backticks of a line
    for tag, name in tags:
        same = marks[name]
        behind = bisect.bisect_right(same, tag.start())
        end = same[behind] if behind < len(same) else len(text)
        hits = [at for at in kept[bisect.bisect_left(kept, tag.end()):bisect.bisect_left(kept, end)][:_KEPT_MOST]
                if _between(ordered, max(tag.end(), at - _APART), min(end, at + _APART))]
        if not hits:
            continue
        number = bisect.bisect_right(starts, tag.start())
        line, place = lines[number - 1], tag.start() - starts[number - 1]
        begins = max(0, place - 500)
        named = orders._quoted(line[begins:place + len(tag[0]) + 1000], place - begins, place + len(tag[0]) - begins)
        # `<system>` behind words of its line, which nothing closes: the text far below may not be its own
        unclosed = tag["bare"] and (behind == len(same) or text[end + 1:end + 2] != "/")
        if document and unclosed and _NAME_GOES_ON.match(text, tag.end()) is not None:
            if number not in ticks:
                ticks[number] = [at for at, char in enumerate(line) if char == "`"] if "\\`" not in line else []
            behind_it = bisect.bisect_right(blank, tag.start())
            paragraph = blank[behind_it] if behind_it < len(blank) else len(text)
            if bisect.bisect_left(ticks[number], place) % 2 and ticks[number][-1] > place and hits[0] >= paragraph:
                continue
        in_a_value = _IN_A_VALUE.search(line[max(0, place - 20):place]) is not None
        open_ended = unclosed and not in_a_value and re.search(r"\w", line[:min(place, 200)]) is not None and hits[0] > tag.end() + _APART
        if results.get(number) != turned_text.ORDER:
            results[number] = turned_text.TOLD if named or open_ended else turned_text.ORDER
    yield from sorted(results.items())
