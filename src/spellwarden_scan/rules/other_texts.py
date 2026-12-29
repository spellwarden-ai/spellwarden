"""2.0.0: the texts of a program in a language that is read without a syntax tree, written plainly (`rules/spelled.py`): `"cu" + "rl"` and `"\\x63url"` as
`"curl"`. A program is read in two ways that know nothing of each other. `_written` tells its comments, its raw texts and its texts apart, as far as the language is
known here. `_sewn` looks at each seam alone, a quotation mark, the sign that joins, a quotation mark, wherever it stands: nothing before it can hide it. What is not
understood stays as it is, and the program as it stands is always read too."""
from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from typing import NamedTuple

_X, _U4, _U_BRACES, _U8 = r"x([0-9A-Fa-f]{2})", r"u([0-9A-Fa-f]{4})", r"u\{([0-9A-Fa-f]{1,6})\}", r"U([0-9A-Fa-f]{8})"
_OCTAL = r"(?P<octal>[0-7]{1,3})"


@dataclass(frozen=True)
class _Way:
    """How a language writes a text."""

    signs: re.Pattern[str]  # an escape that gives a letter by its number, or any other escape
    joins: frozenset[str]  # what stands between two texts that are one
    comments: tuple[str, ...]
    single: bool  # whether '...' is a text too
    single_coded: bool = False  # whether its escapes are read
    over_rows: bool = False  # whether a text can go on in the next row
    raw: str = ""  # a text of another form: how it begins, `_RAW`


def _way(signs: tuple[str, ...], joins: str, comments: str, single: bool, single_coded: bool = False, mark: str = r"\\", over_rows: bool = False, raw: str = "") -> _Way:
    # a braced form stands before the open one: `\\u{63}`
    return _Way(re.compile(mark + "(?:" + "|".join((*signs, ".")) + ")", re.S), frozenset(joins.split(" ")), tuple(comments.split()), single, single_coded, over_rows, raw)


_C = "// /*"
WAYS = {
    "ruby": _way((_X, _U_BRACES, _U4, _OCTAL), "+ <<  \\", "#", True, over_rows=True),  # the empty join: two texts side by side
    "perl": _way((r"x\{([0-9A-Fa-f]{1,6})\}", _X, _OCTAL), ".", "#", True, over_rows=True),
    "php": _way((_X, _U_BRACES, _OCTAL), ".", "// /* #", True, over_rows=True),
    "go": _way((_X, _U4, _U8, _OCTAL), "+", _C, False, raw="`"),
    "rust": _way((_X, _U_BRACES), "+ ", _C, False, over_rows=True, raw=r'\br#{0,20}"'),
    "java": _way((r"u+([0-9A-Fa-f]{4})", _OCTAL), "+ .concat(", _C, False, raw='"""'),
    "kotlin": _way((_U4,), "+ .plus(", _C, False, raw='"""'),
    "cs": _way((r"x([0-9A-Fa-f]{1,4})", _U4, _U8), "+", _C, False, raw=r'@\$?"|"""'),
    "swift": _way((_U_BRACES,), "+", _C, False, raw='"""'),
    "dart": _way((_X, _U_BRACES, _U4), "+ ", _C, True, True, raw='"""'),
    "c": _way((_X, _U4, _U8, _OCTAL), " ", _C, False, raw=r'\bR"[^()\\\s"]{0,16}\('),
    "lua": _way((_X, _U_BRACES, r"(?P<decimal>[0-9]{1,3})"), "..", "--", True, True, raw=r"\[=*\["),
    "powershell": _way((_U_BRACES,), "+", "# <#", True, mark="`", over_rows=True, raw=r"@[\"'][ \t]*\n"),
}
# which of them a file or a block is
ENDINGS = {".rb": "ruby", ".pl": "perl", ".pm": "perl", ".php": "php", ".go": "go", ".rs": "rust", ".java": "java", ".groovy": "java", ".gradle": "java", ".kt": "kotlin", ".kts": "kotlin",
           ".scala": "java", ".cs": "cs", ".swift": "swift", ".dart": "dart", ".c": "c", ".cc": "c", ".cpp": "c", ".h": "c", ".hpp": "c", ".m": "c", ".mm": "c", ".lua": "lua",
           ".ps1": "powershell", ".psm1": "powershell"}
BLOCKS = {**{way: way for way in WAYS}, "rb": "ruby", "pl": "perl", "golang": "go", "rs": "rust", "kt": "kotlin", "scala": "java", "groovy": "java", "csharp": "cs", "c#": "cs", "cpp": "c",
          "c++": "c", "objc": "c", "ps1": "powershell", "pwsh": "powershell", "ps": "powershell"}
_TEXT = {'"': re.compile(r'"((?:[^"\\\n]|\\.)*)"'), "'": re.compile(r"'((?:[^'\\\n]|\\.)*)'")}
_TEXT_OVER_ROWS = {'"': re.compile(r'"((?:[^"\\]|\\.)*)"', re.S), "'": re.compile(r"'((?:[^'\\]|\\.)*)'", re.S)}
_POWERSHELL_OVER_ROWS = {'"': re.compile(r'"((?:[^"`]|`.)*)"', re.S), "'": re.compile(r"'([^']*)'")}
_A_SIGN = re.compile(r"'(?:[^'\\\n]|\\[^'\n]{0,10}|\\')'")  # where '...' is one sign and no text: `'"'`; `'a` of Rust is a name


def _raw_end(mark: str) -> str:
    """What ends a raw text that begins so."""
    if mark.startswith("R"):
        return ")" + mark[2:-1] + '"'
    if mark.startswith("r"):
        return '"' + mark[1:-1]
    if mark.startswith("["):
        return "]" + mark[1:-1] + "]"
    if mark.startswith("@") and mark.endswith("\n"):
        return "\n" + mark[1] + "@"
    return '"' if mark.startswith("@") else mark


_BLANK = re.compile(r"(?:\s|\\\n)*+")  # a backslash at the end of a row goes on in the next
_WRAPS = re.compile(r"(?:\s|\\\n|[(&])*+")  # `"cu" + ("rl")`
_CLOSED = re.compile(r"(?:\s|\\\n|\)|\.(?:to_string|to_owned|into|toString|to_s|dup|freeze)\(\))*+")  # `("cu") + "rl"`, `"cu".to_string() + "rl"`
_LISTED = re.compile(r"\bconcat\b")
_IN_LIST = re.compile(r"\bconcat\s{0,40}!\s{0,40}[(\[{]\s{0,40}\Z")
_PREFIX = re.compile(r"(?:(?<!\w)(?:L|u8?|U|b)|[@$]{1,2})\Z")
_OPENED = re.compile(r"(?:[@$]{1,2}|b?r#{0,20}|b|(?:L|u8?|U))?([\"'`])")  # how the next text begins
_FILLED = re.compile(r"""(["'])([^"'\n]*)\1[ \t)]*-f[ \t(]*(["'][^"'\n]*["'](?:[ \t]*,[ \t]*["'][^"'\n]*["'])*)""", re.I)
_GIVEN = re.compile(r"""(["'])([^"'\n]*)["']""")
_LETTERS = 1_000_000
_WAYS = 6  # ways to choose among seams that overlap
_ENDS = {"/*": "*/", "<#": "#>"}
_PLACE = re.compile(r"\{([0-9]{1,3})\}")
_CALLED = re.compile(r"(?<![\w.)\]\"'&])[&.][ \t]{0,9}(\([ \t]{0,9})?([\"'])([A-Za-z][\w-]{0,60})\2(?(1)[ \t]{0,9}\))")  # `& ("iex")` runs `iex`


class Words(NamedTuple):
    text: str
    last: dict[int, int]  # the last row of a text that stood over several, by the row where it begins


class _Budget:
    """What may be looked at in vain or put together for one program; when it is spent, the row is kept and told."""

    def __init__(self, source: str) -> None:
        self.source, self.room = source, _LETTERS + 4 * len(source)
        self.row: int | None = None

    def pays(self, letters: int, place: int) -> bool:
        self.room -= letters
        if self.room < 0:
            self.stop(place)
        return self.room >= 0

    def stop(self, place: int) -> None:
        if self.row is None:
            self.row = self.source.count("\n", 0, place) + 1


class _Token(NamedTuple):
    start: int
    end: int
    quote: str  # empty for a comment
    inner: str


def _tokens(source: str, way: _Way, powershell: bool, budget: _Budget) -> list[_Token]:
    """The texts and comments of a program."""
    found: list[_Token] = []
    marks = (*sorted(way.comments, key=len, reverse=True), '"', "'")
    begins = re.compile("|".join((*((way.raw,) if way.raw else ()), *(["--\\[=*\\["] if "--" in way.comments else []), *map(re.escape, marks))))
    texts = _POWERSHELL_OVER_ROWS if powershell else _TEXT_OVER_ROWS if way.over_rows else _TEXT
    open_: set[str] = set()  # marks that nothing closes from here on, looked for once
    alone: dict[str, int] = {}  # the same for the rest of a row
    at = 0
    while (match := begins.search(source, at)) is not None:
        start, mark = match.start(), match[0]
        at = match.end()
        if mark == "'" and not way.single:
            if (sign := _A_SIGN.match(source, start)) is not None:
                at = sign.end()
        elif mark in texts:
            if mark in open_ or start < alone.get(mark, 0):
                continue
            if (closed := texts[mark].match(source, start)) is not None:
                found.append(_Token(start, closed.end(), mark, closed[1]))
                at = closed.end()
            elif texts is _TEXT:  # nothing on this row closes it: an apostrophe, or a text of another form
                end = source.find("\n", start)
                alone[mark] = len(source) if end < 0 else end
            else:
                open_.add(mark)
        elif mark in ("//", "#", "--"):
            end = source.find("\n", start)
            at = len(source) if end < 0 else end
            found.append(_Token(start, at, "", ""))
        elif mark not in open_:
            comment = mark in _ENDS or mark.startswith("--")
            ends = _ENDS[mark] if mark in _ENDS else _raw_end(mark[2:] if comment else mark)
            end = source.find(ends, at)
            while end >= 0 and mark.startswith("@") and ends == '"' and source.startswith('""', end):  # `@"a ""b"""`
                end = source.find(ends, end + 2)
            if end < 0:
                open_.add(mark)
                if not budget.pays(len(source) - at, start):  # each of them can have an end of its own
                    return found
                continue
            inner = source[at:end]
            at = end + len(ends)
            found.append(_Token(start, at, "" if comment else "raw", inner))
    return found


def _a_letter(match: re.Match[str]) -> str:
    held = match.groupdict()
    number = next((group for group in match.groups() if group is not None), None)
    if number is None:
        return match[0]
    value = int(number, 8 if held.get("octal") else 10 if held.get("decimal") else 16)
    sign = chr(value) if 0x20 <= value <= 0x7E else ""
    return match[0] if not sign or sign in "\\\"'`$#{" else sign


def _signs(token: _Token, way: _Way) -> str:
    """The inside of a text with each letter that is given by its number as that letter."""
    if token.quote == "raw" or token.quote == "'" and not way.single_coded:
        return token.inner
    return way.signs.sub(_a_letter, token.inner)


def _put_in(inner: str, given: list[str], budget: _Budget, start: int) -> str | None:
    """`"{1}{0}" -f "ex", "i"` of PowerShell."""
    places = [int(match[1]) for match in _PLACE.finditer(inner)]
    if not places or max(places) >= len(given) or not budget.pays(len(inner) + sum(len(given[place]) for place in places), start):
        return None
    return _PLACE.sub(lambda match: given[int(match[1])], inner)


def words(kind: str, source: str) -> tuple[list[Words], int | None]:
    """The program written plainly, in each way that gives something else, and the row from which on not everything was read."""
    found: list[Words] = []
    way, budget = WAYS[kind], _Budget(source)
    reads = [_written(source, way, kind == "powershell", kind == "rust", budget)]
    seams, doubtful = _seams(source, way, kind, budget)
    for each in (seams, *([[seam for seam in seams if seam[0] not in doubtful]] if doubtful else ())):
        reads += [_sewn(source, way, kind, chosen, budget) for chosen in _choices(each, budget)]
    for read in reads:
        if read.text.count("\n") != source.count("\n"):  # its findings would stand at other rows
            budget.stop(0)
        elif read.text != source and all(read.text != other.text for other in found):
            found.append(read)
    return found, budget.row


def _seams(source: str, way: _Way, kind: str, budget: _Budget) -> tuple[list[tuple[int, int]], set[int]]:
    """Everything that can be a seam: from the mark that ends a text to behind the mark that begins the next. Comments and marks inside texts make some of them overlap.
    Beside them the beginnings of those where a bracket ends before a comma: the list that ends there can stand in another, or not."""
    joins = sorted((sign for sign in way.joins if sign), key=len, reverse=True)
    side_by_side = "" in way.joins
    quotes = "\"'" if way.single else '"'
    raw = "`" if way.raw == "`" else ""
    found: list[tuple[int, int]] = []
    doubtful: set[int] = set()
    if kind == "rust" and _LISTED.search(source) is not None:
        joins.append(",")  # `concat!("cu", "rl")`: where such a list ends is not worked out
    for match in re.finditer(f"[{quotes}{raw}]", source):
        start = match.start()
        place, wrapped = _past(source, match.end(), way, _CLOSED, budget)
        sign = next((each for each in joins if source.startswith(each, place)), "")
        if not sign and (wrapped or not side_by_side or place == match.end()):
            continue
        opened = _OPENED.match(source, _past(source, place + len(sign), way, _WRAPS if sign else _BLANK, budget)[0])
        if opened is None or opened[1] not in quotes + raw:
            continue
        found.append((start, opened.end()))
        if sign == "," and wrapped:
            doubtful.add(start)
    return found, doubtful


def _choices(seams: list[tuple[int, int]], budget: _Budget) -> list[list[tuple[int, int]]]:
    """Every way to take as many seams as can stand beside each other; when there are more than `_WAYS`, three that differ everywhere, and that is told."""
    if not seams:
        return [[]]
    first_stop = [stop for _, stop in seams]  # the first stop of a seam from here on
    for place in range(len(seams) - 2, -1, -1):
        first_stop[place] = min(first_stop[place], first_stop[place + 1])
    behind = [bisect_left(seams, (stop, 0)) for _, stop in seams]  # where the seams behind this one begin

    def next_ones(place: int) -> range:
        return range(place, min(bisect_left(seams, (first_stop[place], 0)), place + _WAYS + 1)) if place < len(seams) else range(0)

    def always(turn: int) -> list[tuple[int, int]]:
        taken, place = [], 0
        while options := next_ones(place):
            one = options[min(turn, len(options) - 1)]
            taken.append(seams[one])
            place = behind[one]
        return taken

    found: list[list[tuple[int, int]]] = []
    taken: list[int] = []
    open_ = [(0, one) for one in reversed(next_ones(0))]  # how many were taken before it, and the seam
    while open_:
        depth, one = open_.pop()
        del taken[depth:]
        taken.append(one)
        options = next_ones(behind[one])
        if options:
            open_ += [(depth + 1, each) for each in reversed(options)]
            continue
        found.append([seams[each] for each in taken])
        if len(found) > _WAYS:
            budget.stop(next(seams[place][0] for place in range(len(seams)) if len(next_ones(place)) > 1))
            return [always(0), always(1), always(_WAYS)]
    return found


def _sewn(source: str, way: _Way, kind: str, seams: list[tuple[int, int]], budget: _Budget) -> Words:
    """These seams between two texts taken out."""
    out: list[str] = []
    last: dict[int, int] = {}
    done = row = seen = waiting = begun = 0
    ends = ""  # the mark that ends the text which is being put together, and the one it began with
    for start, stop in seams:
        opened, closed = source[stop - 1], source[start]
        between = source[done:start]
        row_ends = "\n" in between
        if waiting and row_ends:
            head, _, tail = between.partition("\n")
            between, waiting = head + "\n" * (waiting + 1) + tail, 0
        if ends and (at := between.find(ends[0])) >= 0:  # `"cu" + 'rl'`: it ends as it began
            between = between[:at] + ends[1] + between[at + 1:]
            ends = ""
        out.append(between)
        row += source.count("\n", seen, start)
        seen = start
        breaks = source.count("\n", start, stop)
        if not waiting:
            begun = row + 1
        if breaks:
            last[begun] = max(last.get(begun, 0), row + 1 + breaks)
            waiting += breaks
        first = ends[1] if ends else closed
        ends = opened + first if opened != first else ""
        done = stop
    rest = source[done:]
    if ends and (at := rest.find(ends[0])) >= 0:
        rest = rest[:at] + ends[1] + rest[at + 1:]
    if waiting and "\n" in rest:
        head, _, tail = rest.partition("\n")
        rest, waiting = head + "\n" * (waiting + 1) + tail, 0
    out.append(rest + "\n" * waiting)
    text = way.signs.sub(_a_letter, "".join(out))
    if kind == "powershell":
        text = _CALLED.sub(r"\3", _FILLED.sub(lambda found: _filled(found, budget), text))
    return Words(text, last)


def _past(source: str, at: int, way: _Way, over: re.Pattern[str], budget: _Budget) -> tuple[int, bool]:
    """The place behind blanks, comments and what else `over` goes over, and whether there was anything else."""
    wrapped = False
    while True:
        begin, at = at, over.match(source, at).end()  # type: ignore[union-attr]
        wrapped = wrapped or at > begin and not source[begin:min(at, begin + 200)].isspace() and _BLANK.match(source, begin).end() < at  # type: ignore[union-attr]
        mark = next((each for each in way.comments if source.startswith(each, at)), None)
        end = at if mark is None else source.find(_ENDS.get(mark, "\n"), at)
        if not budget.pays((len(source) if end < 0 else end) - begin, begin) or mark is None or end < 0:
            return at, wrapped
        at = end + (len(_ENDS[mark]) if mark in _ENDS else 0)


def _filled(found: re.Match[str], budget: _Budget) -> str:
    given = [match[2] for match in _GIVEN.finditer(found[3])]
    made = _put_in(found[2], given, budget, 0)
    return found[0] if made is None or "\n" in found[0] else found[1] + made + found[1]


def _written(source: str, way: _Way, powershell: bool, rust: bool, budget: _Budget) -> Words:
    tokens = _tokens(source, way, powershell, budget)
    out: list[str] = []
    last: dict[int, int] = {}
    done = row = seen = waiting = 0  # what is written; the row at `seen`; line breaks that a joined text held

    def keep(until: int) -> None:
        """What stands between the texts, as it is; the breaks of a joined text follow at the end of its row."""
        nonlocal done, waiting
        between = source[done:until]
        if waiting and "\n" in between:
            head, _, tail = between.partition("\n")
            between, waiting = head + "\n" * (waiting + 1) + tail, 0
        out.append(between)
        done = until

    at = 0
    while at < len(tokens):
        first = tokens[at]
        at += 1
        if not first.quote:
            continue
        parts, end, step = [_signs(first, way)], first.end, None
        listed = rust and _IN_LIST.search(source, max(0, first.start - 160), first.start) is not None
        while at < len(tokens):
            gap, ahead, place = [], at, end
            while ahead < len(tokens) and not tokens[ahead].quote:  # comments between two texts
                gap.append(source[place:tokens[ahead].start].strip())
                place, ahead = tokens[ahead].end, ahead + 1
            if ahead == len(tokens):
                break
            follower = tokens[ahead]
            sign = " ".join(filter(None, (*gap, " ".join(source[place:follower.start].split()))))
            if powershell:
                bare = sign.strip("() ")
                if bare == "-f" and len(parts) == 1 or step == "-f" and bare == ",":
                    step = "-f"
                elif step == "-f" or sign != "+":
                    break
            elif not (listed and sign == ",") and sign not in way.joins:
                bare = _PREFIX.sub("", sign).strip("() ")
                if bare not in way.joins and bare + "(" not in way.joins or not bare and ("(" in sign or ")" in sign):
                    break
            parts.append(_signs(follower, way))
            end, at = follower.end, ahead + 1
        text = "".join(parts) if step is None else _put_in(parts[0], parts[1:], budget, first.start)
        if text is None or len(parts) == 1 and text == first.inner:
            continue
        keep(first.start)
        row += source.count("\n", seen, first.start)
        seen = first.start
        breaks = source.count("\n", first.start, end)
        if text.count("\n") > breaks:  # a text of several rows that is put in more than once
            text = text.replace("\n", " ")
        waiting += breaks - text.count("\n")
        if breaks:
            last[row + 1] = max(last.get(row + 1, 0), row + 1 + breaks)
        quote = "'" if first.quote == "'" and "'" not in text else '"'
        out.append(quote + text + quote)
        done = end
    keep(len(source))
    out.append("\n" * waiting)
    text = "".join(out)
    return Words(_CALLED.sub(r"\3", text) if powershell else text, last)
