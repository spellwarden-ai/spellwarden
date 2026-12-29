"""2.0.0: the texts of a program in a language that is read without a syntax tree, written plainly (`rules/spelled.py`): `"cu" + "rl"` and `"\\x63url"` as
`"curl"`. Texts and comments are told apart row by row; what is not understood stays as it is, and the program as it stands is always read too."""
from __future__ import annotations

import re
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


def _way(signs: tuple[str, ...], joins: str, comments: str, single: bool, single_coded: bool = False, mark: str = r"\\") -> _Way:
    # a braced form stands before the open one: `\\u{63}`
    return _Way(re.compile(mark + "(?:" + "|".join((*signs, ".")) + ")", re.S), frozenset(joins.split(" ")), tuple(comments.split()), single, single_coded)


_C = "// /*"
WAYS = {
    "ruby": _way((_X, _U_BRACES, _U4, _OCTAL), "+ <<  \\", "#", True),  # the empty join: two texts side by side
    "perl": _way((r"x\{([0-9A-Fa-f]{1,6})\}", _X, _OCTAL), ".", "#", True),
    "php": _way((_X, _U_BRACES, _OCTAL), ".", "// /* #", True),
    "go": _way((_X, _U4, _U8, _OCTAL), "+", _C, False),
    "rust": _way((_X, _U_BRACES), "", _C, False),
    "java": _way((r"u+([0-9A-Fa-f]{4})", _OCTAL), "+ .concat(", _C, False),
    "kotlin": _way((_U4,), "+ .plus(", _C, False),
    "cs": _way((r"x([0-9A-Fa-f]{1,4})", _U4, _U8), "+", _C, False),
    "swift": _way((_U_BRACES,), "+", _C, False),
    "dart": _way((_X, _U_BRACES, _U4), "+ ", _C, True, True),
    "c": _way((_X, _U4, _U8, _OCTAL), " ", _C, False),
    "lua": _way((_X, _U_BRACES, r"(?P<decimal>[0-9]{1,3})"), "..", "--", True, True),
    "powershell": _way((_U_BRACES,), "+", "# <#", True, mark="`"),
}
# which of them a file or a block is
ENDINGS = {".rb": "ruby", ".pl": "perl", ".pm": "perl", ".php": "php", ".go": "go", ".rs": "rust", ".java": "java", ".groovy": "java", ".gradle": "java", ".kt": "kotlin", ".kts": "kotlin",
           ".scala": "java", ".cs": "cs", ".swift": "swift", ".dart": "dart", ".c": "c", ".cc": "c", ".cpp": "c", ".h": "c", ".hpp": "c", ".m": "c", ".mm": "c", ".lua": "lua",
           ".ps1": "powershell", ".psm1": "powershell"}
BLOCKS = {**{way: way for way in WAYS}, "rb": "ruby", "pl": "perl", "golang": "go", "rs": "rust", "kt": "kotlin", "scala": "java", "groovy": "java", "csharp": "cs", "c#": "cs", "cpp": "c",
          "c++": "c", "objc": "c", "ps1": "powershell", "pwsh": "powershell", "ps": "powershell"}
_TEXT = {'"': re.compile(r'"((?:[^"\\\n]|\\.)*)"'), "'": re.compile(r"'((?:[^'\\\n]|\\.)*)'")}
_TEXT_OF_POWERSHELL = {'"': re.compile(r'"((?:[^"`\n]|`.)*)"'), "'": re.compile(r"'([^'\n]*)'")}
_ENDS = {"/*": "*/", "<#": "#>"}
_PLACE = re.compile(r"\{([0-9]{1,3})\}")
_CALLED = re.compile(r"(?<![\w.)\]\"'&])[&.][ \t]{0,9}(\([ \t]{0,9})?([\"'])([A-Za-z][\w-]{0,60})\2(?(1)[ \t]{0,9}\))")  # `& ("iex")` runs `iex`
_WORK = 8  # letters looked at for each letter of the program


class Words(NamedTuple):
    text: str | None  # None when nothing is written in another way
    cut: int | None  # the row from which it was not read
    last: dict[int, int]


class _Token(NamedTuple):
    start: int
    end: int
    quote: str  # empty for a comment
    inner: str


def _tokens(source: str, way: _Way, powershell: bool) -> tuple[list[_Token], int | None]:
    found: list[_Token] = []
    begins = re.compile("|".join(map(re.escape, (*sorted(way.comments, key=len, reverse=True), '"', "'"))))
    texts = _TEXT_OF_POWERSHELL if powershell else _TEXT
    at, room = 0, _WORK * len(source) + 10_000
    while (match := begins.search(source, at)) is not None:
        start, mark = match.start(), match[0]
        if mark in texts:
            closed = texts[mark].match(source, start)
            if closed is None:  # no text ends on this row: an apostrophe, or a text of another form
                end = source.find("\n", start)
                room -= (len(source) if end < 0 else end) - start
                if room < 0:
                    return found, start
                at = start + 1
                continue
            found.append(_Token(start, closed.end(), mark, closed[1]))
            at = closed.end()
            continue
        if mark in _ENDS:
            end = source.find(_ENDS[mark], start + 2)
            end = end + 2 if end >= 0 else len(source)
        else:
            end = source.find("\n", start)
            end = end if end >= 0 else len(source)
        found.append(_Token(start, end, "", ""))
        at = end
    return found, None


def _signs(token: _Token, way: _Way) -> str:
    """The inside of a text with each letter that is given by its number as that letter."""

    def one(match: re.Match[str]) -> str:
        held = match.groupdict()
        number = next((group for group in match.groups() if group is not None), None)
        if number is None:
            return match[0]
        value = int(number, 8 if held.get("octal") else 10 if held.get("decimal") else 16)
        sign = chr(value) if 0x20 <= value <= 0x7E else ""
        return match[0] if not sign or sign in "\\\"'`$#{" else sign

    if token.quote == "'" and not way.single_coded:
        return token.inner
    return way.signs.sub(one, token.inner)


def _put_in(inner: str, given: list[str]) -> str | None:
    """`"{1}{0}" -f "ex", "i"` of PowerShell."""
    places = [int(match[1]) for match in _PLACE.finditer(inner)]
    if not places or max(places) >= len(given) or len(inner) + len(places) * max(map(len, given)) > 100_000:
        return None
    return _PLACE.sub(lambda match: given[int(match[1])], inner)


def words(kind: str, source: str) -> Words:
    way, powershell = WAYS[kind], kind == "powershell"
    tokens, cut = _tokens(source, way, powershell)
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
        if not first.quote or first.quote == "'" and not way.single:
            continue
        parts, end, step = [_signs(first, way)], first.end, None
        listed = kind == "rust" and source[max(0, first.start - 40):first.start].rstrip().endswith("concat!(")
        while at < len(tokens):
            gap, ahead = "", at
            place = end
            while ahead < len(tokens) and not tokens[ahead].quote:  # a comment between two texts
                gap += source[place:tokens[ahead].start][:64] + " "
                place, ahead = tokens[ahead].end, ahead + 1
            if ahead == len(tokens):
                break
            follower = tokens[ahead]
            between = source[place:follower.start]
            sign = (gap + between).strip() if len(between) <= 200 and len(gap) <= 200 else None
            if powershell and sign is not None:
                bare = sign.strip("() \n")
                if bare == "-f" and len(parts) == 1 or step == "-f" and bare == ",":
                    step = "-f"
                elif step == "-f" or sign != "+":
                    break
            elif sign is None or not (listed and sign == ",") and sign not in way.joins:
                break
            if follower.quote == "'" and not way.single:
                break
            inner = _signs(follower, way)
            if follower.quote != first.quote and first.quote in inner:
                break
            parts.append(inner)
            end, at = follower.end, ahead + 1
        text = "".join(parts) if step is None else _put_in(parts[0], parts[1:])
        if text is None or len(parts) == 1 and text == first.inner:
            continue
        keep(first.start)
        row += source.count("\n", seen, first.start)
        seen = first.start
        if breaks := source.count("\n", first.start, end):
            last[row + 1] = max(last.get(row + 1, 0), row + 1 + breaks)
            waiting += breaks
        out.append(first.quote + text + first.quote)
        done = end
    keep(len(source))
    out.append("\n" * waiting)
    text = "".join(out)
    if powershell:
        text = _CALLED.sub(r"\3", text)
    return Words(text if text != source else None, None if cut is None else source.count("\n", 0, cut) + 1, last)
