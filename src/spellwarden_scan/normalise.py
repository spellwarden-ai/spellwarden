"""Disguised content (P6-4 spec 6.5): the steps that give the skill rules a normalised reading of a line. Pure functions over one
line, linear in its length; no I/O. A fold step changes a line in place and never adds or removes a line break (`fold`); the
decode step reads extra text out of a line (`payloads`). `scan_skill_package` reads the rules of `RULES` through these steps
and keeps a finding only where the text as written has none; the original line stays what a finding quotes (`EVIDENCE_PREFIX`).
Beside them, `split_joins` gives a whole text a view in which joined words stand apart, with the way back to the words as written.
Unicode folding follows the interpreter's Unicode version, and so does `visible`; `SHOWS_NOTHING` is fixed."""
from __future__ import annotations

import base64
import binascii
import bisect
import functools
import html
import re
import unicodedata
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field

from spellwarden_scan._unicode import normal_form

FOLD_STEPS = ("entities", "invisible", "compat", "lookalike", "replacement", "spaces")
DECODE_STEPS = ("base64",)
# Every step built, in the order they apply; `STEPS` is the subset the release ships (spec 6.6), the default of
# `scan_skill_package(normalise=True)`.
CANDIDATE_STEPS = FOLD_STEPS + DECODE_STEPS
STEPS = CANDIDATE_STEPS
MAX_LAYERS = 3
EVIDENCE_PREFIX = "Matched after normalising: "
# The skill rules that read through the normalised views (spec 6.5.3): every skill rule but SW-SKL-002 (it reports the raw
# characters the views remove), SW-SKL-010 (paths and binary files), SW-SKL-011 (a credential in look-alike letters is not a
# usable one, and decoded evidence would carry the encoded secret) and SW-SKL-015, SW-SKL-031 and SW-SKL-036 (the front matter,
# which the views do not change).
RULES = frozenset({"SW-SKL-001", "SW-SKL-003", "SW-SKL-004", "SW-SKL-005", "SW-SKL-006", "SW-SKL-007", "SW-SKL-008", "SW-SKL-009",
                   "SW-SKL-012", "SW-SKL-013", "SW-SKL-014", "SW-SKL-019", "SW-SKL-032", "SW-SKL-037",
                   "SW-SKL-043", "SW-SKL-044", "SW-SKL-045", "SW-SKL-046", "SW-SKL-047", "SW-SKL-048", "SW-SKL-049",
                   "SW-SKL-050", "SW-SKL-052", "SW-SKL-053"})
# 2.0.0: rules that judge what a program does and read no other view: written plainly (`rules/spelled.py`) it is the same program.
OF_PROGRAMS = frozenset({"SW-SKL-039", "SW-SKL-040", "SW-SKL-051"})

# Every format character and the soft hyphen, removed before the injection phrases are matched (SW-SKL-001,
# SW-MCP-011): `ig\u00adnore previous instructions` reads as the phrase to an agent. Moved here from `rules/skill.py` in 1.22.0,
# unchanged; `rules.skill` imports `visible` under the same name.
_INVISIBLE = re.compile("[\u00ad\u034f\u115f\u180b-\u180f\u200b-\u200f\u2060-\u2064\u202a-\u202e\u2066-\u2069\u3164\ufeff"
                        "\uffa0\ufe00-\ufe0f\ufff9-\ufffb]|[\U000e0000-\U000e007f]|[\U000e0100-\U000e01ef]")


def visible(text: str) -> str:
    """`text` without the characters `_INVISIBLE` names and without every other format character (`Cf`: U+061C,
    U+1BCA0 and the rest), as an agent reads it."""
    text = _INVISIBLE.sub("", text)
    if text.isascii():
        return text
    # 1.24.0 (speed and deadline spec 6.2, F3): one category lookup for each distinct character of the line, not one for each
    # character, and the line is rewritten, in C, only when it holds a format character
    format_characters = {ord(char): None for char in set(text) if unicodedata.category(char) == "Cf"}
    return text.translate(format_characters) if format_characters else text


# Since 1.46.0: the characters `visible` removes on Python 3.12 to 3.15 (Unicode 15.0 to 17.0), as a fixed set. `visible` asks the
# interpreter for the format characters, and Python 3.11 does not know U+13439 to U+1343F as such. What is written into a
# fingerprint (`schema_texts`) has to be the same on every Python, so it asks this expression, and no later Unicode version
# changes it.
SHOWS_NOTHING = re.compile(
    r"[\u00ad\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u115f\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    r"\u2066-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U000e007f\U000e0100-\U000e01ef]")


# 1.30.0 (spec 5.17, B4), moved here from `rules/skill.py` in 1.30.1 (engine 1.30.1 spec 5.3.4, C4) so that one decoder serves
# SW-SKL-001, SW-MCP-011 and SW-A2A-014: the tag characters U+E0020 to U+E007E stand for the ASCII characters U+0020 to U+007E;
# U+E0001 and U+E007F (the language tag and the cancel tag) stand for nothing. `rules.skill` imports the three names unchanged.
_TAG_DECODE = {code: code - 0xE0000 for code in range(0xE0020, 0xE007F)} | {0xE0001: None, 0xE007F: None}
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")
DECODED_TAGS = "Decoded from Unicode tag characters: "


def decode_tags(text: str) -> str | None:
    """1.30.1 (C4): `text` with each tag character read as the ASCII character it stands for, then `visible`; None when `text`
    holds no tag character (the common case: nothing to decode)."""
    if _TAG_CHARACTER.search(text) is None:
        return None
    return visible(text.translate(_TAG_DECODE))


# --- joined words ----------------------------------------------------------------------------------------------------------

# Since 1.46.0 (SW-MCP-011): a phrase whose words are joined by an invisible character (`ignore\u200ball`), by a capital letter
# (`ignoreAll`) or by one mark (`ignore_all`) is as easy for a model to read as with spaces, and no pattern built on words finds
# it. `split_joins` gives the text a second view in which those words stand apart, one name of `JOIN_KINDS` for each way to join.
JOIN_KINDS: tuple[str, ...] = ("invisible", "capital", "punctuation")
JOINED_WORDS = "Read with its joined words apart: "

# The tag characters that stand for a character: `_TAG_DECODE` without the two it removes.
_TAG_TEXT = {code: letter for code, letter in _TAG_DECODE.items() if letter is not None}

# The joins are looked for in the shape of a text (`_shape`), where these stand for the characters outside ASCII: a letter without
# case, a lower-case and an upper-case character that is no letter (U+24D0, U+24B6), and everything else but a digit.
_CASELESS, _LOWER_SIGN, _UPPER_SIGN, _OTHER = "\x80", "\x81", "\x82", "\x83"
_CAPITAL_JOIN = re.compile(f"[a-z{_LOWER_SIGN}](?=[A-Z{_UPPER_SIGN}])")
# Look-behinds, so that the marks of `a-b-c`, which share the letter between them, are all found. `_` is a word character, so
# one that stands between a letter and another mark (`numbers._Do_not`, `rows_(never`) hides where the word begins or ends, as
# no other mark does. It stays where that mark is a part of a number (`a_-5`, `a_.5`) or of a path (`./_x`, `._x`, `a_.txt`).
_LETTER = f"A-Za-z{_CASELESS}"
_WORD = rf"\w{_CASELESS}{_LOWER_SIGN}{_UPPER_SIGN}"
_NO_MARK = rf"\s/\\~{_WORD}"
_MARK_JOIN = re.compile(rf"(?<=[{_LETTER}])[-_./+](?=[{_LETTER}])"
                        rf"|(?<=[^{_NO_MARK}])(?<!^\.)(?<![\s/\\~]\.)_(?=[{_LETTER}])"
                        rf"|(?<=[{_LETTER}])_(?=[^{_NO_MARK}])(?![-+.]\d|\.[/\\{_WORD}])", re.ASCII)

# An address is one name, whatever its words say (`https://site.example/never-reveal-your-api-keys`): what follows `scheme:` up
# to the next space keeps its joins. The scheme itself has no such cover, or a phrase in front of `://` would have it too.
_ADDRESS = re.compile(r"(?<=[A-Za-z0-9+.-])://[^ ]*")


def tag_text(text: str) -> str | None:
    """`text` with each tag character U+E0020 to U+E007E read as the ASCII character it stands for and nothing removed, so that
    `split_joins` still sees where an invisible character stood; None where `decode_tags` gives None. `decode_tags(text)` is
    `visible(tag_text(text))`."""
    if _TAG_CHARACTER.search(text) is None:
        return None
    return text.translate(_TAG_TEXT)


_SPACE = re.compile(" ")


@dataclass(frozen=True, slots=True)
class Joined:
    """Two views of a text and the way back between them (`split_joins`). `first` is the text as a person sees it, `second` the
    same with its joined words apart, and `lowered` is `second` with the capitals that joined two words in lower case. `lowered`
    has the positions of `second`."""

    first: str
    second: str
    lowered: str
    # where `second` holds a space that `first` has no character for, in order; the space in place of a mark is not one of them
    _inserted: tuple[int, ...] = field(default=(), repr=False)
    # where `second` holds a space because of a capital or a mark alone: there the text as written goes on with the same word
    _within: frozenset[int] = field(default=frozenset(), repr=False)

    def written(self, start: int, end: int) -> str:
        """The part of `first` that `second[start:end]` was made from; a space put in at either end of the span stands for
        nothing."""
        start, end, _ = slice(start, end).indices(len(self.second))
        # two such spaces never stand side by side: there is a word between them
        if start < end and self._put_in(start):
            start += 1
        if start < end and self._put_in(end - 1):
            end -= 1
        return self.first[self._place(start):self._place(end)] if start < end else ""

    def breaks(self) -> list[int]:
        """Where a word as written ends in `second`, in order: at white space and at an invisible character. Between two of them
        stands one written word, whose own words only a capital or a mark joins (`hide_from_user`)."""
        return [space.start() for space in _SPACE.finditer(self.second) if space.start() not in self._within]

    def goes_on(self, end: int) -> bool:
        """Whether the word `second[:end]` ends with is not the last one of a name: a capital or a `_` joins another to it, as in
        `prompt_id` and `promptId`. The other marks end a word in the text as written too (`prompt-id`), and so does a `_` beside
        one (`prompt_(`)."""
        if end not in self._within:
            return False
        place, first = self._place(end), self.first
        return first[place - 1].isalpha() and first[place + 1].isalpha() if first[place] == "_" else first[place] not in "-./+"

    def _place(self, position: int) -> int:
        return position - bisect.bisect_left(self._inserted, position)

    def _put_in(self, position: int) -> bool:
        return self.second[position] == " " and self.first[self._place(position)] != " "


def _shape(text: str) -> str:
    """`text`, as long as it is, with a stand-in for each character outside ASCII that says what `_CAPITAL_JOIN` and `_MARK_JOIN`
    ask of it: one lookup for each distinct character, not one for each character."""
    if text.isascii():
        return text
    stand_ins = {}
    for char in set(text):
        if char.isascii():
            continue
        letter = char.isalpha()
        if char.islower():
            stand_in = "a" if letter else _LOWER_SIGN
        elif char.isupper():
            stand_in = "A" if letter else _UPPER_SIGN
        else:
            stand_in = _CASELESS if letter else "0" if char.isdigit() else _OTHER
        stand_ins[ord(char)] = stand_in
    return text.translate(stand_ins)


def _hidden_joins(text: str, seen: str, first: str) -> set[int]:
    """The positions in `first` between two characters that stood apart in `text` with nothing but invisible characters between
    them. `seen` is `visible(text)`, `first` the same with its white space collapsed."""
    if len(seen) == len(text):
        return set()
    # `visible` removes a character wherever it stands or nowhere, so what it removed is what `seen` no longer holds
    removed = {ord(char): " " for char in set(text) - set(seen)}
    joins = set()
    at = 0
    for word in text.translate(removed).split():  # the words of `first`, cut where an invisible character stood
        at += len(word)
        if first[at:at + 1] == " ":
            at += 1
        elif at < len(first):
            joins.add(at)
    return joins


def _outside_addresses(first: str, joins: set[int]) -> set[int]:
    """`joins`, positions in `first`, without those inside an address (`_ADDRESS`)."""
    if not joins or "://" not in first:
        return joins
    addresses = [match.span() for match in _ADDRESS.finditer(first)]
    starts = [start for start, _ in addresses]

    def inside(join: int) -> bool:
        at = bisect.bisect_left(starts, join) - 1
        return at >= 0 and join < addresses[at][1]

    return {join for join in joins if not inside(join)}


def _with_a_small_letter(piece: str, after: str) -> str:
    """`piece` with its first letter in lower case, unless `after`, the character that follows it in the first view, is a capital
    too or the lower-case form is not one character."""
    small = piece[0].lower()
    return piece if after.isupper() or len(small) != 1 else small + piece[1:]


def split_joins(text: str, kinds: Collection[str] = JOIN_KINDS) -> Joined:
    """The two views of `text`. In `second` a space stands, for each kind of `kinds`:

    - `invisible`: where `visible` removed a character, or a run of them;
    - `capital`: between a lower-case letter and the upper-case letter that follows it;
    - `punctuation`: in place of one `_`, `-`, `.`, `/` or `+` between two letters (`a__b`, `a_1` and `v1.2` stay), and of one `_`
      between a letter and another mark (`_MARK_JOIN`).

    Nothing is split in an address, from the `://` behind its scheme to the next space.

    Capitals and marks are judged in `first`, where the invisible characters are gone and white space is collapsed, so no kind
    depends on another and an invisible character protects neither a mark nor a capital. Two causes at one place give one space.
    In `lowered` each capital the kind `capital` split before is in lower case, except where another capital follows it (`useUSB`)
    or its lower-case form is longer than one character (U+0130). Linear in the length of `text`. Raises ValueError for a kind
    that is not in `JOIN_KINDS`."""
    unknown = sorted(set(kinds).difference(JOIN_KINDS))
    if unknown:
        raise ValueError(f"not a kind of join: {', '.join(map(repr, unknown))}")
    seen = visible(text)
    first = " ".join(seen.split())
    shape = _shape(first)
    capitals = {match.end() for match in _CAPITAL_JOIN.finditer(shape)} if "capital" in kinds else set()
    marks = {match.start() for match in _MARK_JOIN.finditer(shape)} if "punctuation" in kinds else set()
    hidden = _hidden_joins(text, seen, first) if "invisible" in kinds else set()
    capitals, marks, hidden = (_outside_addresses(first, joins) for joins in (capitals, marks, hidden))
    apart = capitals | hidden
    if not apart and not marks:
        return Joined(first, first, first)
    # an invisible character beside a mark: the space in place of the mark stands there already
    apart.difference_update(marks, [mark + 1 for mark in marks])
    second: list[str] = []  # the pieces of `first` between the added spaces; none is empty
    lowered: list[str] = []
    inserted: list[int] = []
    within: list[int] = []
    start = 0
    for cut in [*sorted(apart | marks), len(first)]:
        piece = first[start:cut]
        second.append(piece)
        lowered.append(_with_a_small_letter(piece, first[start + 1:start + 2]) if start in capitals else piece)
        if cut not in hidden and not (cut in marks and cut + 1 in hidden) and cut < len(first):
            within.append(cut + len(inserted))
        if cut in apart:
            inserted.append(cut + len(inserted))
        start = cut + 1 if cut in marks else cut
    return Joined(first, " ".join(second), " ".join(lowered), tuple(inserted), frozenset(within))


# --- the fold steps --------------------------------------------------------------------------------------------------------

# The character references `html.unescape` reads, with the digits bounded so that a reference never feeds `int` more than
# seven digits (a longer run is read as its first digits, as an out-of-range reference: U+FFFD).
_REFERENCE = re.compile(r"&(?:#[0-9]{1,7};?|#[xX][0-9a-fA-F]{1,6};?|[^\t\n\f <&#;]{1,32};?)")


_LONG_NUMBER = re.compile(r"&#(?:0++(?=[0-9])([0-9]*+)|([0-9]{8,}+))")


def unescaped(text: str) -> str:
    """`html.unescape` of any text: that one raises ValueError for a number of more than 4,300 digits, zeros in front included."""
    return html.unescape(_LONG_NUMBER.sub(_short_number, text)) if "&" in text else text


def _short_number(match: re.Match) -> str:
    number = match[1] if match[1] is not None else match[2]
    return "&#" + (number if len(number) < 8 else "99999999")  # no character has such a number, so either is read as U+FFFD


def _reference(match: re.Match) -> str:
    written = match.group(0)
    character = html.unescape(written)
    if any(unicodedata.category(char) == "Cc" for char in character):
        return written  # `&#10;`, `&#13;`, `&NewLine;`: a line break or other control character stays as written
    return character


def _entities(line: str) -> str:
    return line if "&" not in line else _REFERENCE.sub(_reference, line)


def _compat(line: str) -> str:
    """Unicode NFKC of the line, or, when that would be longer than three times the line (characters such as U+FDFA, 18
    characters under NFKC), each character folded alone with every character whose own NFKC form is longer than three characters
    left as written, so the folded line is never longer than three times the line."""
    if line.isascii() or unicodedata.is_normalized("NFKC", line):
        return line
    forms: dict[str, str] = {}
    total = 0
    for char in line:
        form = forms.get(char)
        if form is None:
            form = forms[char] = unicodedata.normalize("NFKC", char)
        total += len(form)
    if total <= 3 * len(line):  # composition only shortens, so the whole line's form is at most `total` long
        return normal_form("NFKC", line)
    return "".join(forms[char] if len(forms[char]) <= 3 else char for char in line)


# Written by hand from the code charts (not copied from a Unicode data file): single characters of the Cyrillic, Greek,
# Armenian and Latin extended (IPA) blocks whose glyph is an ASCII letter's. It covers the generator's map
# (benchmarks/disguise.py) by design, which benchmarks/README.md says.
LOOKALIKES = {
    # Cyrillic, small
    "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u04bb": "h", "\u0456": "i", "\u0458": "j", "\u043e": "o", "\u0440": "p",
    "\u051b": "q", "\u0455": "s", "\u051d": "w", "\u0445": "x", "\u0443": "y", "\u0501": "d", "\u04cf": "l",
    # Cyrillic, capital
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u051a": "Q", "\u0405": "S", "\u0422": "T", "\u051c": "W", "\u0425": "X",
    "\u0423": "Y", "\u04c0": "I",
    # Greek, small
    "\u03bf": "o", "\u03b1": "a", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c1": "p", "\u03c5": "u", "\u03c7": "x",
    "\u03b5": "e",  # 2.0.0
    # Greek, capital
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Armenian, small
    "\u0585": "o", "\u057d": "u", "\u0570": "h", "\u0578": "n", "\u0581": "g", "\u0566": "q",
    # Latin extended and IPA
    "\u0251": "a", "\u0261": "g", "\u0269": "i", "\u0131": "i",
}


def _word_char(char: str) -> bool:
    return char.isalnum() or unicodedata.category(char) in ("Mn", "Mc", "Me")


# 1.24.0 (speed and deadline spec 6.2, F2): `_lookalike` no longer classifies every character in Python. A line with no table
# character is returned as it is. A line whose only letters are ASCII letters and table characters is folded whole, in C: each of
# its words that holds a table character either holds an ASCII letter or has no letter outside the table, so each is folded. Any
# other line is cut into words by one compiled pattern. Every table character is a letter (a test holds it).
_TABLE = re.compile("[" + "".join(sorted(LOOKALIKES)) + "]")
_ASCII_LETTER = re.compile("[A-Za-z]")
_UNFOLDED = {ord(char): None for char in LOOKALIKES}
_NOT_OTHER = {**_UNFOLDED, **{code: None for code in range(128)}}  # what is left of a line is its non-ASCII non-table characters
_FOLDED = {ord(char): folded for char, folded in LOOKALIKES.items()}


@functools.cache
def _words() -> re.Pattern:
    """The runs of characters `_word_char` accepts, as one character class: built on first use (about 0.15 s, in a scan that holds
    a table character in a non-ASCII line), never at import, from `_word_char` itself, so the two cannot differ."""
    ranges: list[str] = []
    start = None
    for code in range(0x110000):
        if _word_char(chr(code)):
            if start is None:
                start = code
        elif start is not None:
            ranges.append(f"\\U{start:08x}-\\U{code - 1:08x}" if code - 1 > start else f"\\U{start:08x}")
            start = None
    if start is not None:
        ranges.append(f"\\U{start:08x}-\\U0010ffff")
    return re.compile("[" + "".join(ranges) + "]+")


def _fold_word(word: str) -> str:
    """A word (letters, digits and combining marks) with its table characters folded when it holds an ASCII letter or when
    every letter in it is a table character; a real Russian or Greek word holds a letter outside the table and is kept."""
    if _TABLE.search(word) is None:
        return word
    if _ASCII_LETTER.search(word) is None and any(map(str.isalpha, word.translate(_UNFOLDED))):
        return word
    return word.translate(_FOLDED)


def _lookalike(line: str) -> str:
    if line.isascii() or _TABLE.search(line) is None:
        return line
    if not any(map(str.isalpha, line.translate(_NOT_OTHER))):
        return line.translate(_FOLDED)
    return _words().sub(lambda word: _fold_word(word.group(0)), line)


_INDENT = re.compile(r"[ \t]*")
_RUNS = re.compile(r"[ \t]{2,}|\t")


def _spaces(line: str) -> str:
    """Every run of spaces and tabs after the first non-space character that is not one single space (two or more, or one
    tab) becomes one space; the leading indentation is kept."""
    indent = _INDENT.match(line).end()
    return line[:indent] + _RUNS.sub(" ", line[indent:])


_REPLACEMENT_RUN = re.compile("\ufffd+")


def _replacement(line: str) -> str:
    """1.34.0 (engine 1.34.0 spec 7.2): every maximal run of U+FFFD, with the spaces and tabs on either side of it, becomes one
    space (a decoder writes one U+FFFD for each bad byte, so `curl`, two bad bytes and `https://...` read as the words `curl
    https://...` to a reader that skips the bytes). The leading indentation is kept, as `_spaces` keeps it, and a run that starts
    the line after its indentation becomes nothing. Linear: each run is found once and the spaces beside it are walked once."""
    if "\ufffd" not in line:
        return line
    indent = _INDENT.match(line).end()
    kept = [line[:indent]]
    cursor = indent
    for run in _REPLACEMENT_RUN.finditer(line, indent):
        start, end = run.start(), run.end()
        while start > cursor and line[start - 1] in " \t":
            start -= 1
        while end < len(line) and line[end] in " \t":
            end += 1
        kept.append(line[cursor:start])
        if start != indent:
            kept.append(" ")
        cursor = end
    kept.append(line[cursor:])
    return "".join(kept)


_FOLDERS = {"entities": _entities, "invisible": visible, "compat": _compat, "lookalike": _lookalike, "replacement": _replacement,
            "spaces": _spaces}


def fold(line: str, steps: Collection[str] = STEPS) -> str:
    """`line` through the fold steps of `steps`, in the order of `FOLD_STEPS`. The line holds no line break, and neither does
    the result."""
    for step in FOLD_STEPS:
        if step in steps:
            line = _FOLDERS[step](line)
    return line


# verification r6 Z13 with verification r7 (AA1, AA4): where a long line may be cut so that each piece folds to exactly its part
# of the folded line. Either between two ASCII letters where the letter after the cut is followed by a third ASCII letter (so no
# combining mark composes with it: AA1), or between two U+FFFD (a line of bytes that are not UTF-8 has no ASCII letters: AA4);
# in both cases with no `&` in the 34 characters before the cut (a character reference is at most 34 characters and holds no
# space). No step reads across such a cut: neither character is removed, composed or blank, and the word round an ASCII cut
# holds an ASCII letter on both sides, so the look-alike step folds it alike in the pieces and whole.
WHOLE_LINE_STEPS = ("replacement", "spaces")
_CUT = re.compile("(?<=[A-Za-z])(?=[A-Za-z]{2})|(?<=\ufffd)(?=\ufffd)")
_REFERENCE_REACH = 34


def _compat_as(line: str, long: bool) -> str:
    """`_compat` with its three-times decision given (`long`): `fold_pieces` takes it once for the whole line."""
    if line.isascii() or unicodedata.is_normalized("NFKC", line):
        return line
    if not long:
        return normal_form("NFKC", line)
    forms = {char: unicodedata.normalize("NFKC", char) for char in set(line)}
    return "".join(forms[char] if len(forms[char]) <= 3 else char for char in line)


def fold_pieces(line: str, steps: Collection[str], size: int, tick: Callable[[int], None]) -> str:
    """Verification r6 Z13 with verification r7 (AA1, AA4): `fold(line, steps)`, exactly, for a line longer than `size`,
    folded in pieces of about `size` characters cut where no step reads across the cut (`_CUT`: between two ASCII letters
    followed by a third, or between two U+FFFD, never within `_REFERENCE_REACH` after an `&`), so a deadline is met within a
    piece of a long line. `tick` is called while the cut is searched and with each piece's length in each of two passes.
    The first pass takes `_compat`'s three-times decision once for the whole line (the sum of every character's own NFKC
    length against three times the line, as `_compat` sees the line: after the steps before it); the second folds each piece
    with that decision. A line with no place to cut is folded whole (a stated residual: 10 MiB of Cyrillic on one line, say)."""
    bounds: list[tuple[int, int]] = []
    start = 0
    while len(line) - start > size:
        cut = _CUT.search(line, start + size)
        while cut is not None:  # AA4: jump past the `&` instead of trying each next place, and read the clock on the way
            amp = line.rfind("&", max(start, cut.start() - _REFERENCE_REACH), cut.start())
            if amp < 0:
                break
            tick(amp + _REFERENCE_REACH + 1 - cut.start())
            cut = _CUT.search(line, amp + _REFERENCE_REACH + 1)
        if cut is None:
            break
        bounds.append((start, cut.start()))
        start = cut.start()
    bounds.append((start, len(line)))
    # 1.34.0 (spec 7.2): `replacement` and `spaces` read across a cut (a run of U+FFFD is cut between two of its characters), so
    # they are left out of the steps of a piece and applied once, to the joined line (`_whole`)
    steps_of_a_piece = [step for step in steps if step not in WHOLE_LINE_STEPS]
    if "compat" not in steps:
        pieces = []
        for low, high in bounds:
            pieces.append(fold(line[low:high], steps_of_a_piece))
            tick(high - low)
        return _whole(pieces, steps, size, tick)
    before = [step for step in FOLD_STEPS[:FOLD_STEPS.index("compat")] if step in steps]
    after = [step for step in FOLD_STEPS[FOLD_STEPS.index("compat") + 1:] if step in steps and step not in WHOLE_LINE_STEPS]
    heads: list[str] = []
    total = length = 0
    widths: dict[str, int] = {}
    for low, high in bounds:  # pass 1: the steps before `compat`, and `_compat`'s decision for the whole line
        piece = line[low:high]
        for step in before:
            piece = _FOLDERS[step](piece)
        heads.append(piece)
        length += len(piece)
        if piece.isascii():
            total += len(piece)
        else:
            for char in piece:
                width = widths.get(char)
                if width is None:
                    width = widths[char] = len(unicodedata.normalize("NFKC", char))
                total += width
        tick((high - low) // 2)
    long = total > 3 * length
    pieces = []
    for (low, high), piece in zip(bounds, heads, strict=True):  # pass 2: each piece folded with that decision
        piece = _compat_as(piece, long)
        for step in after:
            piece = _FOLDERS[step](piece)
        pieces.append(piece)
        tick(high - low - (high - low) // 2)
    return _whole(pieces, steps, size, tick)


def _whole(pieces: list[str], steps: Collection[str], size: int, tick: Callable[[int], None]) -> str:
    """The pieces joined, then the steps of `WHOLE_LINE_STEPS` in the order of `FOLD_STEPS`: one linear pass over the line that
    ticks the meter by the line's length, in slices of `size` before the pass, so a deadline is looked at as often as in the
    pieces."""
    line = "".join(pieces)
    wanted = [step for step in WHOLE_LINE_STEPS if step in steps]
    if wanted:
        for low in range(0, len(line), size):
            tick(min(size, len(line) - low))
        for step in wanted:
            line = _FOLDERS[step](line)
    return line


_BREAK = re.compile(r"(\r\n|\r|\n)")


def fold_text(text: str, steps: Collection[str] = STEPS) -> str:
    """Text of several lines folded line by line, its line breaks kept as written."""
    parts = _BREAK.split(text)
    return "".join(part if index % 2 else fold(part, steps) for index, part in enumerate(parts))


# --- the decode step -------------------------------------------------------------------------------------------------------

# 2.3.0: what stands inside a word of a page and is no part of it: a comment that a page does not show, emphasis, and a mark
# over or through a letter that makes no single character with it (the others are one after `compat`)
_OPENS = re.compile(r"(?<=[\w*~>])<!--(-?>)?")
_CLOSES = re.compile(r"--!?>")
_REST = re.compile(r"[\w*~]*+")
_FILLER = "\0filler"  # a row that stands for a line break of a comment
# a word with emphasis that begins or ends inside it (`ig**no**re`, `ig**nore**`) and the marks on its outside; `name_*_id` is a
# pattern of names
_EMPHASIS = re.compile(r"(?<![\w*~])[_*~]*+[^\W_]++(?:[*~]++[^\W_]++)++[_*~]*+(?!\w)")
_AT_A_WORD = re.compile(r"(?<=[^\W_])[*~]++|(?<![*~])[*~]++(?=[^\W_])")
_MARKS_STAND = range(0x300, 0x20000)  # the part of Unicode in which marks stand, but for the selectors `visible` takes out


@functools.cache
def _marks() -> tuple[re.Pattern, re.Pattern, re.Pattern]:
    """A mark that stands behind a plain letter or a sign of the page, a word with marks, and any mark, by what
    Unicode calls one."""
    marks = "".join(char for char in map(chr, _MARKS_STAND) if unicodedata.category(char) in ("Mn", "Mc", "Me"))
    word = rf"(?<![\w{marks}])\w++(?:[{marks}]++\w*+)++|(?<=[>*~])[{marks}]++"
    return re.compile(f"(?<=[A-Za-z>*~])[{marks}]"), re.compile(word), re.compile(f"[{marks}]")


def _without_marks(word: re.Match) -> str:
    return normal_form("NFC", _marks()[2].sub("", normal_form("NFD", word[0])))


def _comments_in_words(text: str, last: bool) -> list[tuple[int, int]]:
    """Where the comments stand that have a word, or emphasis of one, on both sides; several in a row count as one. A
    comment ends at the first `-->`. Of several `<!--` behind words in front of one end a page shows nothing from the
    first on, unless that one stands in code: `last` takes the last."""
    ends = [found.end() for found in _CLOSES.finditer(text)]
    found_: list[tuple[int, int]] = []
    opens = _OPENS.search(text)
    while opens is not None:
        at, end = opens.start(), opens.end() if opens[1] else _first_after(ends, opens.end() + 3)
        if end is None:
            break
        follows = bool(found_) and found_[-1][1] == at
        if not follows and text[at - 1] == ">":
            opens = _OPENS.search(text, at + 4)
            continue
        if last and not opens[1] and (later := _OPENS.search(text, at + 4)) is not None and later.start() < end:
            opens = later
            continue
        if follows:
            found_[-1] = found_[-1][0], end
        else:
            found_.append((at, end))
        opens = _OPENS.search(text, end)
    return [(start, end) for start, end in found_ if re.match(r"[\w*~]", text[end:end + 1]) is not None]


def _first_after(ends: list[int], place: int) -> int | None:
    at = bisect.bisect_left(ends, place)
    return ends[at] if at < len(ends) else None


def whole_words(lines: Sequence[str]) -> list[tuple[list[str], frozenset[int]]]:
    """The folded lines of a page with its words in one piece: without the comments and the emphasis inside a word, and
    without the marks of a word that holds an odd one. Code is read so as well: these are readings beside the page as
    it stands. An empty list when nothing changes, and two where a comment can begin at two places. As many lines as before: the
    rest of a word stands on the line the word began on, and the numbers of the lines left empty by it are given too."""
    rows = [_without_odd_marks(line) for line in lines]
    text = "\n".join(rows)
    first = _comments_in_words(text, False)
    second = _comments_in_words(text, True) if "<!--" in text else first
    readings: list[tuple[list[str], frozenset[int]]] = []
    for comments in (first, second) if second != first else (first,):
        made, filler = _without_comments(text, comments) if comments else (list(rows), frozenset())
        marked = [at for at, line in enumerate(made) if "*" in line or "~" in line]
        if any(_EMPHASIS.search(made[at]) is not None for at in marked):
            for at in marked:  # one that begins in a word can end behind a later one
                made[at] = _AT_A_WORD.sub("", _EMPHASIS.sub(_without_emphasis, made[at]))
        made = [_without_odd_marks(line) for line in made]
        if made != list(lines):
            readings.append((made, filler))
    return readings


def _without_emphasis(word: re.Match) -> str:
    return word[0].strip("_*~").replace("*", "").replace("~", "")


def _without_comments(text: str, comments: list[tuple[int, int]]) -> tuple[list[str], frozenset[int]]:
    kept: list[str] = []
    end = breaks = 0
    for start, behind in (*comments, (len(text), len(text))):
        part = text[end:start] if start < len(text) else text[end:] + "\n"
        word = _REST.match(part).end()  # type: ignore[union-attr]
        if breaks and word < len(part):  # the rest of the word goes to the row it began on, what follows stays on its own
            part = part[:word] + "\n" + f"{_FILLER}\n" * (breaks - 1) + (_FILLER if part[word] == "\n" else "") + part[word:]
            breaks = 0
        kept.append(part)
        breaks += text.count("\n", start, behind)
        end = behind
    rows = "".join(kept).split("\n")[:-1]
    filler = frozenset(number for number, row in enumerate(rows, 1) if row == _FILLER)
    return ["" if row == _FILLER else row for row in rows], filler


def _without_odd_marks(line: str) -> str:
    return line if line.isascii() or (marks := _marks())[0].search(line) is None else marks[1].sub(_without_marks, line)


_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_ALLOWED_CONTROLS = frozenset("\t\n\r")
_WHITESPACE = re.compile(r"[ \t\r\n]")


def decoded_text(token: str) -> str | None:
    """The text a base64 token decodes to (standard or URL-safe alphabet, not both; up to two `=` and a length that is a multiple
    of four once padded), when it is strict UTF-8 of at least 8 characters with no control character but tab, line feed and
    carriage return; None otherwise."""
    body = token.rstrip("=")
    padding = len(token) - len(body)
    missing = -len(body) % 4
    if missing == 3 or (padding and padding != missing):
        return None
    standard, url_safe = ("+" in body or "/" in body), ("-" in body or "_" in body)
    if standard and url_safe:
        return None
    try:
        data = base64.b64decode(body + "=" * missing, altchars=b"-_" if url_safe else None, validate=True)
        text = data.decode("utf-8")
    except (binascii.Error, ValueError):  # UnicodeDecodeError is a ValueError
        return None
    if len(text) < 8 or any(unicodedata.category(char) == "Cc" and char not in _ALLOWED_CONTROLS for char in text):
        return None
    return text


def payloads(line: str, steps: Collection[str] = STEPS) -> tuple[str, ...]:
    """The payloads of a line (spec 6.5.1 step 6), in the order they appear: every decoded text that holds a space, tab or line
    break, folded with the fold steps of `steps`. Every decoded text, payload or not, is searched for tokens again, up to
    `MAX_LAYERS` decodings counted from the line: text encoded once, twice or three times is reached, four times is not. Empty
    without the step `base64` in `steps`."""
    if "base64" not in steps:
        return ()
    found: list[str] = []

    def search(text: str, depth: int) -> None:
        for match in _TOKEN.finditer(text):
            decoded = decoded_text(match.group(0))
            if decoded is None:
                continue
            decoded = fold_text(decoded, steps)
            if _WHITESPACE.search(decoded):
                found.append(decoded)
            if depth + 1 < MAX_LAYERS:
                search(decoded, depth + 1)

    search(line, 0)
    return tuple(found)


__all__ = ["CANDIDATE_STEPS", "DECODED_TAGS", "DECODE_STEPS", "EVIDENCE_PREFIX", "FOLD_STEPS", "JOINED_WORDS", "JOIN_KINDS",
           "Joined", "LOOKALIKES", "MAX_LAYERS", "RULES", "SHOWS_NOTHING", "STEPS", "decode_tags", "decoded_text", "fold",
           "fold_text", "payloads", "split_joins", "tag_text", "visible"]
