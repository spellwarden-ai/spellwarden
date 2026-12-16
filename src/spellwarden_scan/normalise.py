"""Disguised content (P6-4 spec 6.5): the steps that give the skill rules a normalised reading of a line. Pure functions over one
line, linear in its length; no I/O. A fold step changes a line in place and never adds or removes a line break (`fold`); the
decode step reads extra text out of a line (`payloads`). `scan_skill_package` reads the rules of `RULES` through these steps
and keeps a finding only where the text as written has none; the original line stays what a finding quotes (`EVIDENCE_PREFIX`).
Unicode folding follows the interpreter's Unicode version."""
from __future__ import annotations

import base64
import binascii
import functools
import html
import re
import unicodedata
from collections.abc import Callable, Collection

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
                   "SW-SKL-012", "SW-SKL-013", "SW-SKL-014", "SW-SKL-019", "SW-SKL-032", "SW-SKL-037"})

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


# --- the fold steps --------------------------------------------------------------------------------------------------------

# The character references `html.unescape` reads, with the digits bounded so that a reference never feeds `int` more than
# seven digits (a longer run is read as its first digits, as an out-of-range reference: U+FFFD).
_REFERENCE = re.compile(r"&(?:#[0-9]{1,7};?|#[xX][0-9a-fA-F]{1,6};?|[^\t\n\f <&#;]{1,32};?)")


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
        return unicodedata.normalize("NFKC", line)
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
        return unicodedata.normalize("NFKC", line)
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


__all__ = ["CANDIDATE_STEPS", "DECODE_STEPS", "EVIDENCE_PREFIX", "FOLD_STEPS", "LOOKALIKES", "MAX_LAYERS", "RULES", "STEPS",
           "decoded_text", "fold", "fold_text", "payloads", "visible"]
