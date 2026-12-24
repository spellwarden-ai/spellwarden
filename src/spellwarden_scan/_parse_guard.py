"""What of a source from outside is decoded and handed to Python's own parser. Both are bounded here, so that the time they
take follows the length of the source, and on every Python alike, so that a result does not depend on the interpreter. A text with
more combining marks in a row than any language writes is refused before the parser sees it. The bound is about names, because the
parser leaves strings and comments as they are, but which of the three a run stands in is known only once the source is parsed. A
source in a coding of `_BOUNDED` is decoded up to `MAX_CODED` bytes. Imports only the standard library, as `bytecode`, which reads
through it, has to."""
from __future__ import annotations

import codecs
import itertools
import re
import tokenize
import unicodedata
from collections.abc import Iterable

# The most combining marks in a row that are parsed. A letter of Vietnamese has two, Hebrew and Tibetan a few more.
MAX_MARKS = 256
TOO_MANY = f"more than {MAX_MARKS} combining marks in a row"
# The combining marks added after Unicode 14, the version of Python 3.11: first and last code point of each range.
_NEWER = ((0x0897, 0x0897), (0x1ACF, 0x1ADD), (0x1AE0, 0x1AEB), (0x10D69, 0x10D6D), (0x10EFA, 0x10EFB), (0x10EFD, 0x10EFF),
          (0x113CE, 0x113D0), (0x11F41, 0x11F42), (0x1612F, 0x1612F), (0x1E08F, 0x1E08F), (0x1E4EC, 0x1E4EF), (0x1E5EE, 0x1E5EF),
          (0x1E6E3, 0x1E6E3), (0x1E6E6, 0x1E6E6), (0x1E6EE, 0x1E6EF), (0x1E6F5, 0x1E6F5))
# Three vowel signs of Tibetan and the two halfwidth sound marks of Japanese have no combining class and decompose into marks.
_CLASSLESS = "\u0f73\u0f75\u0f81\uff9e\uff9f"
_ALSO_MARKS = frozenset(_CLASSLESS) | {chr(code) for first, last in _NEWER for code in range(first, last + 1)}
# The longest source decoded in one of these codings, which are for host names: no program is written in them. By the name
# `codecs.lookup` gives a coding, because a coding line may spell it in more than one way.
MAX_CODED = 16 * 1024
_BOUNDED = frozenset({"idna", "punycode"})
# A coding line, and a first line after which the second may be one, as `tokenize` reads them (PEP 263).
_CODING = re.compile(rb"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_BLANK = re.compile(rb"[ \t\f]*(?:[#\r\n]|$)")
_ENDS = {quote: re.compile(r"\\.|" + quote, re.DOTALL) for quote in ('"""', "'''", '"', "'")}


class LongSource(ValueError):
    """A source over `MAX_CODED` bytes in a coding of `_BOUNDED`: it is not decoded, though Python might decode it."""


def coding_of(content: bytes, lines: Iterable[bytes]) -> str:
    """The coding `tokenize.detect_encoding` finds in the first two of `lines`, the lines of `content`, or what that raises. A
    source over the bound of its coding is `LongSource` before that function sees it: since Python 3.14 it decodes those lines."""
    first, second = (*itertools.islice(lines, 2), b"", b"")[:2]
    declared = _CODING.match(first) or (_CODING.match(second) if _BLANK.match(first) else None)
    if declared is not None and len(content) > MAX_CODED:
        try:
            name = codecs.lookup(declared[1].decode("ascii")).name
        except LookupError:
            name = ""  # no codec Python knows: the call below says so
        if name in _BOUNDED:
            raise LongSource(f"a source in {name} is read up to {MAX_CODED:,} bytes")
    ahead = iter((first, second))
    return tokenize.detect_encoding(lambda: next(ahead, b""))[0]


def _is_mark(char: str) -> bool:
    return unicodedata.combining(char) != 0 or char in _ALSO_MARKS


def marks_line(text: str) -> int | None:
    """The line, counted from 1 as Python counts them, of the first run of more than `MAX_MARKS` combining marks in `text`; None
    when there is none and the text may be parsed. Such a run covers one of every `MAX_MARKS + 1` characters, so only those are
    looked at, and the characters around one that is a mark: at most twice the length of the text."""
    if text.isascii():
        return None
    for at in range(MAX_MARKS, len(text), MAX_MARKS + 1):
        if not _is_mark(text[at]):
            continue
        first, end = at, at + 1
        while first > 0 and _is_mark(text[first - 1]):
            first -= 1
        while end - first <= MAX_MARKS and end < len(text) and _is_mark(text[end]):
            end += 1
        if end - first > MAX_MARKS:
            return 1 + text.count("\n", 0, first) + text.count("\r", 0, first) - text.count("\r\n", 0, first)
    return None


def one_string(text: str) -> bool:
    """Whether `text` is one string literal from its prefix to its closing quote, with no name in it for the parser to bring into
    a normal form: such a text is parsed in time that follows its length, whatever it holds."""
    body = text.lstrip("bBrRuU")
    quote = body[:3] if body[:3] in _ENDS else body[:1]
    if quote not in _ENDS:
        return False
    ends = (match.end() for match in _ENDS[quote].finditer(body, len(quote)) if match.group() == quote)
    return next(ends, None) == len(body)
