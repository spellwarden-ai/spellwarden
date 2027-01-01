"""The words of a line as `shlex.split` gives them, in a time that grows with the line: `shlex` adds to a word one character at a
time and copies it each time, so a word of a megabyte took eight seconds."""
from __future__ import annotations

import re

# One part: characters that stand for themselves, a text in quotes, a character behind a backslash, or what is between two words
_PART = re.compile(r"""(?P<plain>[^ \t\r\n'"\\]++)|'(?P<single>[^']*+)'|"(?P<double>(?:[^"\\]|\\.)*+)"|\\(?P<sign>.)"""
                   r"""|(?P<between>[ \t\r\n]++)""", re.DOTALL)
_IN_DOUBLE = re.compile(r'\\(["\\])')  # any other backslash in double quotes is one


def split(text: str) -> list[str]:
    """ValueError for a quote that is not closed and a backslash with nothing behind it, as `shlex.split`."""
    words: list[str] = []
    parts: list[str] | None = None  # of the word that is being read; a pair of quotes with nothing in it is a word too
    at = 0
    while at < len(text):
        part = _PART.match(text, at)
        if part is None:
            raise ValueError("a quote that is not closed, or a backslash at the end")
        at = part.end()
        if part["between"] is not None:
            if parts is not None:
                words.append("".join(parts))
            parts = None
            continue
        parts = [] if parts is None else parts
        parts.append(_IN_DOUBLE.sub(r"\1", part["double"]) if part["double"] is not None else part[part.lastgroup])
    return words if parts is None else [*words, "".join(parts)]
