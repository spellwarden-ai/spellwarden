"""The values a framework declaration is read into (engine 1.31.0, spec 6.3), shared by the Python and the JS/TS readers: a
literal is a `str`, `int`, `float`, `bool` or `None`, an `Arr` (a list or array) or an `Obj` (a dict or object with literal string
keys, each key's line in `lines`); an environment read is an `EnvText`, a `str` holding `${NAME}` (or the literal default the read
falls back to); anything the reader cannot know statically is `COMPUTED`. Pure: nothing here reads a file."""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any


class _Computed:
    """The one value that stands for a value known only at run time (a parameter, a call, a name bound twice, ...)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "COMPUTED"


COMPUTED = _Computed()
# An integer literal of more bits than this is computed (review F6): no declaration takes such a number, and one of about 14,000
# bits or more cannot be written in decimal under Python's digit limit (the hash writes numbers in decimal)
MAX_INT_BITS = 1024
# Bytes of source text one file's computed parts may be written out to for the declaration hash (review F4); past it the file
# is unread (`too_deep`). Each part is written once, only for an entry that is kept, and enters the hash as its SHA-256.
MAX_SOURCE_TEXT = 16 * 2**20


class SourceTexts:
    """The SHA-256 of the source text of each computed part of one file, written once per node and only when an entry is hashed,
    under the byte budget `MAX_SOURCE_TEXT` (review F4). `write(node)` gives the text and reads the deadline as it goes; past
    the budget `too_large()` is raised."""

    def __init__(self, write: Callable[[Any], str], too_large: Callable[[], Exception]) -> None:
        self._write = write
        self._too_large = too_large
        self._digests: dict[Any, str] = {}
        self.spent = 0

    def digest(self, node: Any) -> str:
        found = self._digests.get(node)
        if found is None:
            text = self._write(node)
            self.spent += len(text)
            if self.spent > MAX_SOURCE_TEXT:
                raise self._too_large()
            found = self._digests[node] = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        return found


def number(value: int | float) -> Any:
    """An integer or float literal as read: an integer past `MAX_INT_BITS` is `COMPUTED`."""
    return COMPUTED if isinstance(value, int) and value.bit_length() > MAX_INT_BITS else value


class EnvText(str):
    """A string read from the environment: `${NAME}` (the reference form `config.is_reference` accepts), or the literal default of
    a read that has one (`os.getenv("X", "v")` is `"v"`). A template or f-string may hold it; any other part makes it computed."""

    __slots__ = ()


class Obj(dict):
    """A literal map: string keys, each key's 1-based line in `lines`; `line` is the line of the map itself; `sources` how to get
    the SHA-256 of the source text of each item that is computed (review F4), asked only when the map is hashed."""

    __slots__ = ("line", "lines", "sources")

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.lines: dict[str, int] = {}
        self.sources: dict[str, Callable[[], str]] = {}


class Arr(list):
    """A literal list; `line` is its line; `sources` as `Obj.sources`, by the item's index (review F4)."""

    __slots__ = ("line", "sources")

    def __init__(self, items: list, line: int) -> None:
        super().__init__(items)
        self.line = line
        self.sources: dict[int, Callable[[], str]] = {}


def plain(value: Any, source: Callable[[], str] | None = None) -> Any:
    """The JSON form of a value for `raw_sha256` (spec 6.4): a computed value is `{"computed": <the SHA-256 of its source text>}`
    (review F4: a changed host in an f-string, or a changed argument expression, changes the hash; `true` when no text is
    known), an `EnvText` its text."""
    if value is COMPUTED:
        return {"computed": source() if source is not None else True}
    if isinstance(value, Obj):
        return {key: plain(item, value.sources.get(key)) for key, item in value.items()}
    if isinstance(value, Arr):
        return [plain(item, value.sources.get(index)) for index, item in enumerate(value)]
    if isinstance(value, str):
        return str(value)
    return value
