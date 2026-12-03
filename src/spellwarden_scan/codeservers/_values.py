"""The values a framework declaration is read into (engine 1.31.0, spec 6.3), shared by the Python and the JS/TS readers: a
literal is a `str`, `int`, `float`, `bool` or `None`, an `Arr` (a list or array) or an `Obj` (a dict or object with literal string
keys, each key's line in `lines`); an environment read is an `EnvText`, a `str` holding `${NAME}` (or the literal default the read
falls back to); anything the reader cannot know statically is `COMPUTED`. Pure: nothing here reads a file."""
from __future__ import annotations

from typing import Any


class _Computed:
    """The one value that stands for a value known only at run time (a parameter, a call, a name bound twice, ...)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "COMPUTED"


COMPUTED = _Computed()


class EnvText(str):
    """A string read from the environment: `${NAME}` (the reference form `config.is_reference` accepts), or the literal default of
    a read that has one (`os.getenv("X", "v")` is `"v"`). A template or f-string may hold it; any other part makes it computed."""

    __slots__ = ()


class Obj(dict):
    """A literal map: string keys, each key's 1-based line in `lines`; `line` is the line of the map itself."""

    __slots__ = ("line", "lines")

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.lines: dict[str, int] = {}


class Arr(list):
    """A literal list; `line` is its line."""

    __slots__ = ("line",)

    def __init__(self, items: list, line: int) -> None:
        super().__init__(items)
        self.line = line


def plain(value: Any) -> Any:
    """The JSON form of a value for `raw_sha256` (spec 6.4): a computed value is `{"computed": true}`, an `EnvText` its text."""
    if value is COMPUTED:
        return {"computed": True}
    if isinstance(value, Obj):
        return {key: plain(item) for key, item in value.items()}
    if isinstance(value, Arr):
        return [plain(item) for item in value]
    if isinstance(value, str):
        return str(value)
    return value
