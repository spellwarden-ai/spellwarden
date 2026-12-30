"""Answers about a text that are kept while one skill is scanned. Many rules ask the same thing of the same line. What is kept holds text of the
skill, so it is bounded, and `forget` empties it when the scan ends."""
from __future__ import annotations

import dataclasses
import functools
import threading
import weakref
from collections.abc import Callable, Collection
from typing import Any, ParamSpec, TypeVar

Answer = TypeVar("Answer")
Given = ParamSpec("Given")
_LONGEST = 8000  # characters of a text whose answer is kept
_MOST = 40_000_000  # about the bytes of all that is kept, texts and answers; past it everything is forgotten and kept anew
_PART = 200  # about the bytes of one part of an answer, or of an entry
_NONE = object()


class _Answers(dict[str, object]):
    """Of one function. Those of an expression that was made for one use go with it."""

    __hash__ = object.__hash__  # type: ignore[assignment]
    __slots__ = ("__weakref__",)


class _Kept:
    def __init__(self) -> None:
        self.answers: weakref.WeakSet[_Answers] = weakref.WeakSet()
        self.room = _MOST
        self.one = threading.Lock()  # scans may run side by side: the set is not read while another one adds to it

    def add(self, held: _Answers) -> None:
        with self.one:
            self.answers.add(held)

    def forget(self) -> None:
        with self.one:
            every = list(self.answers)
        for held in every:
            held.clear()
        self.room = _MOST


_KEPT = _Kept()


def remembered(ask: Callable[[str], Answer]) -> Callable[[str], Answer]:
    """`ask`, a function of one text whose answer depends on nothing else and is not changed by who gets it."""
    held = _Answers()
    _KEPT.add(held)

    def answer(text: str) -> Answer:
        found = held.get(text, _NONE)
        if found is _NONE:
            found = ask(text)
            if len(text) <= _LONGEST:
                _KEPT.room -= text.__sizeof__() + _PART * (1 + (len(found) if isinstance(found, tuple) else 0))
                if _KEPT.room < 0:
                    _KEPT.forget()
                held[text] = found
        return found  # type: ignore[return-value]

    return answer


def forget() -> None:
    _KEPT.forget()


def of_unit(package: Any, name: str, unit: Any, read: Callable[[], Answer]) -> Answer:
    """What `read` gives for a file of the package, where that depends on the file alone. A view of the package holds a file it did not change as the same
    object, and is given the same answer."""
    while (origin := getattr(package, "origin", None)) is not None:
        package = origin
    held = package.shared.setdefault("of_unit", {})
    known = held.get((name, id(unit)))
    if known is None:
        known = held[name, id(unit)] = unit, read()  # with the file itself: its number is not given to another one while it is held
    return known[1]


def weight(held: Any, most: int, counted: Collection[int] = ()) -> tuple[int, set[int]]:
    """About the bytes of a value and of all it is made of, each counted once, and the numbers of what was counted; no more than a little over `most` is
    counted, and nothing of `counted`: what is held already."""
    seen: set[int] = set()
    total, left = 0, [held]
    while left and total <= most:
        one = left.pop()
        if id(one) in seen or id(one) in counted:
            continue
        seen.add(id(one))
        total += one.__sizeof__() if isinstance(one, str) else _PART
        if isinstance(one, dict):
            left += (*one.keys(), *one.values())
        elif isinstance(one, (tuple, list, set, frozenset)):
            left += one
        elif dataclasses.is_dataclass(one) and not isinstance(one, type):
            left += (getattr(one, part.name) for part in dataclasses.fields(one))
    return total, seen


def forgets(scan: Callable[Given, Answer]) -> Callable[Given, Answer]:
    """`scan`, after which nothing is kept, whichever way it ends."""
    @functools.wraps(scan)
    def scanned(*args: Given.args, **kwargs: Given.kwargs) -> Answer:
        try:
            return scan(*args, **kwargs)
        finally:
            forget()

    return scanned


__all__ = ["forget", "forgets", "of_unit", "remembered", "weight"]
