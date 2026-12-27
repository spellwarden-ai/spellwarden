"""Whether an expression can match a text at all, asked of the text as a whole: a long list of words is searched many times faster by looking
for each word than by trying the expression at every place. The words come from the expression itself, so the answer `False` is certain."""
from __future__ import annotations

import functools
import itertools
import re
from collections.abc import Callable, Iterable, Iterator
from typing import Any

_parser: Any = getattr(re, "_parser", None)  # how the standard library reads an expression; without it every answer is `True`
_MOST = 64  # strings kept for one stretch of an expression
_ODD = re.compile("[\u0130\u0131\u017f]")  # letters outside ASCII that are an `i` or an `s` where the case does not count
_AROUND = frozenset({"AT", "ASSERT", "ASSERT_NOT"})
_EDGE = "\b"  # in a string of this module: the end of a word stands here (`\\b`). It counts for no length and is looked for only with a string of a few letters
_FEW = 3


def _strings(name: str, value: Any) -> frozenset[str] | None:
    """Every text that one part of an expression can stand for, or None when it is not a short list."""
    if name == "LITERAL":
        return frozenset({chr(value).lower()}) if value < 128 else None
    if name in _AROUND:
        return frozenset({_EDGE if name == "AT" and value.name == "AT_BOUNDARY" else ""})
    if name == "IN":
        chars = [_strings(kind.name, held) for kind, held in value]
        return None if len(chars) > 4 or any(kind.name != "LITERAL" for kind, _ in value) or None in chars else frozenset().union(*chars)
    if name in ("SUBPATTERN", "ATOMIC_GROUP"):
        return _joined(value[-1] if name == "SUBPATTERN" else value)
    if name == "BRANCH":
        ways = [_joined(way) for way in value[1]]
        whole = None if None in ways else frozenset().union(*ways)
        return whole if whole is not None and len(whole) <= _MOST else None
    if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and tuple(value[:2]) == (0, 1):
        once = _joined(value[2])
        return None if once is None else once | {""}
    return None


def _joined(parts: Iterable[Any]) -> frozenset[str] | None:
    whole = frozenset({""})
    for kind, value in parts:
        held = _strings(kind.name, value)
        if held is None or len(whole) * len(held) > _MOST:
            return None
        whole = frozenset(one + other for one, other in itertools.product(whole, held))
    return whole


def _needed(parts: Iterable[Any]) -> frozenset[str] | None:
    """Strings of which every match holds at least one, all of two characters or more, or None. The best stretch is the one whose shortest string is longest."""
    ways: list[frozenset[str]] = []
    run = frozenset({""})
    for kind, value in parts:
        name = kind.name
        held = _strings(name, value)
        if held is not None and len(run) * len(held) <= _MOST:
            run = frozenset(one + other for one, other in itertools.product(run, held))
            continue
        ways.append(run)
        run = frozenset({""}) if held is None else held
        inner = None
        if name == "BRANCH":
            each = [_needed(way) for way in value[1]]
            inner = None if None in each else frozenset().union(*each)
        elif name in ("SUBPATTERN", "ATOMIC_GROUP"):
            inner = _needed(value[-1] if name == "SUBPATTERN" else value)
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and value[0] > 0:
            inner = _needed(value[2])
        if inner is not None:
            ways.append(inner)
    ways.append(run)
    best = max(ways, key=lambda way: (min(map(_length, way), default=0), -len(way)))
    return best if min(map(_length, best), default=0) > 1 else None


def _length(word: str) -> int:
    return len(word) - word.count(_EDGE)


def words_of(pattern: re.Pattern[str], rest: re.Pattern[str] | None = None) -> tuple[str, ...]:
    """The strings of which a text holds one, in small letters, wherever `pattern` matches; none when that cannot be said. Those of up to three letters keep
    the ends of words around them as `\b`. `rest` is the one way of
    `pattern`, written as it stands there between two `|`, that holds no such string: the caller tries it by itself."""
    if _parser is None:
        return ()
    try:
        whole = _parser.parse(pattern.pattern, pattern.flags)
        if rest is None:
            found = _needed(whole)
        else:
            ways = whole[0][1][1] if len(whole) == 1 and whole[0][0].name == "BRANCH" else ()
            each = [(_needed(way), repr(way)) for way in ways]
            alone = [shown for words, shown in each if words is None]
            found = frozenset().union(*(words for words, _ in each if words)) if alone == [repr(_parser.parse(rest.pattern, rest.flags))] and rest.flags == pattern.flags else None
    except (AttributeError, IndexError, TypeError, ValueError, re.error):  # another release reads an expression in another form
        return ()
    kept = {word.strip(_EDGE).replace(_EDGE, "") if _length(word) > _FEW or _EDGE in word.strip(_EDGE) else word for word in found or ()}
    return tuple(sorted(word for word in kept if not any(other != word and other in word for other in kept)))


class Words:
    """The strings one of which a text holds: those that stand anywhere, and those of a few letters that have to end where a word ends."""

    __slots__ = ("anywhere", "alone")

    def __init__(self, words: Iterable[str]) -> None:
        held = [(word.strip(_EDGE), word) for word in words]
        self.anywhere = tuple(bare for bare, word in held if bare == word)
        self.alone = tuple((bare, re.compile(word.replace(bare, re.escape(bare)).replace(_EDGE, r"\b"))) for bare, word in held if bare != word)

    def __bool__(self) -> bool:
        return bool(self.anywhere or self.alone)

    def within(self, low: str) -> bool:
        """`low` is the text in small letters."""
        return any(map(low.__contains__, self.anywhere)) or any(bare in low and alone.search(low) is not None for bare, alone in self.alone)


def odd_places(text: str) -> Iterator[int]:
    """Where a letter stands that is no ASCII letter and is one where the case does not count: a text that holds one is asked in full."""
    return (found.start() for found in _ODD.finditer(text))


def may_match(pattern: re.Pattern[str], rest: re.Pattern[str] | None = None) -> Callable[[str], bool]:
    """A test that is False only for a text in which `pattern` has no match."""
    @functools.cache
    def words() -> Words:
        return Words(words_of(pattern, rest))

    def may(text: str) -> bool:
        held = words()
        return not held or held.within(text.lower()) or rest is not None and rest.search(text) is not None or not text.isascii() and _ODD.search(text) is not None

    return may


def _ways_of(pattern: re.Pattern[str]) -> list[re.Pattern[str]]:
    """The ways of an expression `a|b|c`, each as an expression of its own; the whole expression when it is no such list, or when a way read by itself is
    not what it is in the whole (a group has another number there)."""
    source, cuts, depth, at = pattern.pattern, [-1], 0, 0
    while at < len(source):
        char = source[at]
        if char == "\\":
            at += 1
        elif char == "[":
            at += 1 + (source[at + 1:at + 2] == "^")  # a `]` that stands first is one of the characters
            while at + 1 < len(source) and (source[at + 1] != "]"):
                at += 2 if source[at + 1] == "\\" else 1
            at += 1
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and not depth:
            cuts.append(at)
        at += 1
    parts = [source[start + 1:end] for start, end in zip(cuts, [*cuts[1:], len(source)], strict=True)]
    try:
        *before, (last, held) = _parser.parse(source, pattern.flags)  # what every way begins with stands once, before the list
        ways = [repr([*before, *way]) for way in held[1]] if last.name == "BRANCH" and not pattern.groups else []
        if ways == [repr(list(_parser.parse(part, pattern.flags))) for part in parts]:
            return [re.compile(part, pattern.flags) for part in parts]
    except (AttributeError, IndexError, TypeError, ValueError, re.error):
        pass
    return [pattern]


class Sought:
    """An expression that is a list of ways, `a|b|c`. The list is not tried at every place of a text: each way is searched by itself, and only when the text
    holds a word of it."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.pattern = pattern

    @functools.cached_property
    def _ways(self) -> tuple[tuple[Words, re.Pattern[str]], ...]:
        return tuple((Words(words_of(way)), way) for way in _ways_of(self.pattern))

    @functools.cached_property
    def _every(self) -> Words:
        """The words of all ways that have some."""
        return Words(dict.fromkeys(word for _, way in self._ways for word in words_of(way)))

    def _open(self, text: str) -> list[re.Pattern[str]] | None:
        """The ways that can match in the text, or None when that is not to be said."""
        if not text.isascii() and _ODD.search(text) is not None:
            return None
        low = text.lower()
        some = self._every.within(low)
        return [way for words, way in self._ways if (some and words.within(low) if words else True)]

    def matches(self, text: str) -> bool:
        """What `pattern.search(text) is not None` says."""
        ways = self._open(text)
        return self.pattern.search(text) is not None if ways is None else any(way.search(text) is not None for way in ways)

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        """The places `pattern.finditer(text)` gives, each as a match of its own way."""
        ways = self._open(text)
        if ways is None or not self._holds_something:
            yield from self.pattern.finditer(text)
            return
        found = [way.search(text) for way in ways]
        while any(found):
            first = min((match for match in found if match is not None), key=lambda match: match.start())  # of two at one place the way that stands first
            yield first
            found = [match if match is None or match.start() >= first.end() else way.search(text, first.end()) for way, match in zip(ways, found, strict=True)]

    @functools.cached_property
    def _holds_something(self) -> bool:
        """No match is empty: where one ends and the next begins is then the same for one way and for all."""
        return _parser is not None and _parser.parse(self.pattern.pattern, self.pattern.flags).getwidth()[0] > 0


__all__ = ["Sought", "Words", "may_match", "odd_places", "words_of"]
