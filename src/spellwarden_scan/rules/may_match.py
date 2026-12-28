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
_OWN_FLAGS = re.compile(r"SUBPATTERN, \(\w+, 0, 0, ")  # a group that reads its letters as the expression around it does


def _strings(name: str, value: Any) -> frozenset[str] | None:
    """Every text that one part of an expression can stand for, or None when it is not a short list."""
    if name == "LITERAL":
        char = chr(value)
        return frozenset({char.lower()}) if value < 128 or char.lower() == char == char.upper() else None
    if name in _AROUND:
        return frozenset({_EDGE if name == "AT" and value.name == "AT_BOUNDARY" else ""})
    if name == "IN":
        chars = [_strings(kind.name, held) for kind, held in value]
        return None if len(chars) > 8 or any(kind.name != "LITERAL" for kind, _ in value) or None in chars else frozenset().union(*chars)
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
    return next(iter(_stretches(parts)), None)


def _stretches(parts: Iterable[Any]) -> list[frozenset[str]]:
    """The stretches of an expression that are known, each as such strings: a match holds one of every stretch. The best one stands first."""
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
    known = [way for way in ways if min(map(_length, way), default=0) > 1]
    return sorted(known, key=lambda way: (-min(map(_length, way)), len(way)))


def _length(word: str) -> int:
    return len(word) - word.count(_EDGE)


def words_of(pattern: re.Pattern[str]) -> tuple[str, ...]:
    """The strings of which a text holds one, in small letters, wherever `pattern` matches; none when that cannot be said. Those of up to three letters keep
    the ends of words around them as `\b`."""
    return next(iter(_all_words_of(pattern)), ())


def _all_words_of(pattern: re.Pattern[str]) -> list[tuple[str, ...]]:
    """`words_of` for each stretch of the expression that is known: a text in which it matches holds a word of every one."""
    if _parser is None:
        return []
    try:
        found = _stretches(_parser.parse(pattern.pattern, pattern.flags))
    except (AttributeError, IndexError, TypeError, ValueError, re.error):  # another release reads an expression in another form
        return []
    return [_bare(stretch) for stretch in found]


def _bare(found: frozenset[str]) -> tuple[str, ...]:
    return _shortest({word.strip(_EDGE).replace(_EDGE, "") if _length(word) > _FEW or _EDGE in word.strip(_EDGE) else word for word in found})


def _shortest(words: Iterable[str]) -> tuple[str, ...]:
    """The words without those that hold another one."""
    kept = set(words)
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
        if any(map(low.__contains__, self.anywhere)):
            return True
        for bare, alone in self.alone:
            if bare in low and alone.search(low) is not None:
                return True
        return False


def _odd(text: str) -> bool:
    """`text` holds a letter of `_ODD`. Three searches for one character take a fraction of the time of one for any of three."""
    return not text.isascii() and ("\u0131" in text or "\u0130" in text or "\u017f" in text)


class _Every(Words):
    """The words of the best stretch of an expression, and those of its other stretches: a text holds one of each."""

    __slots__ = ("others",)

    def __init__(self, first: Iterable[str], *others: Iterable[str]) -> None:
        super().__init__(first)
        self.others = tuple(map(Words, others))

    def within(self, low: str) -> bool:
        return super().within(low) and all(other.within(low) for other in self.others)


def odd_places(text: str) -> Iterator[int]:
    """Where a letter stands that is no ASCII letter and is one where the case does not count: a text that holds one is asked in full."""
    return (found.start() for found in _ODD.finditer(text)) if _odd(text) else iter(())


def may_match(pattern: re.Pattern[str]) -> Callable[[str], bool]:
    """A test that is False only for a text in which `pattern` has no match."""
    @functools.cache
    def words() -> Words:
        return Words(words_of(pattern))

    def may(text: str) -> bool:
        held = words()
        return not held or held.within(text.lower()) or _odd(text)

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


def _plain(pattern: re.Pattern[str]) -> tuple[str, ...]:
    """The words an expression consists of when it says nothing else, not where they have to stand: a text that holds one has a match. None for any other."""
    if not pattern.flags & re.IGNORECASE:
        return ()
    try:
        parsed = _parser.parse(pattern.pattern, pattern.flags)
        held = _joined(parsed)
    except (AttributeError, IndexError, TypeError, ValueError, re.error):
        return ()
    shown = repr(parsed)
    whole = "(AT, " not in shown and "ASSERT" not in shown and len(_OWN_FLAGS.findall(shown)) == shown.count("SUBPATTERN")
    return _shortest(held) if held is not None and whole and all(held) and "".join(held).isascii() else ()


class Sought:
    """An expression that is a list of ways, `a|b|c`. The list is not tried at every place of a text: each way is searched by itself, and only when the text
    holds a word of it. Stands in the place of the expression."""

    def __init__(self, expression: re.Pattern[str]) -> None:
        self.expression = expression
        self.pattern, self.flags, self.groups = expression.pattern, expression.flags, expression.groups
        self.match, self.fullmatch, self.sub, self.split = expression.match, expression.fullmatch, expression.sub, expression.split

    @functools.cached_property
    def _ways(self) -> tuple[tuple[Words | None, re.Pattern[str]], ...]:
        return tuple((_Every(*held) if (held := _all_words_of(way)) else None, way) for way in _ways_of(self.expression))

    @staticmethod
    def _together(ways: Iterable[Words | None]) -> Words:
        """The words of several ways as those of one."""
        whole = Words(())
        whole.anywhere = tuple(dict.fromkeys(word for held in ways if held is not None for word in held.anywhere))
        whole.alone = tuple({alone.pattern: (bare, alone) for held in ways if held is not None for bare, alone in held.alone}.values())
        return whole

    @functools.cached_property
    def _one(self) -> bool:
        """The expression is no list, or a list whose matches cannot be put together from those of its ways: where a match is empty, the next begins elsewhere."""
        return len(self._ways) == 1 or _parser.parse(self.expression.pattern, self.expression.flags).getwidth()[0] == 0

    @functools.cached_property
    def _every(self) -> Words:
        """The words of all ways that have some."""
        if len(self._ways) == 1 and self._ways[0][0] is not None:
            return self._ways[0][0]
        return self._together([held for held, _way in self._ways])

    @functools.cached_property
    def _loose(self) -> tuple[re.Pattern[str], ...]:
        """The ways of which no word is known."""
        return tuple(way for held, way in self._ways if held is None)

    @functools.cached_property
    def _test(self) -> tuple[tuple[str, ...], Words, tuple[tuple[Words, re.Pattern[str]], ...]]:
        """The words that are a match by themselves; the words of the other ways, and these ways."""
        plain = [(_plain(way), held, way) for held, way in self._ways if held is not None]
        rest = tuple((held, way) for sure, held, way in plain if not sure)
        return _shortest(word for sure, _held, _way in plain for word in sure), self._together([held for held, _way in rest]), rest

    def matches(self, text: str) -> bool:
        """What `expression.search(text) is not None` says."""
        if _odd(text):
            return self.expression.search(text) is not None
        low = text.lower()
        sure, every, rest = self._test
        if any(map(low.__contains__, sure)):
            return True
        if every.within(low):
            for held, way in rest:
                if held.within(low) and way.search(text) is not None:
                    return True
        return any(way.search(text) is not None for way in self._loose)

    def may(self, text: str) -> bool:
        """Whether `text` holds what a match needs; asked by a caller that searches with bounds, where `search` does not ask it."""
        return bool(self._loose) or self._every.within(text.lower()) or _odd(text)

    def search(self, text: str, *bounds: int) -> re.Match[str] | None:
        return self.expression.search(text, *bounds) if bounds or self.may(text) else None

    def finditer(self, text: str, *bounds: int) -> Iterator[re.Match[str]]:
        """The places `expression.finditer(text)` gives; of a list each is a match of its own way."""
        if bounds:
            return self.expression.finditer(text, *bounds)
        if not self.may(text):
            return iter(())
        if self._one or _odd(text):
            return self.expression.finditer(text)
        return self._merged(text)

    def _merged(self, text: str) -> Iterator[re.Match[str]]:
        low = text.lower()
        ways = [way for held, way in self._ways if held is None or held.within(low)]
        found = [way.search(text) for way in ways]
        while any(found):
            first = min((match for match in found if match is not None), key=lambda match: match.start())  # of two at one place the way that stands first
            yield first
            found = [match if match is None or match.start() >= first.end() else way.search(text, first.end()) for way, match in zip(ways, found, strict=True)]


__all__ = ["Sought", "Words", "may_match", "odd_places", "words_of"]
