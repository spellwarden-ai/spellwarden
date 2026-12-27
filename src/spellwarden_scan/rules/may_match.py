"""Whether an expression can match a text at all, asked of the text as a whole: a long list of words is searched many times faster by looking
for each word than by trying the expression at every place. The words come from the expression itself, so the answer `False` is certain."""
from __future__ import annotations

import functools
import itertools
import re
from collections.abc import Callable, Iterable
from typing import Any

_parser: Any = getattr(re, "_parser", None)  # how the standard library reads an expression; without it every answer is `True`
_MOST = 64  # strings kept for one stretch of an expression
_SHORT = 200  # a text up to this length is as quickly searched by the expression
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


def may_match(pattern: re.Pattern[str], rest: re.Pattern[str] | None = None) -> Callable[[str], bool]:
    """A test that is False only for a text in which `pattern` has no match."""
    @functools.cache
    def words() -> tuple[tuple[str, re.Pattern[str] | None], ...]:
        return tuple((bare, re.compile(word.replace(bare, re.escape(bare)).replace(_EDGE, r"\b")) if bare != word else None) for word in words_of(pattern, rest) for bare in (word.strip(_EDGE),))

    def may(text: str) -> bool:
        if len(text) <= _SHORT or not words():
            return True
        low = text.lower()
        return any(word in low and (alone is None or alone.search(low) is not None) for word, alone in words()) or rest is not None and rest.search(text) is not None or not text.isascii() and _ODD.search(text) is not None

    return may


__all__ = ["may_match", "words_of"]
