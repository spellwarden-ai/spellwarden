"""2.0.0: what a workflow writes into a program before anything runs it: the texts that an expression `${{ ... }}` can give.

`${{ x && 'a' || 'b' }}` gives one of two texts, `format('{0} {1}', 'a', secrets.B)` one text around a value that is only known when it runs. Such a value
stands in the result as a place of its own (`${{ secrets.B }}`), so that the caller says what it is in the language of the program. What is not worked out
to its end is said (`Readings.whole`), and its texts then stand there one after the other."""
from __future__ import annotations

import functools
import itertools
import json
import math
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan.package import Package

PLACE = r"\$\{\{((?:[^{}\n']|'(?:[^'\n]|'')*+')*+)\}\}"  # in the texts of a place a brace may stand
_PIECE = re.compile(r"\s*+(?:(?P<text>'(?:[^'\n]|'')*+')|(?P<name>[A-Za-z_][\w-]*+)|(?P<member>\.\s?[A-Za-z_][\w-]*+)|(?P<other>&&|\|\||[=!<>]=|\.\s?\*|[-+]?[\d.][\w.+-]*+|\S))")
_PLACE_IN_FORMAT = re.compile(r"\{\{|\}\}|\{(\d{1,3})\}")
_VALUES = 8  # of one part of an expression
_READINGS = 16  # of one program
_PIECES = 2_000  # of one place
_DEEP = 24
_LONGEST = 20_000  # letters of one text that an expression makes
_ALL_READINGS = 400_000  # letters of the readings of one program together


# what these give says something about what they are given and holds none of it
_CARRY_NOTHING = frozenset({"contains", "startswith", "endswith", "hashfiles", "always", "success", "failure", "cancelled"})
_BETWEEN = re.compile(r"[\s,;:|/+-]{0,4}")  # an ordinary separator of a list that is only known when it runs


class _TooMuch(Exception):
    """More than is worked out, or something that this reader does not know: the texts then stand there as they are written."""


class _Later(str):
    """A part that is only known when it runs, as a place of its own."""


@dataclass(frozen=True)
class _Json:
    """A list, an object, a number or a truth value that `fromJSON` gives, as JSON."""
    text: str

    def held(self) -> Any:
        return json.loads(self.text)


_Value = str | _Json


def _value(held: Any) -> _Value:
    return held if isinstance(held, str) else "" if held is None else _Json(json.dumps(held, ensure_ascii=False))


def _text(value: _Value) -> str:
    """The value as it is written into a program."""
    if isinstance(value, _Json):
        if value.text[:1] in "[{":
            raise _TooMuch
        return value.text
    return value


@dataclass
class Room:
    """The letters that the expressions of one file may still make, within those of the whole package."""
    left: int = 300_000
    of: Room | None = None

    def take(self, letters: int) -> None:
        if self.of is not None:
            self.of.take(letters)
        self.left -= letters
        if self.left < 0:
            raise _TooMuch


@dataclass
class Readings:
    texts: list[str] = field(default_factory=list)
    whole: bool = True


class _Reader:
    def __init__(self, place: str, room: Room) -> None:
        self.place, self.room, self.at = place, room, 0
        self.pieces = list(itertools.islice(_PIECE.finditer(place), _PIECES + 1))
        if len(self.pieces) > _PIECES:
            raise _TooMuch

    def next_is(self, *what: str) -> bool:
        return self.at < len(self.pieces) and self.pieces[self.at]["other"] in what

    def later(self, first: int) -> list[_Value]:
        part = self.place[self.pieces[first].start():self.pieces[self.at - 1].end()].strip()
        self.room.take(len(part))
        return [_Later(f"${{{{ {part} }}}}")]

    def one_of(self, values: list[_Value]) -> list[_Value]:
        values = list(dict.fromkeys(values))
        if len(values) > _VALUES:
            raise _TooMuch
        return values

    def together(self, given: Sequence[list[_Value]]) -> Iterator[tuple[_Value, ...]]:
        """Each choice of one value from each of them."""
        if math.prod(map(len, given)) > _VALUES:
            raise _TooMuch
        return itertools.product(*given)

    def either(self, deep: int = 0) -> list[_Value]:
        """`a || b`: one of them, an empty text only where it is the last."""
        if deep > _DEEP:
            raise _TooMuch
        values = self.both(deep)
        while self.next_is("||"):
            self.at += 1
            values = self.one_of([*(value for value in values if value != ""), *self.both(deep)])
        return values

    def both(self, deep: int) -> list[_Value]:
        """`a && b`: the last one where all before it hold, else nothing."""
        values = self.compared(deep)
        while self.next_is("&&"):
            self.at += 1
            values = self.one_of([*self.compared(deep), ""])
        return values

    def compared(self, deep: int) -> list[_Value]:
        first = self.at
        values = self.single(deep)
        while self.next_is("==", "!=", "<=", ">=", "<", ">"):
            self.at += 1
            self.single(deep)
            values = self.later(first)
        return values

    def single(self, deep: int) -> list[_Value]:
        first = self.at
        if first >= len(self.pieces):
            raise ValueError
        piece = self.pieces[first]
        self.at += 1
        if piece["text"] is not None:
            return [piece["text"][1:-1].replace("''", "'")]
        if piece["other"] == "!":
            while self.next_is("!"):
                self.at += 1
            self.single(deep)
            return self.later(first)
        if piece["other"] == "(":
            values = self.either(deep + 1)
            self.closing(")")
            return self.members(first, values, deep)
        if piece["name"] is None:
            if piece["other"] is None or re.fullmatch(r"[-+]?[\d.][\w.+-]*", piece["other"]) is None:
                raise ValueError
            return [piece["other"]]
        if self.next_is("("):
            self.at += 1
            given = list[list[_Value]]()
            while not self.next_is(")"):
                given.append(self.either(deep + 1))
                if not self.next_is(")"):
                    self.closing(",")
            self.at += 1
            return self.members(first, self.called(piece["name"].lower(), given), deep)
        return self.members(first, [_Later()], deep)

    def closing(self, sign: str) -> None:
        if not self.next_is(sign):
            raise ValueError
        self.at += 1

    def members(self, first: int, values: list[_Value], deep: int) -> list[_Value]:
        """What stands behind a name, a call or a bracket: `.a`, `['a']`, `[0]`, `.*`."""
        while self.at < len(self.pieces):
            piece = self.pieces[self.at]
            names: list[_Value] | None
            if self.next_is("["):
                self.at += 1
                names = None
                if self.next_is("*"):
                    self.at += 1
                else:
                    names = self.either(deep + 1)
                self.closing("]")
            elif piece["member"] is not None or (piece["other"] or "")[:1] == ".":
                self.at += 1
                names = [piece["member"][1:].strip()] if piece["member"] is not None else None
            else:
                break
            values = self.one_of([member for value in values for member in self.member(value, names)])
        # a value that is only known when it runs is the whole of what stands here, unless a call or a bracket gave others besides
        return self.one_of([self.later(first)[0] if isinstance(value, _Later) else value for value in values])

    def member(self, value: _Value, names: list[_Value] | None) -> list[_Value]:
        if isinstance(value, _Later):
            return [value]
        if not isinstance(value, _Json) or value.text[:1] not in "[{":
            raise _TooMuch
        self.room.take(len(value.text))
        held = value.held()
        if names is None:
            return [_value(list(held.values()) if isinstance(held, dict) else held)]
        if any(isinstance(name, _Later) for name in names):  # any of them
            return self.one_of([_value(each) for each in (held.values() if isinstance(held, dict) else held)])
        found = list[_Value]()
        for name in map(_text, names):
            if isinstance(held, dict):
                found.append(_value(next((each for key, each in held.items() if key.lower() == name.lower()), None)))
            elif name.isdecimal() and len(name) < 9:
                found.append(_value(held[int(name)] if int(name) < len(held) else None))
            else:  # a name behind `.*` is taken of each
                raise _TooMuch
        return found

    def called(self, name: str, given: list[list[_Value]]) -> list[_Value]:
        known = [value for values in given for value in values if not isinstance(value, _Later)]
        if name in _CARRY_NOTHING or not known:
            return [_Later()]
        if name == "format":
            return self.one_of([self.filled(_text(each[0]), [_text(value) for value in each[1:]]) for each in self.together(given)])
        if name == "case":
            return self.one_of([value for values in (*given[1:-1:2], given[-1]) for value in values])
        if name == "join" and len(given) in (1, 2):
            return self.one_of([self.joined(*each) for each in self.together(given)])
        if name in ("fromjson", "tojson") and len(given) == 1:
            return self.one_of([value if isinstance(value, _Later) else self.turned(name, value) for value in given[0]])
        raise _TooMuch

    def turned(self, name: str, value: _Value) -> _Value:
        self.room.take(2 * len(value.text if isinstance(value, _Json) else value))
        if name == "tojson":
            return value.text if isinstance(value, _Json) else json.dumps(value, ensure_ascii=False)
        if "${{" in _text(value):
            raise _TooMuch
        return _value(json.loads(_text(value)))

    def joined(self, listed: _Value, between: _Value = ",") -> _Value:
        if isinstance(listed, _Later):
            if isinstance(between, _Later) or _BETWEEN.fullmatch(_text(between)) is None:
                raise _TooMuch
            return listed
        if not isinstance(listed, _Json) or listed.text[:1] != "[":
            return _text(listed)
        self.room.take(len(listed.text))
        parts = [_text(_value(each)) for each in listed.held()]
        long = sum(map(len, parts)) + len(_text(between)) * len(parts)
        if long > _LONGEST:
            raise _TooMuch
        self.room.take(long)
        return _text(between).join(parts)

    def filled(self, pattern: str, given: list[str]) -> str:
        long = len(pattern) + sum(len(given[int(found[1])]) for found in _PLACE_IN_FORMAT.finditer(pattern) if found[1] is not None and int(found[1]) < len(given))
        if long > _LONGEST:
            raise _TooMuch
        self.room.take(long)
        return _PLACE_IN_FORMAT.sub(lambda found: found[0][0] if found[1] is None else given[int(found[1])] if int(found[1]) < len(given) else found[0], pattern)


_TEXT = re.compile(r"'((?:[^'\n]|'')*+)'")


def values(place: str, room: Room) -> tuple[list[str], bool]:
    """The texts that the place can give, and whether they are all."""
    if "'" not in place:
        return [f"${{{{{place}}}}}"], True  # nothing in it is written out
    try:
        reader = _Reader(place, room)
        found = [_text(value) for value in reader.either()]
        if reader.at == len(reader.pieces):
            return found, True
    except (_TooMuch, ValueError, RecursionError):  # a text that is no JSON is a ValueError
        pass
    return [" ".join(text.replace("''", "'") for text in _TEXT.findall(place)), f"${{{{{place}}}}}"], False


def room(package: Package, path: str) -> Room:
    held: dict[str, Room] = package.shared.setdefault("put_in_rooms", {"": Room(3_000_000)})
    return held.setdefault(path, Room(of=held[""]))


def cut(package: Package, path: str, line: int) -> None:
    """Says once for each file that its expressions are not worked out to the end."""
    told: set[str] = package.shared.setdefault("put_in_cut", set())
    if path not in told:
        told.add(path)
        package.shared.setdefault("slot_commands_cut", []).append((path, line))  # told by `command_texts.not_followed`


def readings(text: str, pattern: re.Pattern[str], put: Callable[[re.Match[str]], str], room: Room) -> Readings:
    """The program as it can come out: `put` says what stands for a place that is only known when it runs. The last group of `pattern` is what a place
    holds, a group before it the quotation mark around it. The same place gives the same text wherever it stands."""
    if "${{" not in text:
        return Readings([text])
    of: dict[str, list[str]] = {}
    whole = True
    for found in pattern.finditer(text):
        place = found[pattern.groups]
        if place not in of:
            of[place], all_of_them = values(place, room)
            whole = whole and all_of_them
    many = functools.reduce(lambda held, given: min(held * len(given), _READINGS + 1), of.values(), 1)
    longest = len(text) + sum(max(map(len, of[found[pattern.groups]])) for found in pattern.finditer(text))
    most = max(1, min(_READINGS, _ALL_READINGS // max(1, longest)))
    if many <= most:
        chosen = [dict(zip(of, each, strict=True)) for each in itertools.product(*of.values())]
    else:
        whole = False
        chosen = [{place: given[number % len(given)] for place, given in of.items()} for number in range(min(most, max(map(len, of.values()))))]

    def with_(choice: dict[str, str]) -> str:
        def one(found: re.Match[str]) -> str:
            around = found[1] if pattern.groups > 1 else ""
            return pattern.sub(put, f"{around}{choice[found[pattern.groups]]}{around}")
        return pattern.sub(one, text)
    return Readings(list(dict.fromkeys(with_(choice) for choice in chosen)), whole)
