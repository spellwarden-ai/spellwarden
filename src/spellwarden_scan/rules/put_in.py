"""2.0.0: what a workflow writes into a program before anything runs it: the texts that an expression `${{ ... }}` can give.

`${{ x && 'a' || 'b' }}` gives one of two texts, `format('{0} {1}', 'a', secrets.B)` one text around a value that is only known when it runs. Such a value
stands in the result as a place of its own (`${{ secrets.B }}`), so that the caller says what it is in the language of the program. What is not worked out
to its end is said (`Readings.whole`), and its texts then stand there one after the other."""
from __future__ import annotations

import functools
import itertools
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from spellwarden_scan.package import Package

PLACE = r"\$\{\{((?:[^{}\n']|'(?:[^'\n]|'')*+')*+)\}\}"  # in the texts of a place a brace may stand
_PIECE = re.compile(r"\s*+(?:(?P<text>'(?:[^'\n]|'')*+')|(?P<name>[A-Za-z_][\w-]*+)|(?P<other>&&|\|\||[=!<>]=|[-\w.]+|\S))")
_PLACE_IN_FORMAT = re.compile(r"\{\{|\}\}|\{(\d{1,3})\}")
_VALUES = 8  # of one part of an expression
_READINGS = 16  # of one program
_PIECES = 2_000  # of one place
_DEEP = 24
_LONGEST = 20_000  # letters of one text that an expression makes
_ALL_READINGS = 400_000  # letters of the readings of one program together


class _TooMuch(Exception):
    pass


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

    def kept(self, first: int) -> list[str]:
        """A part that is only known when it runs."""
        part = self.place[self.pieces[first].start():self.pieces[self.at - 1].end()].strip()
        self.room.take(len(part))
        return [f"${{{{ {part} }}}}"]

    def one_of(self, values: list[str]) -> list[str]:
        values = list(dict.fromkeys(values))
        if len(values) > _VALUES:
            raise _TooMuch
        return values

    def either(self, deep: int = 0) -> list[str]:
        """`a || b`: one of them."""
        if deep > _DEEP:
            raise _TooMuch
        values = self.both(deep)
        while self.next_is("||"):
            self.at += 1
            values = self.one_of([*values, *self.both(deep)])
        return values

    def both(self, deep: int) -> list[str]:
        """`a && b`: the last one, where all before it hold."""
        values = self.compared(deep)
        while self.next_is("&&"):
            self.at += 1
            values = self.compared(deep)
        return values

    def compared(self, deep: int) -> list[str]:
        first = self.at
        values = self.single(deep)
        while self.next_is("==", "!=", "<=", ">=", "<", ">"):
            self.at += 1
            self.single(deep)
            values = self.kept(first)
        return values

    def single(self, deep: int) -> list[str]:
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
            return self.kept(first)
        if piece["other"] == "(":
            values = self.either(deep + 1)
            self.closing(")")
            return self.further(first, values, deep)
        if piece["name"] is None:
            if re.fullmatch(r"[-\w.]+", piece["other"]) is None:
                raise ValueError
            return [piece["other"]]
        if self.next_is("("):
            self.at += 1
            given = list[list[str]]()
            while not self.next_is(")"):
                given.append(self.either(deep + 1))
                if not self.next_is(")"):
                    self.closing(",")
            self.at += 1
            return self.further(first, self.called(piece["name"].lower(), given, first), deep)
        return self.further(first, None, deep)

    def closing(self, sign: str) -> None:
        if not self.next_is(sign):
            raise ValueError
        self.at += 1

    def further(self, first: int, values: list[str] | None, deep: int) -> list[str]:
        """What stands behind a name, a call or a bracket: `.a`, `['a']`, `[0]`. A member of a list that is written out is one of its values."""
        while self.at < len(self.pieces):
            piece = self.pieces[self.at]
            if self.next_is("["):
                self.at += 1
                if self.next_is("*"):
                    self.at += 1
                else:
                    self.either(deep + 1)
                self.closing("]")
            elif piece["other"] is not None and piece["other"].startswith("."):
                self.at += 1
                if piece["other"] == "." and self.at < len(self.pieces) and (self.pieces[self.at]["name"] is not None or self.next_is("*")):
                    self.at += 1
            else:
                break
        return self.kept(first) if values is None else values

    def called(self, name: str, given: list[list[str]], first: int) -> list[str]:
        if name == "format" and given:
            made = list[str]()
            for each in itertools.islice(itertools.product(*given), _VALUES + 1):
                made.append(self.filled(each[0], each[1:]))
            return self.one_of(made)
        if name == "case" and given:
            return self.one_of([value for values in (*given[1:-1:2], given[-1]) for value in values])
        if name == "fromjson" and len(given) == 1 and not any("${{" in value for value in given[0]):
            return self.one_of([text for value in given[0] for text in _texts_of(value)])
        if name == "join" and given:
            between = given[1][0] if len(given) > 1 else ","
            listed = given[0]
            if not any("${{" in value for value in listed):
                self.room.take(sum(map(len, listed)) + len(between) * len(listed))
                return self.one_of([*listed, between.join(listed)])
        return self.kept(first)

    def filled(self, pattern: str, given: tuple[str, ...]) -> str:
        long = len(pattern) + sum(len(given[int(found[1])]) for found in _PLACE_IN_FORMAT.finditer(pattern) if found[1] is not None and int(found[1]) < len(given))
        if long > _LONGEST:
            raise _TooMuch
        self.room.take(long)
        return _PLACE_IN_FORMAT.sub(lambda found: found[0][0] if found[1] is None else given[int(found[1])] if int(found[1]) < len(given) else found[0], pattern)


def _texts_of(value: str) -> list[str]:
    try:
        held = json.loads(value)
    except (ValueError, RecursionError):
        return [value]
    if isinstance(held, dict):
        held = list(held.values())
    return [each if isinstance(each, str) else json.dumps(each) for each in held] if isinstance(held, list) and held else [held if isinstance(held, str) else value]


_TEXT = re.compile(r"'((?:[^'\n]|'')*+)'")


def values(place: str, room: Room) -> tuple[list[str], bool]:
    """The texts that the place can give, and whether they are all."""
    if "'" not in place:
        return [f"${{{{{place}}}}}"], True  # nothing in it is written out
    try:
        reader = _Reader(place, room)
        found = reader.either()
        if reader.at == len(reader.pieces):
            return found, True
    except (_TooMuch, ValueError):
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
