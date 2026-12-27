"""2.0.0: what working out the values of a scanned program may cost, for `program_values`.

A scanned file decides how much there is to work out, so everything that grows with it goes through one `Ledger`: `pay` is asked before
something is built or walked, and `stop` is the only way a bound ends anything. Lists of nodes come from `kids`, their texts from
`text`, lists of values from `take` and `row`, texts from `built`, bytes from `blob`: each of them pays first, builds then, and says
when it left something out. `missed` is set by every stop; the reader clears it before each call it looks at."""
from __future__ import annotations

import itertools
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

BUDGET = 3_000_000  # characters, and `UNIT` for each value, worked out in one text
UNIT = 8  # what one value, or one place in a list, costs
DEPTH = 55  # expressions, names and calls inside each other
CHOICES = 256  # values one expression can have
ELEMENTS = 20_000  # parts of one node, and elements of a list that is walked
TEXT = 200_000  # characters of one text
BITS = 256  # of a number
LIST = 100_000  # elements of a list that is put together

OPEN, CLOSE, SAFE = "\ue000", "\ue001", "\ue002"  # an unknown part begins, ends, and is a number or quoted for the shell
MARKS = re.compile(f"[{OPEN}{CLOSE}{SAFE}]")
CUT = "not followed"


@dataclass(frozen=True, slots=True)
class Val:
    """`v`: a text (with holes), bytes, a number, a tuple of values or a dictionary of them; None when it is not known, and then
    `name` is what the program calls it. `made` says how it came about."""
    v: Any = None
    made: frozenset[str] = frozenset()
    name: str = ""

    def plus(self, *made: str) -> Val:
        return Val(self.v, self.made | frozenset(made), self.name)


def hole(name: str, safe: bool = False) -> str:
    return f"{OPEN}{SAFE if safe else ''}{MARKS.sub('', name[:60])}{CLOSE}"


def union(vals: Iterable[Val]) -> frozenset[str]:
    """How several values came about."""
    found: set[str] = set()
    for val in vals:
        if val.made:
            found |= val.made
    return frozenset(found)


@dataclass
class Pool:
    """What all texts of one package may cost together, beside the reading of each: many small texts are no way around the budget of one."""
    left: int
    own: int = BUDGET // 2  # what the texts of a package may cost once more, for the files of the skill that their programs write (`own_files`)
    read: dict[Any, tuple[Any, int]] = field(default_factory=dict)  # by text, a program of the package that was read in full, and what that cost


def pool() -> Pool:
    return Pool(4 * BUDGET)


class Ledger:
    def __init__(self, size: int, meter: Any, path: str, shared: Pool | None = None) -> None:
        self.shared = shared if shared is not None else pool()
        self.free = 4 * size  # the text itself is read a few times
        self.start = self.left = min(BUDGET, self.shared.left) + self.free
        self.meter, self.path = meter, path
        self.missed = False

    def pay(self, cost: int) -> bool:
        """Whether the budget holds `cost` more; nothing is built or walked for what it does not hold."""
        if self.meter is not None:
            self.meter.tick(min(cost, 1_000_000), self.path)
        if cost > self.left:
            self.missed = True
            return False
        self.left -= cost
        return True

    def settle(self) -> None:
        """Takes what was used out of the pool."""
        self.shared.left -= max(0, self.start - self.left - self.free)
        self.start, self.free = self.left, 0

    def stop(self, made: frozenset[str] = frozenset(), name: str = "", v: Any = None) -> Val:
        """The value of what a bound kept from being worked out."""
        self.missed = True
        return Val(v, made | {CUT}, name)

    def take(self, given: Iterable[Any], most: int, cost: int = UNIT) -> list[Any]:
        """The elements of anything, each paid for before it is asked for; `most` of them, and then `missed` is set for the rest."""
        found: list[Any] = []
        elements = iter(given)
        while len(found) < most:
            if not self.pay(cost):
                return found
            one = next(elements, elements)
            if one is elements:
                return found
            found.append(one)
        if next(elements, elements) is not elements:
            self.missed = True
        return found

    def row(self, vals: Iterable[Val], made: frozenset[str] | None = None, name: str = "") -> Val:
        """A list of values as one value; `made` is that of its elements when it is not given."""
        before, self.missed = self.missed, False
        found = tuple(self.take(vals, LIST))
        cut, self.missed = self.missed, self.missed or before
        made = union(found) if made is None else made
        return self.stop(made, name) if cut else Val(found, made, name)

    def kids(self, node: Any, *, every: bool = False) -> list[Any]:
        """The named children of a node, with `every` the others too."""
        count = node.child_count if every else node.named_child_count
        if not self.pay(1 + count):
            return []
        found = node.children if every else node.named_children
        if count > ELEMENTS:
            self.missed = True
            return found[:ELEMENTS]
        return found

    def under(self, node: Any) -> list[Any]:
        """Every child of a node, for the one walk over the whole tree. A copy of the node is asked: a node keeps the children it gives, and a whole tree
        of them would stay as long as its root."""
        count = node.child_count
        return node.walk().node.children if self.pay(1 + count) and count else []

    def text(self, node: Any) -> str:
        """The text of a node; of one longer than a value may be, nothing."""
        size = node.end_byte - node.start_byte
        if size > 4 * TEXT:
            self.missed = True
            return ""
        return (node.text or b"").decode("utf-8", "replace") if self.pay(1 + size) else ""

    def built(self, pieces: Iterable[str], made: frozenset[str], name: str = "") -> Val:
        """The pieces as one text, which ends where it would pass `TEXT` or the budget."""
        kept: list[str] = []
        size = 0
        for piece in pieces:
            room = TEXT - size
            if len(piece) > room or not self.pay(len(piece) + 1):
                part = piece[:room] if len(piece) > room and self.pay(room + 1) else ""
                if part.count(OPEN) > part.count(CLOSE):
                    part = part[:part.rindex(OPEN)]
                return self.stop(made, name, "".join([*kept, part, hole("rest")]))
            kept.append(piece)
            size += len(piece)
        return Val("".join(kept), made, name)

    def blob(self, parts: Iterable[bytes], made: frozenset[str], name: str = "") -> Val:
        kept: list[bytes] = []
        size = 0
        for part in parts:
            size += len(part)
            if size > 4 * TEXT or not self.pay(len(part) + 1):
                return self.stop(made, name)
            kept.append(part)
        return Val(b"".join(kept), made, name)

    def fitting(self, val: Val) -> Val:
        """A value no longer than a value may be."""
        held = val.v
        if isinstance(held, str) and len(held) > TEXT:
            return self.built([held], val.made, val.name)
        if isinstance(held, bytes) and len(held) > 4 * TEXT or isinstance(held, tuple) and len(held) > LIST or isinstance(held, int) and held.bit_length() > BITS:
            return self.stop(val.made, val.name)
        return val

    def several(self, vals: Iterable[Val]) -> list[Val]:
        """The different ones of the values an expression can have, `CHOICES` at most."""
        found: dict[Any, Val] = {}
        for val in vals:
            if not self.pay(UNIT):
                return [*found.values(), self.stop()]
            held = val.v
            key = (held if held is None or isinstance(held, (str, bytes, int, float)) else id(held), type(held), val.made, val.name if held is None else "")
            found.setdefault(key, val)
            if len(found) > CHOICES:
                return [*itertools.islice(found.values(), CHOICES - 1), self.stop()]
        return list(found.values())


def between(parts: Iterable[Any], what: Any) -> Iterator[Any]:
    """The parts with `what` between each two."""
    for at, part in enumerate(parts):
        if at:
            yield what
        yield part
