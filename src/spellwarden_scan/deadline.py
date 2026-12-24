"""Engine 1.24.0 (speed and deadline spec 7): the time limit of a scan. `Deadline` is an absolute reading of a monotonic clock
that the caller builds once and shares across every package of a scan; `TimeLimit` is what `scan_skill_package(...,
deadline=...)` raises when the clock reaches it, with no partial result: content the scan leaves unread never looks like a pass.
`evaluate_probe(..., deadline=...)` keeps the same rule in another way, because there a remote server decides the size: it catches
`TimeLimit`, keeps what it found and returns a marker, `McpScanResult.not_judged`, that names what was not judged. `StopCheck` and
`Clocked` are how it looks at the clock.
`Meter` and `Lines` are the engine's own way of looking at the clock: `Lines` is a tuple of lines that counts the characters it
hands out and reads the clock once for every `CHECK_STEP` of them, so a rule that loops over lines meets the deadline without a
line of its own. The clock is a function the caller can replace; the default is `time.monotonic`. The engine never sleeps."""
from __future__ import annotations

import bisect
import itertools
import math
import operator
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

CHECK_STEP = 64 * 1024  # characters of line text between two clock reads
STAGES = ("before", "reading", "normalising", "judging", "syntax_trees")


@dataclass(frozen=True)
class Deadline:
    """`at` is an absolute reading of `clock`. Immutable and hashable, so one value serves every package of a scan and every
    thread. `Deadline.after(seconds)` is the usual way to make one."""

    at: float
    clock: Callable[[], float] = time.monotonic

    @classmethod
    def after(cls, seconds: float, clock: Callable[[], float] = time.monotonic) -> Deadline:
        """The deadline `seconds` from now by `clock`. Zero or less is a deadline that has already passed, infinity never
        expires; `nan` is a `ValueError`."""
        if math.isnan(seconds):
            raise ValueError("seconds must be a number, not nan")
        return cls(clock() + seconds, clock)

    def expired(self) -> bool:
        return self.clock() >= self.at


class TimeLimit(Exception):
    """The scan's time limit was reached before the package was judged. `scan_skill_package` raises it and returns nothing for
    that package: the findings gathered so far are dropped with it. `evaluate_probe` catches it, keeps the findings gathered so
    far and returns a marker, `McpScanResult.not_judged`, because there a remote server decides the size.
    `path` is the file being read when the limit was reached, None when it was reached
    between files, views or rules; `stage` is `before` (the deadline had passed when the call began), `reading` (building the
    package), `normalising` (building the normalised views), `judging` (the rules) or, since 1.34.0,
    `syntax_trees` (parsing a script and walking its tree inside a rule)."""

    def __init__(self, path: str | None, stage: str) -> None:
        if stage not in STAGES:
            raise ValueError(f"stage must be one of {', '.join(STAGES)}, not {stage!r}")
        if stage == "before":
            where = "before the package was read"
        else:
            where = f"while {stage} {'the package' if path is None else path}"
        super().__init__(f"the time limit was reached {where}")
        self.path = path
        self.stage = stage


class Meter:
    """One per call of `scan_skill_package` that has a deadline. `tick(weight)` adds the characters a rule is about to read and
    reads the clock when `step` of them have been counted since the last read; `check()` reads it at once. Both raise `TimeLimit`
    when the deadline has passed, with the `stage` the scan is in. `step` is `CHECK_STEP` read when the meter is made."""

    def __init__(self, deadline: Deadline, step: int | None = None) -> None:
        self.deadline = deadline
        self.step = CHECK_STEP if step is None else step
        self.stage = "before"
        self.pending = 0

    def check(self, path: str | None = None) -> None:
        self.pending = 0
        if self.deadline.expired():
            raise TimeLimit(path, self.stage)

    def tick(self, weight: int, path: str | None = None) -> None:
        self.pending += weight
        if self.pending >= self.step:
            self.check(path)


CUT_BLOCK = 8192  # lines whose running totals `_cuts` holds at once, so that a file of millions of lines costs a bounded list


def _cuts(lines: tuple[str, ...] | list[str], step: int) -> tuple[tuple[int, int, int], ...]:
    """The slices a `Lines` hands out, `(start, end, weight)`: a slice ends at the first line that brings its weight to `step` or
    more, and the last one holds the rest. A line weighs its characters and one more, its line end (engine 1.33.0, verification
    r5 D4: an empty line weighed nothing, so a unit of millions of them was one slice that never read the clock). The lengths
    are summed and searched in C a block of lines at a time; Python runs once for each slice, not once for each line. Most calls
    are for a few lines that never reach `step`: one sum answers those."""
    total = sum(map(len, lines)) + len(lines)  # each line weighs its characters and one more, its line end
    if total < step:
        return ((0, len(lines), total),) if lines else ()
    cuts: list[tuple[int, int, int]] = []
    start = held = 0  # held: the weight of the lines from `start` to the block's start
    for block_start in range(0, len(lines), CUT_BLOCK):
        running = list(map(operator.add, itertools.accumulate(map(len, lines[block_start:block_start + CUT_BLOCK])),
                           itertools.count(1)))
        base = position = 0  # the running total before `position`'s slice, and where the search goes on
        while True:
            at = bisect.bisect_left(running, base + step - held, position)
            if at == len(running):
                held += running[-1] - base
                break
            end = block_start + at + 1
            cuts.append((start, end, held + running[at] - base))
            start, held, base, position = end, 0, running[at], at + 1
    if start < len(lines):
        cuts.append((start, len(lines), held))
    return tuple(cuts)


class Lines(tuple):
    """A tuple of lines that ticks a `Meter` as it is iterated: once for each slice of about `meter.step` characters, never once
    for each line, and its lines are handed out by `itertools.chain`, in C. `len`, indexing, slicing (a plain tuple), `in`,
    equality and hashing behave as for a tuple and do not tick; whatever iterates it does: `for`, `join`, `tuple`, `list`,
    `enumerate`, `zip`, `sorted`. Make it from a plain tuple or list, never from another `Lines`."""

    def __new__(cls, lines: Iterable[str], meter: Meter, path: str | None) -> Lines:
        if not isinstance(lines, (tuple, list)):
            lines = tuple(lines)
        self = super().__new__(cls, lines)
        total = sum(map(len, lines)) + len(lines)
        # the common case, a few lines that never reach the step, needs no cut: one tick of all their weight, `cuts` is None
        small = 0 < len(lines) and total < meter.step
        self._state = (meter, path, total, None if small else _cuts(lines, meter.step))
        return self

    def _slices(self, cuts: tuple[tuple[int, int, int], ...]) -> Iterator[tuple[str, ...]]:
        meter, path = self._state[:2]
        for start, end, weight in cuts:
            meter.tick(weight, path)
            yield tuple.__getitem__(self, slice(start, end))

    def __iter__(self) -> Iterator[str]:
        meter, path, total, cuts = self._state
        if cuts is None:  # a few lines that never reach the step: one tick, then the lines as a tuple hands them out
            meter.tick(total, path)
            return tuple.__iter__(self)
        return itertools.chain.from_iterable(self._slices(cuts))


class StopCheck:
    """One per call of `evaluate_probe` that has a deadline. Calling it reads the clock once and raises `TimeLimit` when the
    deadline has passed. `stopped` then stays True and every later call raises again without reading the clock, so the caller can
    tell that the time ran out also when a rule kept the exception to itself."""

    def __init__(self, deadline: Deadline) -> None:
        self.stopped = False
        self._meter = Meter(deadline)
        self._meter.stage = "judging"

    def __call__(self) -> None:
        if self.stopped:
            raise TimeLimit(None, self._meter.stage)
        try:
            self._meter.check()
        except TimeLimit:
            self.stopped = True
            raise


class Clocked(tuple):
    """A tuple that calls `check` before each item it hands out, so a rule that loops over what a server listed meets the deadline
    without a line of its own. `len`, indexing, slicing (a plain tuple), `in`, equality and hashing behave as for a tuple and call
    nothing; whatever iterates it does: `for`, `tuple`, `list`, `map`, `enumerate`, `zip`, `*`, `reversed`. A copy is a plain
    tuple, so a rule may copy what it is given with `dataclasses.asdict`, `dataclasses.astuple` or `copy.deepcopy`."""

    def __new__(cls, items: Iterable, check: Callable[[], None] | None = None) -> tuple:
        if check is None:  # `dataclasses` makes the copy of a tuple from its type and its items
            return tuple(items)
        self = super().__new__(cls, items)
        self._check = check
        return self

    def __reduce__(self) -> tuple:
        return tuple, (tuple.__getitem__(self, slice(None)),)

    def _handed_out(self, items: Iterator) -> Iterator:
        for _ in range(len(self)):  # counted, so that nothing is asked after the last item
            self._check()
            yield next(items)

    def __iter__(self) -> Iterator:
        return self._handed_out(tuple.__iter__(self))

    def __reversed__(self) -> Iterator:
        return self._handed_out(iter(tuple.__getitem__(self, slice(None, None, -1))))
