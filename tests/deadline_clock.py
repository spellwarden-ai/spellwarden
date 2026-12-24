"""Fakes for the tests of the deadline (engine 1.24.0, speed and deadline spec 11.2): a clock the test moves, and a files mapping
that moves it when the scan reads a named file. Nothing here reads the real clock or sleeps."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import TypeVar

from spellwarden_scan import Deadline

T = TypeVar("T")


class Clock:
    """A clock that is where the test puts it (`now`) and counts how often it is read (`reads`). With `expire_after=n` it reports
    `then` from the (n + 1)th read on, whatever `now` says: the tests use it to make a deadline pass at a chosen place."""

    def __init__(self, now: float = 0.0, *, expire_after: int | None = None, then: float = 1e9) -> None:
        self.now = now
        self.expire_after = expire_after
        self.then = then
        self.reads = 0

    def __call__(self) -> float:
        self.reads += 1
        if self.expire_after is not None and self.reads > self.expire_after:
            return self.then
        return self.now


class Expiring(dict):
    """`{path: bytes}` that moves `clock` to `then` when `key` is read, and records every path read in `reads`."""

    def __init__(self, files: dict[str, bytes], clock: Clock, key: str, then: float = 1e9) -> None:
        super().__init__(files)
        self.clock, self.key, self.then = clock, key, then
        self.reads: list[str] = []

    def __getitem__(self, path: str) -> bytes:
        self.reads.append(path)
        if path == self.key:
            self.clock.now = self.then
        return super().__getitem__(path)


def every_stop(run: Callable[[Deadline], T]) -> Iterator[tuple[int, T]]:
    """`(n, run(deadline))` with a deadline that passes at the reading of the clock behind `n` others, for each n from 0 to the
    number of readings the whole call makes. So the last one is not stopped, and every one before it is."""
    clock = Clock()
    run(Deadline(1.0, clock))
    for passed in range(clock.reads + 1):
        yield passed, run(Deadline(1.0, Clock(expire_after=passed)))


def longest_stretch(run: Callable[[Deadline], object], cpu: Callable[[], float]) -> float:
    """The most seconds by `cpu` between two neighbours of these: the start of `run(deadline)`, each reading of the deadline's clock,
    and the return. The deadline never passes, so this is the latest `run` can see one, wherever it passes."""
    longest = 0.0

    def clock() -> float:
        nonlocal longest, last
        now = cpu()
        longest, last = max(longest, now - last), now
        return 0.0

    last = cpu()
    run(Deadline(1.0, clock))
    clock()
    return longest
