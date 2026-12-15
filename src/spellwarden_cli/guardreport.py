"""The guard's events for the workstation (engine 1.34.0 spec 12.2 E6, `spellwarden guard --org-pins --report`).

`SpoolReporter` wraps the guard's own reporter (the lines on standard error) and also appends one JSON line to
`<state directory>/guard-events.jsonl` for each definition withheld, once for each `(kind, key, reason)` of the session:

    {"v": 1, "at": "2026-12-14T10:00:00Z", "identity": LAUNCH_IDENTITY, "item": ITEM_OR_NULL, "kind": "tools", "key": NAME,
     "reason": "changed", "pin": "org" | "stale" | "expired" | "absent"}

`pin` is the state of the organisation's pins file the session ran under (`orgpins`); `key` is the definition's name or address
through `escape.terminal`, cut at 200 characters; a line is at most 1 KiB (the key, then the item and the identity are cut until
it fits). Several guards run at once, so each line is one `open` of the file by name with `O_APPEND` (mode 0600 on creation),
one `write` and one `close`: lines of two sessions never mix, and a line cut short by a crash is the one torn line the reader
skips. On Windows the C runtime emulates `O_APPEND` (a seek to the end, then the write), which two processes can interleave, so
there the write is made under a lock of one byte far past any data (`msvcrt.locking`, r0:F7); a lock not had within about half
a second drops that event, counted as the overflow line counts the events of a full file. The file is at most 2 MiB: a session
that finds it full writes no event, and writes one `overflow` line,
`{"v": 1, "at": ..., "kind": "overflow", "count": N}` with the number of events it dropped, when it ends (`finish`) unless the
file already ends with one. Writing never raises and never stops the session: a file that cannot be written is the reporter
that writes nowhere. Imports the standard library, `escape` and `orgpins` only (the guard's import graph holds no network
module) and reads no environment variable."""
from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from datetime import UTC, datetime

from spellwarden_cli import escape

FILE_NAME = "guard-events.jsonl"
LINE_MAX = 1024
FILE_MAX = 2 * 2**20
KEY_MAX = 200
_TAIL = 512  # how much of the file's end is read to see whether it already ends with an overflow line
_LOCK_OFFSET = 0x7FFF_FFF0  # Windows: the byte the writers lock, past any data (the file is at most 2 MiB), so readers never wait
_LOCK_TRIES = 50  # Windows: tries of 10 ms each to take the lock before the event is dropped


def utc_now() -> datetime:
    return datetime.now(UTC)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def line_of(event: dict) -> bytes:
    """The event as one line of at most `LINE_MAX` bytes with its newline: the key is halved, then the item and the identity,
    until it fits (a line is never cut in the middle of a character, and always parses)."""
    shown = dict(event)
    while True:
        data = (json.dumps(shown, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "replace")
        if len(data) <= LINE_MAX:
            return data
        for name in ("key", "item", "identity"):
            value = shown.get(name)
            if isinstance(value, str) and len(value) > 8:
                shown[name] = value[:len(value) // 2]
                break
        else:
            return data[:LINE_MAX - 1].decode("utf-8", "ignore").encode("utf-8") + b"\n"


def _append_line(fd: int, data: bytes) -> bool:
    """Writes `data` at the end of the file of `fd` (opened with `O_APPEND`) in one `write`. POSIX appends atomically; on Windows
    the write is made holding a lock of the byte at `_LOCK_OFFSET`, and False when the lock was not had in time."""
    if os.name != "nt":
        os.write(fd, data)
        return True
    import msvcrt  # Windows only

    for _ in range(_LOCK_TRIES):
        try:
            os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            break
        except OSError:
            time.sleep(0.01)
    else:
        return False
    try:
        os.lseek(fd, 0, os.SEEK_END)
        os.write(fd, data)
    finally:
        os.lseek(fd, _LOCK_OFFSET, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    return True


class SpoolReporter:
    """A `guard.Reporter` that forwards every call to `inner` and records withheld definitions in the spool of `directory`."""

    def __init__(self, inner, directory: str, *, identity: str | None, item: str | None, pin_state: str,
                 now: Callable[[], datetime] = utc_now) -> None:
        self.inner = inner
        self.path = os.path.join(directory, FILE_NAME)
        self._directory = directory
        self._identity, self._item, self._pin = identity or "", item, pin_state
        self._now = now
        self._seen: set[tuple[str, str, str]] = set()
        self._overflowed = 0
        self._broken = False

    # -- the guard's Reporter, forwarded ---------------------------------------------------------------------------------------

    def started(self, item: str, pin_state: str) -> None:
        self.inner.started(item, pin_state)

    def withheld_more(self, item: str, count: int) -> None:
        self.inner.withheld_more(item, count)

    def dropped(self, item: str, reason: str, size: int | None) -> None:
        self.inner.dropped(item, reason, size)

    def fatal(self, message: str) -> None:
        self.inner.fatal(message)

    def withheld(self, item: str, kind: str, name: str | None, reason: str) -> None:
        self.inner.withheld(item, kind, name, reason)
        key = escape.terminal(name or "")[:KEY_MAX]
        identity = (kind, key, reason)
        if identity in self._seen:
            return
        self._seen.add(identity)
        self._append({"v": 1, "at": _stamp(self._now()), "identity": self._identity, "item": self._item, "kind": kind,
                      "key": key, "reason": reason, "pin": self._pin})

    # -- the spool -------------------------------------------------------------------------------------------------------------

    def _size(self) -> int:
        try:
            return os.stat(self.path).st_size
        except OSError:
            return 0

    def _append(self, event: dict) -> None:
        if self._broken:
            return
        if self._size() >= FILE_MAX:
            self._overflowed += 1
            return
        if not self._write(line_of(event)):
            self._overflowed += 1

    def _write(self, data: bytes) -> bool:
        """One `open` by name with `O_APPEND`, one `write` (on Windows under the lock), one `close`. A failure turns the reporter
        off for the session; False when the line was not written."""
        try:
            os.makedirs(self._directory, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        except OSError:
            self._broken = True
            return False
        try:
            return _append_line(fd, data)
        except OSError:
            self._broken = True
            return False
        finally:
            os.close(fd)

    def _ends_with_overflow(self) -> bool:
        try:
            with open(self.path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - _TAIL))
                tail = handle.read().rstrip(b"\n").rsplit(b"\n", 1)[-1]
        except OSError:
            return False
        return b'"kind":"overflow"' in tail

    def finish(self) -> None:
        """Called when the session ends: one `overflow` line with the number of events this session could not write, unless the
        file already ends with one."""
        if self._overflowed and not self._broken and not self._ends_with_overflow():
            self._write(line_of({"v": 1, "at": _stamp(self._now()), "kind": "overflow", "count": self._overflowed}))
            self._overflowed = 0


__all__ = ["FILE_MAX", "FILE_NAME", "KEY_MAX", "LINE_MAX", "SpoolReporter", "line_of", "utc_now"]
