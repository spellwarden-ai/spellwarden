"""The public advisory feed of `scan --advisories-live` (1.37.0). It reaches the network through `net.Fetcher` only (this module
imports no network module): https, public addresses, no redirect followed, no credential and nothing about the scan sent.

1. `GET {FEED_URL}/index.json`: at most `INDEX_BYTES`, read for its first `INDEX_ENTRIES` advisories. Of an entry only `id`,
   `state` and `modified` are used; the addresses the index names are never followed.
2. `GET {FEED_URL}/{id}.json` for each published id, newest first, then for each withdrawn one, four at a time, each read by
   `advisories.read_record`. When an index and a record disagree on a withdrawal, the record counts and `Feed.disagree` names it.
3. Limits: 10 seconds a request, and 30 seconds for all of it, or what `--time-limit` leaves when that is less. The requests run
   in threads the scan does not wait for past the limit, since looking up a name has no limit of its own.

The cache directory holds each answer with the time it was fetched, valid for six hours. A cached file is read exactly as an
answer is, and `Feed` says when the list was fetched and that it came from the cache. Every failure is a reason in
`Feed.shortfalls`, which the caller reports as a notice; `fetch` never raises, and no reason quotes what the feed sent."""
from __future__ import annotations

import json
import os
import queue
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from spellwarden_scan import advisories
from spellwarden_scan.deadline import Deadline

from spellwarden_cli import clients, net

FEED_URL = "https://dash.spellwarden.ai/api/public/advisories"
INDEX_BYTES = 8 * 2**20
INDEX_ENTRIES = 5000
REQUEST_SECONDS = 10.0
PHASE_SECONDS = 30.0
PARALLEL = 4
CACHE_SECONDS = 6 * 3600
_HEADER_MAX = 1024  # bytes of a cache file's first line


@dataclass
class Feed:
    """What the feed gave: the advisories read, the ids that are withdrawn, the ids whose index entry and record disagree on a
    withdrawal, one reason per kind of failure, how many records were read, how many of them from the cache, when the
    oldest of those was fetched (seconds of `NOW`, None without one), when the list was fetched (None when no list was read), and
    whether it came from the cache."""
    advisories: list[advisories.Advisory] = field(default_factory=list)
    withdrawn: set[str] = field(default_factory=set)
    disagree: list[str] = field(default_factory=list)
    shortfalls: list[str] = field(default_factory=list)
    read: int = 0
    cached: int = 0
    oldest: float | None = None
    listed_at: float | None = None
    list_cached: bool = False


def _make_fetcher(on_event: Callable[[str, dict], None] | None, seconds: float) -> net.Fetcher:
    return net.Fetcher(timeout=seconds, on_event=on_event)


# Seams the tests replace: the fetcher of one request, the clock of the limit and the clock of the cache.
FETCHER: Callable[[Callable[[str, dict], None] | None, float], Any] = _make_fetcher
CLOCK: Callable[[], float] = time.monotonic
NOW: Callable[[], float] = time.time


def cache_directory(sys_platform: str, env: Mapping[str, str], home: str) -> str:
    """The user's cache directory for the feed: below `$XDG_CACHE_HOME` or `~/.cache` on Linux, `~/Library/Caches` on macOS,
    `%LOCALAPPDATA%` on Windows; an unset or relative variable is its default."""
    system = clients.platform_of(sys_platform)
    if system == "macos":
        base = os.path.join(home, "Library", "Caches")
    else:
        variable, default = (("LOCALAPPDATA", ("AppData", "Local")) if system == "windows" else ("XDG_CACHE_HOME", (".cache",)))
        value = env.get(variable, "")
        base = value if value and os.path.isabs(value) else os.path.join(home, *default)
    return os.path.join(base, "spellwarden", "advisories")


# --- the cache ----------------------------------------------------------------------------------------------------------

def _cached(directory: str | None, name: str, limit: int, modified: str | None) -> tuple[bytes, int] | None:
    """The answer kept as `name` and when it was fetched, or None when it is absent, a link, over `limit`, older than
    `CACHE_SECONDS`, dated in the future or of another `modified`."""
    if directory is None:
        return None
    path = os.path.join(directory, name)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):  # never a link, a pipe or a device
            return None
        with open(path, "rb") as handle:
            data = handle.read(_HEADER_MAX + limit + 1)
        head, newline, body = data.partition(b"\n")
        header = json.loads(head) if newline and len(head) < _HEADER_MAX else None
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(header, dict) or header.get("schema") != 1 or header.get("modified") != modified or len(body) > limit:
        return None
    fetched = header.get("fetched_at")
    if isinstance(fetched, bool) or not isinstance(fetched, int) or not 0 <= NOW() - fetched < CACHE_SECONDS:
        return None
    return body, fetched


def _store(directory: str | None, name: str, body: bytes, modified: str | None) -> None:
    if directory is None:
        return
    header = json.dumps({"schema": 1, "fetched_at": int(NOW()), "modified": modified}).encode("ascii")
    temporary = None
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".advisories-", suffix=".tmp", delete=False) as handle:
            temporary = handle.name
            handle.write(header + b"\n" + body)
        os.replace(temporary, os.path.join(directory, name))
    except OSError:  # a cache that cannot be written only costs a fetch next time
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                return


# --- the feed -----------------------------------------------------------------------------------------------------------

class _Failed(Exception):
    """One answer that could not be used; the message is the reason, in this module's own words."""


class _Limit:
    """The time the whole reading may take: `PHASE_SECONDS` from the start, and never past the scan's own deadline."""

    def __init__(self, scan: Deadline | None) -> None:
        self._stop = CLOCK() + PHASE_SECONDS
        self._scan = scan

    def left(self) -> float:
        own = self._stop - CLOCK()
        return own if self._scan is None else min(own, self._scan.at - self._scan.clock())

    def reason(self) -> str:
        if self._scan is not None and self._scan.expired():
            return "the scan's time limit was reached"
        return f"the limit of {PHASE_SECONDS:.0f} seconds was reached"


def _get(limit: _Limit, on_event, name: str, most: int) -> bytes:
    left = limit.left()
    if left <= 0:
        raise _Failed(limit.reason())
    try:
        response = FETCHER(on_event, min(REQUEST_SECONDS, left)).get(f"{FEED_URL}/{name}", max_bytes=most,
                                                                     accept="application/json", redirects=0)
    except net.FetchError as error:
        if limit.left() <= 0:
            raise _Failed(limit.reason()) from None
        raise _Failed("the feed sent more than the scanner reads" if error.code == "too_large"
                      else f"the feed could not be reached ({error.code})") from None
    if response.status != 200:
        raise _Failed(f"the feed answered {int(response.status)}")
    return response.body


@dataclass(frozen=True)
class _Index:
    published: tuple[tuple[str, str], ...]  # `(id, modified)`, newest first
    withdrawn: tuple[tuple[str, str], ...]
    unread: int  # entries that are not advisories
    left_out: int  # entries past `INDEX_ENTRIES`, or that the feed says it left out


def _read_index(body: bytes) -> _Index:
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        document = None
    listed = document.get("advisories") if isinstance(document, dict) and document.get("schema") == 1 else None
    if not isinstance(listed, list):
        raise _Failed("the feed's index does not have the documented shape")
    published: dict[str, str] = {}
    withdrawn: dict[str, str] = {}
    unread = 0
    for entry in listed[:INDEX_ENTRIES]:
        identifier, state, modified = ((entry.get("id"), entry.get("state"), entry.get("modified")) if isinstance(entry, dict)
                                       else (None, None, None))
        if (not isinstance(identifier, str) or advisories.ID_RE.fullmatch(identifier) is None
                or identifier.startswith(advisories.TEST_YEAR) or state not in ("published", "withdrawn")
                or not advisories.timestamp(modified)):
            unread += 1
        elif state == "withdrawn":
            withdrawn[identifier] = modified
        else:
            published[identifier] = modified
    said = document.get("left_out")
    more = said if isinstance(said, int) and not isinstance(said, bool) and 0 < said < 10**9 else 0
    gone = {identifier: modified for identifier, modified in withdrawn.items() if identifier not in published}
    newest, last = (tuple(sorted(sorted(rows.items()), key=lambda pair: pair[1], reverse=True)) for rows in (published, gone))
    return _Index(newest, last, unread, max(0, len(listed) - INDEX_ENTRIES) + more)


def _index(limit: _Limit, on_event, cache: str | None) -> tuple[_Index, float, bool]:
    """The index, when it was fetched, and whether the cache held it."""
    kept = _cached(cache, "index.json", INDEX_BYTES, None)
    if kept is not None:
        try:
            return _read_index(kept[0]), kept[1], True
        except _Failed:
            pass  # a cache file that does not read is fetched again
    body = _get(limit, on_event, "index.json", INDEX_BYTES)
    index = _read_index(body)
    _store(cache, "index.json", body, None)
    return index, NOW(), False


def _record(limit: _Limit, on_event, identifier: str, modified: str, cache: str | None
            ) -> tuple[advisories.FeedRecord, int | None]:
    """The record of one advisory, and when it was fetched if the cache held it. A kept record of another `modified` than the
    list's is read again."""
    name = f"{identifier}.json"  # an id of `ID_RE`: a plain file name on every system
    kept = _cached(cache, name, advisories.RECORD_MAX, modified)
    if kept is not None:
        try:
            return advisories.read_record(kept[0], expected=identifier), kept[1]
        except advisories.AdvisoryRefused:
            pass
    body = _get(limit, on_event, name, advisories.RECORD_MAX)
    try:
        record = advisories.read_record(body, expected=identifier)
    except advisories.AdvisoryRefused as refused:
        raise _Failed(str(refused)) from None  # a fixed text: it quotes nothing of the record
    _store(cache, name, body, modified)
    return record, None


def _tried(read: Callable[[], Any]) -> tuple[Any, str | None]:
    """`(what read() gives, None)` or `(None, the reason it gave nothing)`."""
    try:
        return read(), None
    except _Failed as failed:
        return None, str(failed)
    except Exception as error:  # noqa: BLE001 -- a remote party's failure is a notice, whatever it was
        return None, f"the lookup stopped ({type(error).__name__})"


class _Jobs:
    """`read(job)` for each job, `PARALLEL` at a time, in threads that are left behind when the limit is reached: a thread that
    waits for an answer, or for the address of a name, cannot be stopped, and what it still gives is not used."""

    def __init__(self, jobs: list, read: Callable[[Any], Any]) -> None:
        self._read = read
        self._jobs: queue.SimpleQueue = queue.SimpleQueue()
        for job in jobs:
            self._jobs.put(job)
        self._lock = threading.Lock()
        self._done: list[tuple[Any, Any, str | None]] = []
        self._closed = False
        self._finished = threading.Event()
        self._count = len(jobs)
        if not jobs:
            self._finished.set()

    def _work(self) -> None:
        while True:
            try:
                job = self._jobs.get_nowait()
            except queue.Empty:
                return
            answer, reason = _tried(lambda job=job: self._read(job))
            with self._lock:
                if self._closed:
                    return
                self._done.append((job, answer, reason))
                if len(self._done) == self._count:
                    self._finished.set()

    def run(self, seconds: float) -> list[tuple[Any, Any, str | None]]:
        """`(job, answer, reason)` of each job that ended within `seconds`."""
        for _ in range(min(PARALLEL, self._count)):
            threading.Thread(target=self._work, name="advisories", daemon=True).start()
        self._finished.wait(max(0.0, seconds))
        with self._lock:
            self._closed = True
            return list(self._done)


def fetch(*, cache: str | None = None, on_event: Callable[[str, dict], None] | None = None,
          deadline: Deadline | None = None) -> Feed:
    """The feed, as far as it could be read in the time there is. Never raises."""
    feed = Feed()
    ended = threading.Event()

    def event(name: str, fields: dict) -> None:
        if on_event is not None and not ended.is_set():  # nothing is said for a request the scan no longer waits for
            on_event(name, fields)

    _answer, reason = _tried(lambda: _fetch(cache, event, _Limit(deadline), feed))
    ended.set()
    if reason is not None:
        feed.shortfalls.append(reason)
    return feed


def _fetch(cache: str | None, on_event, limit: _Limit, feed: Feed) -> None:
    first = _Jobs([None], lambda _job: _index(limit, on_event, cache)).run(limit.left())
    if not first:
        raise _Failed(limit.reason())
    (_job, found, reason), = first
    if found is None:
        raise _Failed(reason)
    index, feed.listed_at, feed.list_cached = found
    said = dict(index.withdrawn)
    wanted = [*index.published, *index.withdrawn]
    answers = _Jobs(wanted, lambda pair: _record(limit, on_event, *pair, cache)).run(limit.left())
    failed: dict[str, int] = {}
    partly = 0
    for (identifier, _modified), answer, reason in sorted(answers, key=lambda row: row[0]):
        if answer is None:
            failed[reason] = failed.get(reason, 0) + 1
            continue
        record, fetched = answer
        feed.read += 1
        if fetched is not None:
            feed.cached += 1
            feed.oldest = fetched if feed.oldest is None else min(feed.oldest, fetched)
        partly += bool(record.unread)
        if (record.advisory is None) is not (identifier in said):
            feed.disagree.append(identifier)
        if record.advisory is None:
            feed.withdrawn.add(identifier)
        else:
            feed.advisories.append(record.advisory)
            said.pop(identifier, None)
    feed.withdrawn |= said.keys()
    if len(answers) < len(wanted):
        reason = limit.reason()
        failed[reason] = failed.get(reason, 0) + len(wanted) - len(answers)
    feed.shortfalls.extend(f"{count} of {len(wanted)} could not be read: {reason}" for reason, count in sorted(failed.items()))
    if partly:
        feed.shortfalls.append(f"{partly} of {len(wanted)} list content of a kind this version does not know")
    if index.unread:
        feed.shortfalls.append(f"{index.unread} entries of the index are not advisories this version reads")
    if index.left_out:
        feed.shortfalls.append(f"{index.left_out} more are not in the part of the index that is read")


__all__ = ["CACHE_SECONDS", "FEED_URL", "Feed", "INDEX_BYTES", "INDEX_ENTRIES", "cache_directory", "fetch"]
