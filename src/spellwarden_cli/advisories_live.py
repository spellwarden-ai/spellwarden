"""The public advisory feed of `scan --advisories-live` (1.37.0). It reaches the network through `net.Fetcher` only (this module
imports no network module): https, public addresses, no redirect followed, no credential and nothing about the scan sent.

1. `GET {FEED_URL}/index.json`: at most `INDEX_BYTES`, read for its first `INDEX_ENTRIES` advisories. Of an entry only `id`,
   `state` and `modified` are used; the addresses the index names are never followed.
2. `GET {FEED_URL}/{id}.json` for each published id, newest first, four at a time, each read by `advisories.read_record`.
3. Limits: 10 seconds a request, 120 seconds for all of them.

The cache directory holds each answer with the time it was fetched, valid for six hours. A cached file is read exactly as an
answer is. Every failure is a reason in `Feed.shortfalls`, which the caller reports as a notice; `fetch` never raises, and no
reason quotes what the feed sent."""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from spellwarden_scan import advisories

from spellwarden_cli import clients, net

FEED_URL = "https://dash.spellwarden.ai/api/public/advisories"
INDEX_BYTES = 8 * 2**20
INDEX_ENTRIES = 5000
REQUEST_SECONDS = 10.0
PHASE_SECONDS = 120.0
PARALLEL = 4
CACHE_SECONDS = 6 * 3600
_HEADER_MAX = 1024  # bytes of a cache file's first line
_MODIFIED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,16}(?:Z|[+-][0-9]{2}:[0-9]{2})")


@dataclass
class Feed:
    """What the feed gave: the advisories read, the ids it calls withdrawn, and one reason per kind of failure."""
    advisories: list[advisories.Advisory] = field(default_factory=list)
    withdrawn: set[str] = field(default_factory=set)
    shortfalls: list[str] = field(default_factory=list)


def _make_fetcher(on_event: Callable[[str, dict], None] | None) -> net.Fetcher:
    return net.Fetcher(timeout=REQUEST_SECONDS, on_event=on_event)


# Seams the tests replace: the fetcher, the clock of the limit and the clock of the cache.
FETCHER: Callable[[Callable[[str, dict], None] | None], object] = _make_fetcher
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

def _cached(directory: str | None, name: str, limit: int, modified: str | None) -> bytes | None:
    """The answer kept as `name`, or None when it is absent, over `limit`, older than `CACHE_SECONDS`, dated in the future or of
    another `modified`."""
    if directory is None:
        return None
    path = os.path.join(directory, name)
    try:
        if not os.path.isfile(path):  # never a pipe or a device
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
    return body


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


def _get(fetcher, name: str, limit: int) -> bytes:
    try:
        response = fetcher.get(f"{FEED_URL}/{name}", max_bytes=limit, accept="application/json", redirects=0)
    except net.FetchError as error:
        raise _Failed("the feed sent more than the scanner reads" if error.code == "too_large"
                      else f"the feed could not be reached ({error.code})") from None
    if response.status != 200:
        raise _Failed(f"the feed answered {int(response.status)}")
    return response.body


@dataclass(frozen=True)
class _Index:
    published: tuple[tuple[str, str], ...]  # `(id, modified)`, newest first
    withdrawn: frozenset[str]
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
    withdrawn: set[str] = set()
    unread = 0
    for entry in listed[:INDEX_ENTRIES]:
        identifier, state, modified = ((entry.get("id"), entry.get("state"), entry.get("modified")) if isinstance(entry, dict)
                                       else (None, None, None))
        if (not isinstance(identifier, str) or advisories.ID_RE.fullmatch(identifier) is None
                or identifier.startswith(advisories.TEST_YEAR) or state not in ("published", "withdrawn")
                or not isinstance(modified, str) or _MODIFIED.fullmatch(modified) is None):
            unread += 1
        elif state == "withdrawn":
            withdrawn.add(identifier)
        else:
            published[identifier] = modified
    said = document.get("left_out")
    more = said if isinstance(said, int) and not isinstance(said, bool) and 0 < said < 10**9 else 0
    newest = sorted(sorted(published.items()), key=lambda pair: pair[1], reverse=True)
    return _Index(tuple(newest), frozenset(withdrawn - published.keys()), unread, max(0, len(listed) - INDEX_ENTRIES) + more)


def _index(fetcher, cache: str | None) -> _Index:
    body = _cached(cache, "index.json", INDEX_BYTES, None)
    if body is not None:
        try:
            return _read_index(body)
        except _Failed:
            pass  # a cache file that does not read is fetched again
    body = _get(fetcher, "index.json", INDEX_BYTES)
    index = _read_index(body)
    _store(cache, "index.json", body, None)
    return index


def _record(fetcher, identifier: str, modified: str, cache: str | None) -> advisories.FeedRecord:
    name = f"{identifier}.json"  # an id of `ID_RE`: a plain file name on every system
    body = _cached(cache, name, advisories.RECORD_MAX, modified)
    if body is not None:
        try:
            return advisories.read_record(body, expected=identifier)
        except advisories.AdvisoryRefused:
            pass
    body = _get(fetcher, name, advisories.RECORD_MAX)
    try:
        record = advisories.read_record(body, expected=identifier)
    except advisories.AdvisoryRefused as refused:
        raise _Failed(str(refused)) from None  # a fixed text: it quotes nothing of the record
    _store(cache, name, body, modified)
    return record


def fetch(*, cache: str | None = None, on_event: Callable[[str, dict], None] | None = None) -> Feed:
    """The feed, as far as it could be read. Never raises."""
    feed = Feed()
    try:
        _fetch(cache, on_event, feed)
    except _Failed as failed:
        feed.shortfalls.append(str(failed))
    except Exception as error:  # noqa: BLE001 -- a remote party's failure is a notice, whatever it was
        feed.shortfalls.append(f"the lookup stopped ({type(error).__name__})")
    return feed


def _fetch(cache: str | None, on_event, feed: Feed) -> None:
    fetcher = FETCHER(on_event)
    deadline = CLOCK() + PHASE_SECONDS
    index = _index(fetcher, cache)
    feed.withdrawn |= index.withdrawn
    lock = threading.Lock()
    failed: dict[str, int] = {}
    records: list[advisories.FeedRecord] = []

    def read(pair: tuple[str, str]) -> None:
        record = reason = None
        if CLOCK() >= deadline:
            reason = f"the limit of {PHASE_SECONDS:.0f} seconds was reached"
        else:
            try:
                record = _record(fetcher, *pair, cache)
            except _Failed as error:
                reason = str(error)
            except Exception as error:  # noqa: BLE001 -- one record's failure never loses the others
                reason = f"the lookup stopped ({type(error).__name__})"
        with lock:
            if record is not None:
                records.append(record)
            else:
                failed[reason] = failed.get(reason, 0) + 1

    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        list(pool.map(read, index.published))
    for record in sorted(records, key=lambda record: record.id):
        if record.advisory is None:
            feed.withdrawn.add(record.id)
        else:
            feed.advisories.append(record.advisory)
    total = len(index.published)
    feed.shortfalls.extend(f"{count} of {total} could not be read: {reason}" for reason, count in sorted(failed.items()))
    partly = sum(1 for record in records if record.unread)
    if partly:
        feed.shortfalls.append(f"{partly} of {total} list content of a kind this version does not know")
    if index.unread:
        feed.shortfalls.append(f"{index.unread} entries of the index are not advisories this version reads")
    if index.left_out:
        feed.shortfalls.append(f"{index.left_out} more are not in the part of the index that is read")


__all__ = ["CACHE_SECONDS", "FEED_URL", "Feed", "INDEX_BYTES", "INDEX_ENTRIES", "cache_directory", "fetch"]
