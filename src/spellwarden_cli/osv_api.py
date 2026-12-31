"""The online OSV lookup of `scan --osv` (engine 1.31.0 spec 5.10). It reaches the network through `net.Fetcher` only (this
module imports no network module), with the fetcher's rules: https, public addresses, the pinned connection, no `Authorization`.

1. The distinct keys: `(ecosystem, normalised name, version)` of the dependencies with a version, `(ecosystem, normalised name)`
   of the others. What is sent is the package name and version and nothing else.
2. `POST /v1/querybatch`, at most 1,000 queries a request; the queries whose result holds a `next_page_token` are sent again
   together, each with its token, at most 10 pages a query. OSV.dev's own matcher answers the versioned queries.
3. `GET /v1/vulns/{id}` once per distinct `(id, modified)`, read from `--osv-cache DIR` when the cached record has that
   `modified`; first the ids of versioned answers, then the `MAL-` ids of unversioned ones, then the rest, four at a time.
4. The budget: 20 `querybatch` requests, 1,000 record fetches (cache hits not counted), 120 seconds. A key or a record left over
   is not checked. 2.3.0: what only the files that `dependency_folders` lists need comes last in each of these limits.

Every failure (a `FetchError`, a status other than 200, an answer without the documented shape, the budget) is a shortfall the
caller reports as a notice; this module never raises and never says that a package has no record when it was not asked."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from spellwarden_scan import osv

from spellwarden_cli import net

API = "https://api.osv.dev"
BATCH_MAX = 1000
PAGES_MAX = 10
QUERYBATCH_MAX = 20
GETS_MAX = 1000
PARALLEL = 4
PHASE_SECONDS = 120.0
REQUEST_SECONDS = 30.0
ANSWER_MAX = 16 * 2**20
RECORD_MAX = 4 * 2**20

Key = tuple  # (ecosystem, normalised name, version) or (ecosystem, normalised name)


@dataclass
class OnlineLookup:
    """What the lookup learnt. `confirmed` holds `(ecosystem, name, version, id)` of the versioned answers; `records` the
    records read, by `(ecosystem, normalised name)` of the keys that named them; `checked` the keys OSV.dev answered whole;
    `unread` the ids of versioned answers whose record could not be read (each still a finding, rated `unread`); `shortfalls`
    one reason per kind of failure, in plain words."""
    confirmed: set[tuple[str, str, str, str]] = field(default_factory=set)
    records: dict[tuple[str, str], list[osv.OsvRecord]] = field(default_factory=dict)
    checked: set[Key] = field(default_factory=set)
    unread: set[str] = field(default_factory=set)
    shortfalls: list[str] = field(default_factory=list)

    def fall_short(self, reason: str) -> None:
        if reason not in self.shortfalls:
            self.shortfalls.append(reason)


def _make_fetcher(on_event: Callable[[str, dict], None] | None) -> net.Fetcher:
    return net.Fetcher(timeout=REQUEST_SECONDS, on_event=on_event)


# Seams the tests replace: the fetcher and the phase's clock.
FETCHER: Callable[[Callable[[str, dict], None] | None], object] = _make_fetcher
CLOCK: Callable[[], float] = time.monotonic


def _query(key: Key, token: str | None) -> dict:
    query: dict = {"package": {"ecosystem": key[0], "name": key[1]}}
    if len(key) == 3:
        query["version"] = key[2]
    if token is not None:
        query["page_token"] = token
    return query


def _cache_path(directory: str, identifier: str) -> Path:
    return Path(directory) / (identifier.replace(":", "~") + ".json")


def _cached(directory: str | None, identifier: str, modified: str | None) -> osv.OsvRecord | None:
    """The record cached for `identifier` when its `modified` equals the answer's; None otherwise (a file that does not parse
    is ignored and fetched again)."""
    if directory is None:
        return None
    try:
        record = osv.OsvRecord.from_dict(json.loads(_cache_path(directory, identifier).read_bytes()))
    except (OSError, ValueError, osv.OsvRefused):
        return None
    return record if record.id == identifier and record.modified == modified else None


def _store(directory: str | None, record: osv.OsvRecord) -> None:
    if directory is None:
        return
    try:
        os.makedirs(directory, exist_ok=True)
        target = _cache_path(directory, record.id)
        handle = tempfile.NamedTemporaryFile(dir=directory, prefix=".osv-cache-", suffix=".tmp", delete=False)
        with handle:
            handle.write(json.dumps(record.to_dict(), sort_keys=True).encode("utf-8"))
        os.replace(handle.name, target)
    except OSError:
        return  # a cache that cannot be written only costs a fetch next time


def lookup(keys: Iterable[Key], *, cache: str | None = None, on_event: Callable[[str, dict], None] | None = None,
           last: Collection[Key] = frozenset()) -> OnlineLookup:
    """The lookup of spec 5.10 for `keys`. Never raises. 2.3.0: those of `last`, and the records that only they need, are asked
    for after all others, so that they use up no limit before them."""
    result = OnlineLookup()
    try:
        _lookup(sorted(set(keys), key=lambda key: (key in last, key[0], key[1], key[2] if len(key) == 3 else "")), cache,
                on_event, result, last)
    except Exception as error:  # noqa: BLE001 -- a remote party's failure is a notice, whatever it was
        result.fall_short(f"the lookup stopped ({type(error).__name__})")
    return result


def _lookup(keys: Sequence[Key], cache: str | None, on_event, result: OnlineLookup, last: Collection[Key] = frozenset()) -> None:
    fetcher = FETCHER(on_event)
    deadline = CLOCK() + PHASE_SECONDS
    answers: dict[Key, list[tuple[str, str | None]]] = {key: [] for key in keys}
    complete: set[Key] = set()
    requests = 0
    pending: list[tuple[Key, str | None]] = [(key, None) for key in keys]
    pages = {key: 0 for key in keys}
    while pending:
        chunk, pending = pending[:BATCH_MAX], pending[BATCH_MAX:]
        if requests >= QUERYBATCH_MAX or CLOCK() >= deadline:
            result.fall_short("the lookup's budget was spent")
            break
        requests += 1
        results = _batch(fetcher, chunk, result)
        if results is None:
            continue
        for (key, _token), entry in zip(chunk, results, strict=True):
            for vuln in entry.get("vulns") or ():
                answers[key].append((vuln["id"], vuln.get("modified")))
            token = entry.get("next_page_token")
            if isinstance(token, str) and token:
                pages[key] += 1
                if pages[key] >= PAGES_MAX:
                    result.fall_short("a package has more pages of advisories than the lookup reads")
                else:
                    pending.append((key, token))
            else:
                complete.add(key)
    for key in keys:  # an answer is OSV.dev's own match even when a later page of the same query was not read
        if len(key) == 3:
            result.confirmed.update((key[0], key[1], key[2], identifier) for identifier, _modified in answers[key])
    _fetch_records(fetcher, keys, answers, complete, cache, deadline, result, last)


def _batch(fetcher, chunk: Sequence[tuple[Key, str | None]], result: OnlineLookup) -> list[dict] | None:
    """The `results` of one `querybatch`, one per query, or None after recording the shortfall."""
    try:
        response = fetcher.post_json(f"{API}/v1/querybatch", {"queries": [_query(key, token) for key, token in chunk]}, {},
                                     max_bytes=ANSWER_MAX)
    except net.FetchError as error:
        result.fall_short(f"OSV.dev could not be reached ({error.code})")
        return None
    if response.status != 200:
        result.fall_short(f"OSV.dev answered {response.status}")
        return None
    try:
        document = json.loads(response.body)
    except ValueError:
        document = None
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, list) or len(results) != len(chunk) or not all(_entry_ok(entry) for entry in results):
        result.fall_short("OSV.dev's answer did not have the documented shape")
        return None
    return results


def _entry_ok(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    vulns = entry.get("vulns", [])
    return isinstance(vulns, list) and all(isinstance(v, dict) and isinstance(v.get("id"), str) and osv.ID_RE.fullmatch(v["id"])
                                           for v in vulns)


def _fetch_records(fetcher, keys: Sequence[Key], answers: dict[Key, list[tuple[str, str | None]]], complete: set[Key],
                   cache: str | None, deadline: float, result: OnlineLookup, last: Collection[Key] = frozenset()) -> None:
    wanted: dict[tuple[str, str | None], list[Key]] = {}
    tier: dict[tuple[str, str | None], int] = {}
    for key in keys:
        for identifier, modified in answers[key]:
            pair = (identifier, modified)
            wanted.setdefault(pair, []).append(key)
            rank = 0 if len(key) == 3 else 1 if identifier.startswith("MAL-") else 2
            tier[pair] = min(tier.get(pair, rank), rank)
    order = sorted(wanted, key=lambda pair: (all(key in last for key in wanted[pair]), tier[pair], pair[0]))
    fetched: dict[tuple[str, str | None], osv.OsvRecord | None] = {}
    to_fetch: list[tuple[str, str | None]] = []
    for pair in order:
        record = _cached(cache, *pair)
        if record is not None:
            fetched[pair] = record
        else:
            to_fetch.append(pair)
    if len(to_fetch) > GETS_MAX:
        result.fall_short("the lookup's budget was spent")
        to_fetch = to_fetch[:GETS_MAX]
    lock = threading.Lock()

    def get(pair: tuple[str, str | None]) -> None:
        if CLOCK() >= deadline:
            with lock:
                result.fall_short("the lookup's budget was spent")
            return
        record = None
        try:
            response = fetcher.get(f"{API}/v1/vulns/{pair[0]}", max_bytes=RECORD_MAX, accept="application/json", redirects=0)
            if response.status == 200:
                record = osv.parse_record(response.body)
                if record.id != pair[0]:
                    record = None
        except (net.FetchError, osv.OsvRefused):
            record = None
        with lock:
            fetched[pair] = record
        if record is not None:
            _store(cache, record)

    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        list(pool.map(get, to_fetch))
    for pair, holders in wanted.items():
        record = fetched.get(pair)
        if record is None:
            if any(len(key) == 3 for key in holders):
                result.unread.add(pair[0])
            continue
        if record.withdrawn:
            result.confirmed = {entry for entry in result.confirmed if entry[3] != record.id}
            continue
        for key in holders:
            result.records.setdefault((key[0], key[1]), [])
            if record not in result.records[(key[0], key[1])]:
                result.records[(key[0], key[1])].append(record)
    for key in keys:
        if key not in complete:
            continue
        unread = [pair for pair in answers[key] if fetched.get(pair) is None]
        if len(key) == 3 or not unread:
            result.checked.add(key)  # a versioned key keeps its unread ids as findings rated `unread` (spec 5.7, rule 4)


__all__ = ["API", "BATCH_MAX", "GETS_MAX", "OnlineLookup", "PAGES_MAX", "QUERYBATCH_MAX", "lookup"]
