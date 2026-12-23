"""What `spellwarden verify --online` reads from Spellwarden (1.43.0): the published key list and the status of a statement. It
reaches the network through `net.Fetcher` only (this module imports no network module): https, public addresses, no redirect
followed, no credential and nothing about the directory sent. Both answers can only take trust away: the key list can revoke or
retire a key the scanner already trusts and adds none, and a status can revoke a statement or point to a newer one, never make
one valid. Every failure is a reason the caller shows as a notice; nothing here raises for a bad answer.

Limits: 10 seconds and 64 KiB for each answer, 30 seconds for the key list and 30 seconds for the status calls (each a
`Session` of its own, so the scan between them counts toward neither), and at most 200 status calls in a run."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from spellwarden_scan.attestation import parse_time

from spellwarden_cli import keylist, net

KEYS_URL = "https://spellwarden.ai/.well-known/spellwarden-attestation-keys.json"
STATUS_URL = "https://dash.spellwarden.ai/api/public/attestations/status/"
ANSWER_BYTES = 64 * 1024
REQUEST_SECONDS = 10.0
TOTAL_SECONDS = 30.0
STATUS_CALLS = 200
# Spellwarden keeps the record of a scan statement for 400 days after it was made and that of an admission for 400 days after its
# end; ten days less, so that no clock is a reason to call a true statement invalid
RECORD_KEPT = timedelta(days=390)
STATUSES = ("current", "superseded", "revoked")
_ID = re.compile(r"att_[a-z2-7]{26}")

KEYS_UNAVAILABLE = "The published key list could not be fetched: {reason}. The embedded list stands."
KEY_IGNORED = ("The published key list names {keyid}, which this scanner does not trust yet. Install a newer release of the "
               "scanner to trust it.")
STATUS_UNAVAILABLE = "The status of {count} attestations could not be checked online: {reason}. Their offline result stands."
ONE_STATUS_UNAVAILABLE = "The status of 1 attestation could not be checked online: {reason}. Its offline result stands."
STATUS_NOT_CHECKED = "Only the first 200 attestations were checked online."


def _make_fetcher(on_event: Callable[[str, dict], None] | None, seconds: float) -> net.Fetcher:
    return net.Fetcher(timeout=seconds, on_event=on_event)


def _now() -> datetime:
    return datetime.now(UTC)


# Seams the tests replace: the fetcher of one request, the clock of the total limit and the real time, by which a record goes
# whatever `--as-of` says.
FETCHER: Callable[[Callable[[str, dict], None] | None, float], Any] = _make_fetcher
CLOCK: Callable[[], float] = time.monotonic
NOW: Callable[[], datetime] = _now


class Unavailable(Exception):
    """One answer that could not be used; the message is the reason, in this module's own words (never what the server sent)."""


class NotKnown(Unavailable):
    """1.46.0: Spellwarden answered about this very statement that it has no record of it (`status` `not_known`, with its id, in a
    404). That is an answer (`Status`), not one that did not come. Whether the record must still exist the caller says."""


@dataclass(frozen=True)
class Status:
    """The answer of the status route for one statement: `current`, `superseded` or `revoked`, or `not_known`; with the reason of
    a revocation (any text of at most 80 characters without control characters, known or not) and the id of the newer
    statement."""
    statement_id: str
    status: str
    reason: str | None = None
    superseded_by: str | None = None


class Session:
    """Reads that share the limit of `TOTAL_SECONDS` from when the session is made, and the status calls their count."""

    def __init__(self, on_event: Callable[[str, dict], None] | None = None) -> None:
        self._on_event = on_event
        self._stop = CLOCK() + TOTAL_SECONDS
        self._calls = 0

    def _get(self, url: str) -> tuple[int, bytes]:
        """The status, 200 or 404, and the body."""
        left = self._stop - CLOCK()
        if left <= 0:
            raise Unavailable(f"the limit of {TOTAL_SECONDS:.0f} seconds was reached")
        try:
            response = FETCHER(self._on_event, min(REQUEST_SECONDS, left)).get(url, max_bytes=ANSWER_BYTES,
                                                                                 accept="application/json", redirects=0)
        except net.FetchError as error:
            raise Unavailable("the answer was longer than the scanner reads" if error.code == "too_large"
                              else f"Spellwarden could not be reached ({error.code})") from None
        if response.status not in (200, 404):
            raise Unavailable(f"Spellwarden answered {int(response.status)}")
        return int(response.status), response.body

    def keys(self) -> keylist.KeyList:
        """The published key list. Raises `Unavailable`."""
        code, body = self._get(KEYS_URL)
        if code != 200:
            raise Unavailable(f"Spellwarden answered {code}")
        try:
            return keylist.load_key_list(body)
        except keylist.KeyListError:
            raise Unavailable("the published list is not a key list this scanner reads") from None

    @property
    def calls_left(self) -> int:
        return STATUS_CALLS - self._calls

    def status(self, statement_id: str) -> Status:
        """The status of one statement. Raises `NotKnown` when Spellwarden says it has no record of it, else `Unavailable`; a
        status this scanner does not know is unavailable too, and so is any other 404, which may come from a server in between."""
        if _ID.fullmatch(statement_id) is None or self.calls_left <= 0:
            raise Unavailable("the statement has no id the route takes")
        self._calls += 1
        code, body = self._get(STATUS_URL + statement_id)
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            document = None
        if code == 404:
            if (isinstance(document, dict) and document.get("status") == "not_known"
                    and document.get("statement_id") == statement_id):
                raise NotKnown("Spellwarden has no record of it")
            raise Unavailable("Spellwarden answered 404")
        if (not isinstance(document, dict) or document.get("schema") != 1 or document.get("statement_id") != statement_id
                or document.get("status") not in STATUSES):
            raise Unavailable("the answer is not one this scanner reads")
        reason, newer = document.get("reason"), document.get("superseded_by")
        if reason is not None and not (isinstance(reason, str) and len(reason) <= 80 and reason.isprintable()):
            raise Unavailable("the answer is not one this scanner reads")
        return Status(statement_id, document["status"], reason,
                      newer if isinstance(newer, str) and _ID.fullmatch(newer) else None)


def merged_keys(trusted: keylist.KeyList, session: Session,
                notices: list[tuple[str, str, str]]) -> tuple[keylist.KeyList, frozenset[str]]:
    """`trusted` after the published list took trust away from it, and the ids of Spellwarden's own keys: those of the published
    list and of the one this scanner ships. The notices say when the list could not be fetched and which keys it names that
    `trusted` does not hold."""
    try:
        own = frozenset(key.keyid for key in keylist.load_embedded().keys)
    except keylist.KeyListError:  # `--keys` stands in for it
        own = frozenset()
    try:
        published = session.keys()
    except Unavailable as unavailable:
        notices.append(("keys_unavailable", "", KEYS_UNAVAILABLE.format(reason=unavailable)))
        return trusted, own
    merged, ignored = keylist.merge_published(trusted, published)
    notices.extend(("online_key_ignored", "", KEY_IGNORED.format(keyid=keyid)) for keyid in ignored)
    return merged, own | {key.keyid for key in published.keys}


def record_kept(kind: str, predicate: Mapping[str, Any], when: datetime) -> bool:
    """1.46.0: whether Spellwarden must still have the record of a statement, by the time in it: when the scan was made (`when`),
    or the end of the admission."""
    since = parse_time(predicate.get("valid_until")) if kind == "admission" else when
    return since is not None and NOW() - since < RECORD_KEPT


def statuses(ids: Sequence[str], session: Session) -> tuple[dict[str, Status], list[tuple[str, str]]]:
    """The status of each id, at most `STATUS_CALLS` of them, and the run's notices as `(code, message)`: one for the statements
    that could not be checked (with the first reason) and one when ids were left unchecked."""
    answers: dict[str, Status] = {}
    failed: list[str] = []
    for statement_id in ids[:STATUS_CALLS]:
        try:
            answers[statement_id] = session.status(statement_id)
        except NotKnown:
            answers[statement_id] = Status(statement_id, "not_known")
        except Unavailable as unavailable:
            failed.append(str(unavailable))
    notices: list[tuple[str, str]] = []
    if failed:
        text = ONE_STATUS_UNAVAILABLE if len(failed) == 1 else STATUS_UNAVAILABLE
        notices.append(("status_unavailable", text.format(count=len(failed), reason=failed[0])))
    if len(ids) > STATUS_CALLS:
        notices.append(("status_not_checked", STATUS_NOT_CHECKED))
    return answers, notices
