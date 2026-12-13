"""The `guard` block of the workstation upload (engine 1.34.0 spec 12.2 E7, hosted spec 4.4): what the guards of this device
withheld (`guardreport.py` wrote one line for each), and the state of the organisation pins file the device holds.

    {"events": [{"identity", "item", "kind", "key", "reason", "pin", "first_at", "last_at", "count"}, ...],
     "events_total": N, "torn": N, "pins": {"digest", "fetched_at", "expires_at", "hard_expires_at"} | null}

`collect` renames the spool `guard-events.jsonl` to `guard-events.merging`, waits 2 seconds so a line a guard was writing when it
was renamed completes (each line is one `write` to a file opened by name, so the wait covers the longest write), folds it into
`guard-events.uploading` (which a failed upload left, or which is new), and reads that. Each valid line is one event; a line that
does not parse or is not of the shape of `guardreport` is `torn` (a crash cut it, or another program wrote it). Events are
aggregated by `(identity, item, kind, key, reason, pin)` into a count with the first and last time; at most `EVENTS_MAX` groups
are sent, the newest by `last_at` kept; `events_total` counts every event that happened, the listed ones, the ones cut and
the ones an `overflow` line says a full spool could not hold. `pins.digest` is the SHA-256 of the JCS of the `pins` member of the
file on disk, never the file's own `digest` field, so the server can tell a file it never served; `fetched_at` is the file's
modification time. A device without a valid pins file sends `pins: null`.

The spool is deleted only after the server answered `200` (`Collected.commit`); on any other outcome `rollback` leaves the events
for the next upload (the spool is renamed back when no guard has written a new one since, else `guard-events.uploading` stays and
is read first). Never raises."""
from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from spellwarden_scan.jcs import JcsError, jcs_canonicalize

from spellwarden_cli import guardreport, orgpins

UPLOADING = "guard-events.uploading"
MERGING = "guard-events.merging"
EVENTS_MAX = 500
WAIT_SECONDS = 2.0
READ_MAX = 8 * 2**20  # the spool is at most 2 MiB; a leftover that grew past this is read in part and the rest is torn
KINDS = ("tools", "prompts", "resources", "resource_templates", "instructions")
PIN_STATES = ("org", "stale", "expired", "absent")
_FIELDS = ("identity", "kind", "key", "reason", "pin")


@dataclass
class Collected:
    """What `collect` read: `block` is the `guard` member; `commit` deletes the spool files after a `200`, `rollback` keeps
    them."""
    block: dict
    directory: str
    done: bool = False

    def commit(self) -> None:
        self.done = True
        for name in (UPLOADING, MERGING):
            _remove(os.path.join(self.directory, name))

    def rollback(self) -> None:
        """Gives the events back to the guards' own file when no guard has started a new one, else leaves `UPLOADING` to be read
        first by the next upload."""
        spool, uploading = os.path.join(self.directory, guardreport.FILE_NAME), os.path.join(self.directory, UPLOADING)
        if not os.path.exists(spool) and os.path.exists(uploading):
            try:
                os.replace(uploading, spool)
            except OSError:
                pass


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _read(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read(READ_MAX)
    except OSError:
        return b""


def _fold(directory: str, sleep: Callable[[float], None]) -> bytes:
    """Moves the spool into `UPLOADING` and returns all of its bytes. Steps that a crash can interrupt leave the bytes in a file
    the next call folds first (`MERGING`, `UPLOADING`)."""
    spool = os.path.join(directory, guardreport.FILE_NAME)
    merging, uploading = os.path.join(directory, MERGING), os.path.join(directory, UPLOADING)
    if os.path.exists(merging):  # a fold that a crash cut: its bytes belong to the leftover
        _append(uploading, _read(merging))
        _remove(merging)
    if os.path.exists(spool):
        try:
            os.replace(spool, merging)
        except OSError:
            return _read(uploading)
        sleep(WAIT_SECONDS)  # a guard that had the file open finishes its write
        _append(uploading, _read(merging))
        _remove(merging)
    return _read(uploading)


def _append(path: str, data: bytes) -> None:
    if not data:
        return
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    except OSError:
        return
    try:
        os.write(fd, data)
    except OSError:
        pass
    finally:
        os.close(fd)


def _valid(event: object) -> bool:
    return (isinstance(event, dict) and event.get("v") == 1 and isinstance(event.get("at"), str)
            and all(isinstance(event.get(name), str) for name in _FIELDS) and event["kind"] in KINDS
            and event["pin"] in PIN_STATES and (event.get("item") is None or isinstance(event["item"], str)))


def aggregate(data: bytes) -> tuple[list[dict], int, int]:
    """`(groups, events_total, torn)` of the bytes of a spool. A line is torn when it does not parse as one JSON object of the
    documented shape (a line cut by a crash, a partial last line, another program's text); an `overflow` line adds its count to
    `events_total` and lists nothing."""
    groups: dict[tuple, dict] = {}
    total = torn = 0
    for raw in data.split(b"\n"):
        if not raw.strip():
            continue
        try:
            event = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            torn += 1
            continue
        overflow = isinstance(event, dict) and event.get("kind") == "overflow" and event.get("v") == 1
        if overflow and type(event.get("count")) is int:
            total += max(0, event["count"])
            continue
        if not _valid(event):
            torn += 1
            continue
        key = (event["identity"], event.get("item"), event["kind"], event["key"], event["reason"], event["pin"])
        group = groups.get(key)
        total += 1
        if group is None:
            groups[key] = {"identity": key[0], "item": key[1], "kind": key[2], "key": key[3], "reason": key[4], "pin": key[5],
                           "first_at": event["at"], "last_at": event["at"], "count": 1}
        else:
            group["count"] += 1
            group["first_at"], group["last_at"] = min(group["first_at"], event["at"]), max(group["last_at"], event["at"])
    ordered = sorted(groups.values(), key=lambda g: (g["last_at"], g["identity"], g["item"] or "", g["kind"], g["key"],
                                                      g["reason"], g["pin"]))
    return ordered, total, torn


def pins_state(directory: str) -> dict | None:
    """`{digest, fetched_at, expires_at, hard_expires_at}` of the pins file on disk, or None when there is none or it does not
    validate. The digest is computed from the file's `pins` member."""
    try:
        document = orgpins.read_file(directory)
    except orgpins.OrgPinsInvalid:
        return None
    if document is None:
        return None
    try:
        rows = json.loads(_read(os.path.join(directory, orgpins.FILE_NAME)).decode("utf-8"))["pins"]
        digest = hashlib.sha256(jcs_canonicalize(rows)).hexdigest()
        fetched = datetime.fromtimestamp(os.stat(os.path.join(directory, orgpins.FILE_NAME)).st_mtime, UTC)
    except (OSError, UnicodeDecodeError, ValueError, KeyError, JcsError):
        return None
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    return {"digest": digest, "fetched_at": fetched.strftime(stamp), "expires_at": document.expires_at.strftime(stamp),
            "hard_expires_at": document.hard_expires_at.strftime(stamp)}


def collect(directory: str, *, sleep: Callable[[float], None] = time.sleep) -> Collected:
    """The `guard` block for an upload, and the means to delete or keep what it holds (see the module docstring)."""
    groups, total, torn = aggregate(_fold(directory, sleep))
    block = {"events": groups[-EVENTS_MAX:], "events_total": total, "torn": torn, "pins": pins_state(directory)}
    return Collected(block, directory)


def shrink(block: dict) -> bool:
    """Halves the listed events (the oldest go first) so a body fits its cap; False when none is left to drop."""
    if not block["events"]:
        return False
    block["events"] = block["events"][len(block["events"]) // 2:] if len(block["events"]) > 1 else []
    return True


__all__ = ["EVENTS_MAX", "MERGING", "UPLOADING", "WAIT_SECONDS", "Collected", "aggregate", "collect", "pins_state", "shrink"]
