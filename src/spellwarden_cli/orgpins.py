"""The organisation's approved pins as the guard's pin source (engine 1.34.0 spec 12.2 E6, `spellwarden guard --org-pins`).

`spellwarden pins pull --org SLUG` (`pinspull.py`) writes the answer of `GET /api/v1/orgs/{slug}/registry/pins` to `org-pins.json`
of the organisation directory (`statedir.org_state`); `OrgPinSource` reads that file when a guard starts. Each entry holds the
`command_identity` the organisation approved, the `launch_identity` (the identity of the same command without the configuration's
`env` names, the only one a guard can compute from the command it starts, with no environment variable read) and the pin, a format
2 `mcp-tools` item with `definitions`. The source keys by `launch_identity` and looks up
`identity.command_identity(COMMAND, ARGS, {})`; the definitions are compared with the pin as with a lock pin, so a launch that
differs only in its `env` gets approval for nothing the pin does not name.

The file's state, from `generated_at`, `expires_at` (14 days after it) and `hard_expires_at` (90 days after it):

- `org`: before `expires_at`; the pins apply.
- `stale`: from `expires_at` to `hard_expires_at`; the pins still apply (a changed or new definition is still withheld) and the
  guard says at each start how old the file is and how to pull.
- `expired`: from `hard_expires_at`; no pin applies, so the server starts and every definition is withheld.
- `absent`: no file; the same as `expired`.
- `invalid`: a file that does not parse or validate (`OrgPinsInvalid`); the guard ends with exit 2 before it starts the server.

A launch with no pin in the file (or with more than one different pin) starts the server with every definition withheld, as a
launch with no lock pin does. Imports the standard library, `spellwarden_cli.paths` and `spellwarden_scan` only, and reads no
environment variable: the guard is a process of the client's, and its import graph holds no network module
(tests/test_network_boundary.py)."""
from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from spellwarden_scan import identity, pins

from spellwarden_cli import paths

FILE_NAME = "org-pins.json"
FILE_MAX = 10 * 2**20  # the largest file read, as the lock file (`lockread.LOCK_MAX_BYTES`)
PINS_MAX = 5000  # entries in a file: a pins file of an organisation is far smaller, and a file over this is invalid
ORG, STALE, EXPIRED, ABSENT = "org", "stale", "expired", "absent"
STATES = (ORG, STALE, EXPIRED, ABSENT)
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_ORG = re.compile(r"[a-z0-9-]{2,64}")


class OrgPinsInvalid(ValueError):
    """The file exists and cannot be used; the message says why (the guard exits 2, `pins pull` keeps the old file)."""


@dataclass(frozen=True)
class OrgPin:
    command_identity: str
    launch_identity: str
    pin: dict
    approved_at: str


@dataclass(frozen=True)
class OrgPinsFile:
    org: str
    generated_at: datetime
    expires_at: datetime
    hard_expires_at: datetime
    digest: str
    pins: tuple[OrgPin, ...]


def parse_time(value: object, field: str) -> datetime:
    """`2026-12-13T21:00:00Z` as an aware UTC time; anything else (a date only, an offset, a lowercase `t`) is invalid."""
    if not (isinstance(value, str) and _TIME.fullmatch(value)):
        raise OrgPinsInvalid(f"`{field}` is not a UTC time like 2026-12-13T21:00:00Z")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise OrgPinsInvalid(f"`{field}` is not a time") from None


def parse_document(data: object) -> OrgPinsFile:
    """The document of `GET /registry/pins` (also what `org-pins.json` holds). Raises `OrgPinsInvalid` for anything but the
    closed shape: schema 1, an organisation slug, the three times in order, a digest, and at most `PINS_MAX` entries whose
    `pin` `pins.parse_pin` accepts as a format 2 item with `definitions`. The digest is not recomputed here: `pins pull`
    checks it against the JCS of the `pins` member before it writes the file."""
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise OrgPinsInvalid("it is not a pins document of schema 1")
    org = data.get("org")
    if not (isinstance(org, str) and _ORG.fullmatch(org)):
        raise OrgPinsInvalid("`org` is not an organisation slug")
    generated, expires, hard = (parse_time(data.get(name), name) for name in ("generated_at", "expires_at", "hard_expires_at"))
    if not generated <= expires <= hard:
        raise OrgPinsInvalid("`generated_at`, `expires_at` and `hard_expires_at` are not in order")
    digest, rows = data.get("digest"), data.get("pins")
    if not (isinstance(digest, str) and _DIGEST.fullmatch(digest)):
        raise OrgPinsInvalid("`digest` is not 64 lowercase hex digits")
    if not isinstance(rows, list) or len(rows) > PINS_MAX:
        raise OrgPinsInvalid(f"`pins` is not a list of at most {PINS_MAX} entries")
    entries = []
    for row in rows:
        if not (isinstance(row, dict) and all(isinstance(row.get(name), str) and row[name] for name in
                                              ("command_identity", "launch_identity", "approved_at"))
                and isinstance(row.get("pin"), dict)):
            raise OrgPinsInvalid("a pin entry lacks its identities, its approval time or its pin")
        try:
            parsed = pins.parse_pin(row["pin"])
        except pins.PinError as exc:
            raise OrgPinsInvalid(f"a pin of {row['launch_identity'][:80]} does not validate: {exc}") from None
        if parsed.format != 2 or parsed.definitions is None:
            raise OrgPinsInvalid(f"the pin of {row['launch_identity'][:80]} is not a format 2 pin with definitions")
        entries.append(OrgPin(row["command_identity"], row["launch_identity"], row["pin"], row["approved_at"]))
    return OrgPinsFile(org, generated, expires, hard, digest, tuple(entries))


def read_file(directory: str) -> OrgPinsFile | None:
    """`<directory>/org-pins.json` parsed, or None when there is no such file. A file that is a link, too large, not UTF-8 JSON,
    or not a pins document raises `OrgPinsInvalid`; a file that cannot be read for another reason does too."""
    try:
        data, _mode = paths.read_contained(directory, FILE_NAME, max_bytes=FILE_MAX)
    except FileNotFoundError:
        return None
    except (OSError, paths.UnsafePath, paths.TooLarge) as exc:
        raise OrgPinsInvalid(f"{FILE_NAME} cannot be read: {exc}") from None
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise OrgPinsInvalid(f"{FILE_NAME} is not valid JSON") from None
    try:
        return parse_document(document)
    except OrgPinsInvalid as exc:
        raise OrgPinsInvalid(f"{FILE_NAME}: {exc}") from None


def utc_now() -> datetime:
    return datetime.now(UTC)


class OrgPinSource:
    """The guard's pin source over the pins file of `directory` (the state directory). `pin_for(item)` ignores `item`: the pin
    is the one of the launch, found by the `launch_identity` of `command`. After the call `state` is one of `STATES`, `file` the
    parsed file (None when absent), `launch` the launch identity (None when the command has none), `found` whether an entry
    matched, and `ambiguous` whether more than one different pin matched (none is used then). Raises `OrgPinsInvalid` for a file
    that does not validate."""

    def __init__(self, directory: str, command: Sequence[str], *, now: Callable[[], datetime] = utc_now) -> None:
        self.directory = directory
        self.path = os.path.join(directory, FILE_NAME)
        self._command = tuple(command)
        self._now = now
        self.state = ABSENT
        self.file: OrgPinsFile | None = None
        self.launch: str | None = None
        self.found = False
        self.ambiguous = False

    def pin_for(self, item: str | None = None) -> pins.ToolPin | None:  # noqa: ARG002 -- the pin is the launch's, not the item's
        self.launch = identity.command_identity(self._command[0], self._command[1:], {}).identity
        self.file = read_file(self.directory)
        if self.file is None:
            self.state = ABSENT
            return None
        now = self._now()
        self.state = ORG if now < self.file.expires_at else STALE if now < self.file.hard_expires_at else EXPIRED
        if self.state == EXPIRED:
            return None
        matching = [entry for entry in self.file.pins if entry.launch_identity == self.launch] if self.launch else []
        if not matching:
            return None
        first = matching[0].pin
        if any(entry.pin != first for entry in matching[1:]):
            self.ambiguous = True
            return None
        self.found = True
        return pins.parse_pin(first)


__all__ = ["ABSENT", "EXPIRED", "FILE_NAME", "ORG", "STALE", "STATES", "OrgPin", "OrgPinSource", "OrgPinsFile", "OrgPinsInvalid",
           "parse_document", "parse_time", "read_file", "utc_now"]
