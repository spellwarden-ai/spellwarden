"""The `mcp-tools` pins of `.spellwarden/lock.json` as data (engine 1.31.0 spec 3.4, 4.2). Pure (tests/test_pure.py).

Format 1 (scanner 1.15.0, written by `lock --probe`): `{"kind": "mcp-tools", "path", "format": 1, "kinds": {kind: hash}}`, one
`toolhash` kind hash per list read in full. Format 2 (scanner 1.31.0, written by `lock --approve` for a stdio server): the same
`kinds` plus `items`, for each pinned kind the `[key, item hash]` pairs of its definitions sorted by key then hash, from which
`kinds[kind]` is computed again exactly as `toolhash` computes a kind hash (`toolhash.pairs_hash`), so the reader can check
the pin's integrity. `scan --probe --locked` compares `kinds` of both formats; `spellwarden guard` compares each definition
with `items` (`definition_verdict`), and a format 1 pin as one list (`list_verdict`)."""
from __future__ import annotations

import json
import re
from bisect import bisect_left
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from spellwarden_scan import toolhash

PIN_KIND = "mcp-tools"
FORMATS = (1, 2)
MAX_PAIRS = 10_000
LOCK_VERSION = 1
APPROVED, CHANGED, NEW = "approved", "changed", "new"
_SHA256 = re.compile(r"[0-9a-f]{64}")


class PinError(ValueError):
    """An `mcp-tools` item, or a lock document, that cannot be used; the message says why."""


@dataclass(frozen=True)
class ToolPin:
    """One pin. `items` is None for format 1; for format 2 it holds, in `toolhash.KINDS` order, each pinned kind's sorted
    `(key, item hash)` pairs."""
    path: str
    format: int
    kinds: Mapping[str, str]
    items: Mapping[str, tuple[tuple[str, str], ...]] | None


def _key_of(kind: str, key: str) -> bool:
    prefix = toolhash.KIND_OF_KEY_PREFIX[kind]
    return key == prefix if kind == "instructions" else key.startswith(prefix)


def _pairs(path: str, kind: str, value: object, expected: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list) or len(value) > MAX_PAIRS:
        raise PinError(f"the {kind} items of {path} are not a list of at most {MAX_PAIRS:,} pairs")
    pairs: list[tuple[str, str]] = []
    for pair in value:
        if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(part, str) for part in pair)
                and _key_of(kind, pair[0]) and _SHA256.fullmatch(pair[1])):
            raise PinError(f"the {kind} items of {path} hold an entry that is not a [key, sha256] pair of that kind")
        pairs.append((pair[0], pair[1]))
    if pairs != sorted(pairs):
        raise PinError(f"the {kind} items of {path} are not sorted by key and hash")
    if toolhash.pairs_hash(pairs) != expected:
        raise PinError(f"the {kind} items of {path} do not give its kind hash")
    return tuple(pairs)


def parse_pin(item: Mapping) -> ToolPin:
    """The pin an `mcp-tools` item holds. Format 1 exactly as 1.30.0 accepted it (a non-empty `kinds` of known kinds with
    string values, other keys ignored); format 2 as the module docstring says, every kind hash 64 lowercase hex digits,
    `items` naming exactly the kinds of `kinds`, at most MAX_PAIRS pairs a kind. Anything else raises PinError."""
    path, version, kinds = item.get("path"), item.get("format"), item.get("kinds")
    if not isinstance(path, str):
        raise PinError("an mcp-tools item has no path")
    if type(version) is not int or version not in FORMATS:
        raise PinError(f"the mcp-tools item of {path} is not of format 1 or 2")
    if not (isinstance(kinds, dict) and kinds
            and all(kind in toolhash.KINDS and isinstance(value, str) for kind, value in kinds.items())):
        raise PinError(f"the mcp-tools item of {path} has no kinds, or a kind that is not one of {', '.join(toolhash.KINDS)}")
    if version == 1:
        return ToolPin(path=path, format=1, kinds=dict(kinds), items=None)
    if not all(_SHA256.fullmatch(value) for value in kinds.values()):
        raise PinError(f"the mcp-tools item of {path} holds a kind hash that is not 64 lowercase hex digits")
    items = item.get("items")
    if not isinstance(items, dict) or set(items) != set(kinds):
        raise PinError(f"the mcp-tools item of {path} does not hold the items of exactly the kinds it pins")
    parsed = {kind: _pairs(path, kind, items[kind], kinds[kind]) for kind in toolhash.KINDS if kind in kinds}
    return ToolPin(path=path, format=2, kinds=dict(kinds), items=parsed)


def approved_pin_item(path: str, listing: toolhash.ToolListing) -> dict:
    """The format 2 item of a listing whose kinds were all read whole and uncut (spec 6.9 step 7). Raises PinError for an
    empty listing, a kind read in part or cut, or a kind of more than MAX_PAIRS definitions."""
    if not listing.kinds:
        raise PinError(f"nothing of {path} was read")
    for kind, listed in listing.kinds.items():
        if not listed.complete:
            raise PinError(f"the {kind} of {path} were not read whole")
        if len(listed.items) > MAX_PAIRS:
            raise PinError(f"the {kind} of {path} are more than {MAX_PAIRS:,}")
    return {"kind": PIN_KIND, "path": path, "format": 2,
            "kinds": {kind: listed.hash for kind, listed in listing.kinds.items()},
            "items": {kind: [[entry.key, entry.hash] for entry in listed.items] for kind, listed in listing.kinds.items()}}


def read_pins(lock_bytes: bytes) -> tuple[ToolPin, ...]:
    """The pins of a lock document's bytes, in the document's order, for a library caller (the export of plan 2). Raises
    PinError for bytes that are not a lock of version 1, or for a pin `parse_pin` refuses."""
    try:
        document = json.loads(lock_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PinError("the lock file is not valid JSON") from exc
    if (not isinstance(document, dict) or type(document.get("lock_version")) is not int
            or document["lock_version"] != LOCK_VERSION or not isinstance(document.get("items"), list)):
        raise PinError(f"the lock file is not a lock file of version {LOCK_VERSION}")
    return tuple(parse_pin(item) for item in document["items"] if isinstance(item, dict) and item.get("kind") == PIN_KIND)


def definition_verdict(pin: ToolPin, kind: str, item: toolhash.ListedItem) -> str:
    """For a format 2 pin: APPROVED when `(item.key, item.hash)` is among the pinned pairs of `kind`, CHANGED when the key is
    there with other hashes only, NEW otherwise (and for every item of a kind the pin does not hold). Raises ValueError for a
    format 1 pin."""
    if pin.items is None:
        raise ValueError("definition_verdict needs a format 2 pin")
    pairs = pin.items.get(kind) or ()
    wanted = (item.key, item.hash)
    index = bisect_left(pairs, wanted)
    if index < len(pairs) and pairs[index] == wanted:
        return APPROVED
    first = bisect_left(pairs, (item.key, ""))
    return CHANGED if first < len(pairs) and pairs[first][0] == item.key else NEW


def list_verdict(pin: ToolPin, kind: str, items: Iterable[toolhash.ListedItem]) -> str:
    """For any pin, the definitions of one kind as one list: APPROVED when their kind hash equals the pinned one, CHANGED when
    it differs, NEW when the pin holds no hash of `kind` (plan decision P12)."""
    pinned = pin.kinds.get(kind)
    if pinned is None:
        return NEW
    return APPROVED if toolhash.pairs_hash(sorted((item.key, item.hash) for item in items)) == pinned else CHANGED
