"""The `mcp-tools` pins of `.spellwarden/lock.json` as data (engine 1.31.0 spec 3.4, 4.2). Pure (tests/test_pure.py).

Format 1 (scanner 1.15.0, written by `lock --probe`): `{"kind": "mcp-tools", "path", "format": 1, "kinds": {kind: hash}}`, one
`toolhash` kind hash per list read in full. Format 2 (scanner 1.31.0, written by `lock --approve` for a stdio server): the same
`kinds` plus `items`, for each pinned kind the `[key, item hash]` pairs of its definitions sorted by key then hash, from which
`kinds[kind]` is computed again exactly as `toolhash` computes a kind hash (`toolhash.pairs_hash`), so the reader can check
the pin's integrity. Since security flag 2 (decision D32 amended) a format 2 item written by `lock --approve` also holds
`definitions`: for each pinned kind but `instructions`, the `[key, definition hash]` pairs of its definitions, sorted, where the
definition hash (`toolhash.definition_hash`) covers the whole object the server sent (a tool's title, annotations, output
schema, `_meta` and every other member); its keys must be exactly the keys of `items` of that kind, as many times. `kinds` and
`items` are unchanged by it, so `kinds` still equals the probe's kind hash and a remote pin and a local pin agree on it. `scan
--probe --locked` compares `kinds` of both formats; `spellwarden guard` compares each definition with `items` and `definitions`
(`definition_verdict`), and a format 1 pin, or a format 2 pin without `definitions`, as one list (`list_verdict`)."""
from __future__ import annotations

import json
import re
from bisect import bisect_left
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from spellwarden_scan import mcp_entries, toolhash
from spellwarden_scan.jcs import JcsError

PIN_KIND = "mcp-tools"
FORMATS = (1, 2)
MAX_PAIRS = 10_000
LOCK_VERSION = 1
APPROVED, CHANGED, NEW = "approved", "changed", "new"
# Security flag 2: the members the probe hashes are approved, and some other member of the definition differs.
OTHER = "other"
OBJECT_KINDS = ("tools", "prompts", "resources", "resource_templates")
_BUILDERS = {"tools": mcp_entries.tool_info, "prompts": mcp_entries.prompt_info, "resources": mcp_entries.resource_info,
             "resource_templates": mcp_entries.template_info}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SURROGATE = re.compile("[\ud800-\udfff]")


class PinError(ValueError):
    """An `mcp-tools` item, or a lock document, that cannot be used; the message says why."""


@dataclass(frozen=True)
class ToolPin:
    """One pin. `items` is None for format 1; for format 2 it holds, in `toolhash.KINDS` order, each pinned kind's sorted
    `(key, item hash)` pairs. `definitions` holds each pinned kind's sorted `(key, definition hash)` pairs but `instructions`'s,
    for a format 2 item that has them; None otherwise (format 1, and a format 2 item without them, which the guard compares as
    one list)."""
    path: str
    format: int
    kinds: Mapping[str, str]
    items: Mapping[str, tuple[tuple[str, str], ...]] | None
    definitions: Mapping[str, tuple[tuple[str, str], ...]] | None = None


def _key_of(kind: str, key: str) -> bool:
    prefix = toolhash.KIND_OF_KEY_PREFIX[kind]
    return key == prefix if kind == "instructions" else key.startswith(prefix)


def _sorted_pairs(path: str, kind: str, value: object, member: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list) or len(value) > MAX_PAIRS:
        raise PinError(f"the {kind} {member} of {path} are not a list of at most {MAX_PAIRS:,} pairs")
    pairs: list[tuple[str, str]] = []
    for pair in value:
        if not (isinstance(pair, list) and len(pair) == 2 and all(isinstance(part, str) for part in pair)
                and _key_of(kind, pair[0]) and _SHA256.fullmatch(pair[1])):
            raise PinError(f"the {kind} {member} of {path} hold an entry that is not a [key, sha256] pair of that kind")
        if _SURROGATE.search(pair[0]):  # 1.31.0 review m1: no definition read gives such a key, and JCS cannot encode it
            raise PinError(f"the {kind} {member} of {path} hold a key with a lone surrogate")
        pairs.append((pair[0], pair[1]))
    if pairs != sorted(pairs):
        raise PinError(f"the {kind} {member} of {path} are not sorted by key and hash")
    return tuple(pairs)


def _pairs(path: str, kind: str, value: object, expected: str) -> tuple[tuple[str, str], ...]:
    pairs = _sorted_pairs(path, kind, value, "items")
    try:
        digest = toolhash.pairs_hash(pairs)
    except JcsError as exc:  # review m1: a refusal of the hash is a pin that cannot be used, for every reader
        raise PinError(f"the {kind} items of {path} cannot be hashed") from exc
    if digest != expected:
        raise PinError(f"the {kind} items of {path} do not give its kind hash")
    return pairs


def _definitions(path: str, value: object, items: Mapping[str, tuple[tuple[str, str], ...]]
                 ) -> dict[str, tuple[tuple[str, str], ...]]:
    """The `definitions` of a format 2 item: exactly the pinned kinds but `instructions`, each the sorted pairs of a list whose
    keys are those of `items` of that kind, as many times (the integrity check of security flag 2)."""
    expected = [kind for kind in OBJECT_KINDS if kind in items]
    if not isinstance(value, dict) or set(value) != set(expected):
        raise PinError(f"the mcp-tools item of {path} does not hold the definitions of exactly the kinds it pins")
    parsed = {}
    for kind in expected:
        pairs = _sorted_pairs(path, kind, value[kind], "definitions")
        if [key for key, _digest in pairs] != [key for key, _digest in items[kind]]:
            raise PinError(f"the {kind} definitions of {path} do not name the definitions of its items")
        parsed[kind] = pairs
    return parsed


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
        if "definitions" in item:
            raise PinError(f"the mcp-tools item of {path} is of format 1 and holds definitions")
        return ToolPin(path=path, format=1, kinds=dict(kinds), items=None)
    if not all(_SHA256.fullmatch(value) for value in kinds.values()):
        raise PinError(f"the mcp-tools item of {path} holds a kind hash that is not 64 lowercase hex digits")
    items = item.get("items")
    if not isinstance(items, dict) or set(items) != set(kinds):
        raise PinError(f"the mcp-tools item of {path} does not hold the items of exactly the kinds it pins")
    parsed = {kind: _pairs(path, kind, items[kind], kinds[kind]) for kind in toolhash.KINDS if kind in kinds}
    definitions = _definitions(path, item["definitions"], parsed) if "definitions" in item else None
    return ToolPin(path=path, format=2, kinds=dict(kinds), items=parsed, definitions=definitions)


def definition_pairs(kind: str, entries: Iterable[object]) -> tuple[tuple[str, str], ...]:
    """The sorted `(key, definition hash)` pairs of the entries of one list of `kind` (one of OBJECT_KINDS), as `lock
    --approve` writes them into `definitions`. Raises PinError for an entry without its name or address, with a hashed member
    of the wrong type (`mcp_entries.well_typed`) or that cannot be serialised."""
    pairs = []
    for entry in entries:
        info = _BUILDERS[kind](entry, mcp_entries.NO_CAPS)
        digest = toolhash.definition_hash(entry)
        if info is None or digest is None or not mcp_entries.well_typed(kind, entry):
            raise PinError(f"one of the {kind.replace('_', ' ')} cannot be read: no name or address, a member of the wrong "
                           "type, or a value that cannot be serialised")
        pairs.append((toolhash.listed_item(kind, info).key, digest))
    return tuple(sorted(pairs))


def approved_pin_item(path: str, listing: toolhash.ToolListing,
                      definitions: Mapping[str, Iterable[tuple[str, str]]] | None = None) -> dict:
    """The format 2 item of a listing whose kinds were all read whole and uncut (spec 6.9 step 7), with `definitions` (the
    `definition_pairs` of each kind of the listing but `instructions`) when given, as `lock --approve` always gives them; an
    item without them is compared by the guard as one list. Raises PinError for an empty listing, a kind read in part or cut,
    a kind of more than MAX_PAIRS definitions, or definitions that do not match the listing."""
    if not listing.kinds:
        raise PinError(f"nothing of {path} was read")
    for kind, listed in listing.kinds.items():
        if not listed.complete:
            raise PinError(f"the {kind} of {path} were not read whole")
        if len(listed.items) > MAX_PAIRS:
            raise PinError(f"the {kind} of {path} are more than {MAX_PAIRS:,}")
    item = {"kind": PIN_KIND, "path": path, "format": 2,
            "kinds": {kind: listed.hash for kind, listed in listing.kinds.items()},
            "items": {kind: [[entry.key, entry.hash] for entry in listed.items] for kind, listed in listing.kinds.items()}}
    if definitions is not None:
        item["definitions"] = {kind: [list(pair) for pair in sorted(definitions.get(kind, ()))]
                               for kind in OBJECT_KINDS if kind in listing.kinds}
        try:
            parse_pin(item)
        except PinError as exc:
            raise PinError(f"the definitions of {path} do not match what was read: {exc}") from exc
    return item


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


def _holds(pairs: tuple[tuple[str, str], ...], wanted: tuple[str, str]) -> bool:
    index = bisect_left(pairs, wanted)
    return index < len(pairs) and pairs[index] == wanted


def definition_verdict(pin: ToolPin, kind: str, item: toolhash.ListedItem, definition: str | None = None) -> str:
    """For a format 2 pin with `definitions` (and for `instructions`, which has none, any format 2 pin): APPROVED when
    `(item.key, item.hash)` is among the pinned pairs of `kind` and, but for `instructions`, `(item.key, definition)` (the
    whole definition's `toolhash.definition_hash`) among its `definitions`; OTHER when the first holds and the second does not
    (only members the probe does not hash changed); CHANGED when the key is there with other item hashes only; NEW otherwise
    (and for every item of a kind the pin does not hold). Raises ValueError for a pin, or a definition, it cannot judge so."""
    if pin.items is None or (kind != "instructions" and (pin.definitions is None or definition is None)):
        raise ValueError("definition_verdict needs a format 2 pin with definitions, and the definition's hash")
    pairs = pin.items.get(kind) or ()
    if _holds(pairs, (item.key, item.hash)):
        if kind == "instructions" or _holds(pin.definitions.get(kind) or (), (item.key, definition)):
            return APPROVED
        return OTHER
    first = bisect_left(pairs, (item.key, ""))
    return CHANGED if first < len(pairs) and pairs[first][0] == item.key else NEW


def list_verdict(pin: ToolPin, kind: str, items: Iterable[toolhash.ListedItem]) -> str:
    """For any pin, the definitions of one kind as one list: APPROVED when their kind hash equals the pinned one, CHANGED when
    it differs, NEW when the pin holds no hash of `kind` (plan decision P12)."""
    pinned = pin.kinds.get(kind)
    if pinned is None:
        return NEW
    return APPROVED if toolhash.pairs_hash(sorted((item.key, item.hash) for item in items)) == pinned else CHANGED
