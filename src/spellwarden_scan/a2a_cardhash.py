"""The parts of an agent card, their hashes, and the comparison of a card with an approved one (1.47.0).

`card_parts` hashes a parsed card into parts, `card_diff` compares two such sets. A caller keeps the parts of the card it
approved and compares every later card with them. The hashes are stored by others and compared by later releases, so the
format below never changes in place.

- What decides. Only `card_diff` says whether a card changed. `CardParts.digest` names one served card: it is the SHA-256 of
  the RFC 8785 form of the card as served without its `signatures`, so it also moves when a card only spells a member
  another way or lists its skills in another order. `digest != digest` is not "a change", and an equal digest is not "no
  change" (the signer may have changed). It is not the digest of the attestation form `spellwarden-card-v1` either, which
  keeps the `signatures`.
- The parts. Each member of the card, read as a protobuf client reads it (`a2a.read_as_client`), belongs to one part:
  `interfaces` (`supportedInterfaces` and, of a 0.x card, `url`, `preferredTransport`, `additionalInterfaces`), `security`
  (`securitySchemes`, `securityRequirements`, `security`), `extensions` (`capabilities.extensions`), a `skill:` part for each
  skill id, and `card` for every other member, also one that no specification names. The whole card is read, never the capped
  collections the rules judge: the skills after the 500th, in the card's order, are the part `skills_rest`. `signatures` is
  in no part: `signer` holds what the signature check found, its status and the thumbprints of the keys that verified.
- The key of a skill is `skill:<id>` for an id of 1 to 64 characters of `[A-Za-z0-9._-]`, else `skill:#` and the first 16 hex
  of the id's SHA-256, and `skill:#none` for every entry without a string id. Entries with one key are hashed together in the
  card's order. A card of any shape has at most 506 parts.
- What is no change. The order of an object's members, of the skills up to the 500th and of the skills after it; the
  spelling of a string or a number; a member under its proto field name (`security_requirements`). The order inside any
  other array is a change: a client takes the first interface it can use. A card without `skills` and one with an empty
  list both have no skill.
- A member spelled twice. A client keeps one spelling, and another client the other, so the value the view leaves out is
  hashed beside the kept one, with its pointer: the pointer of the object it sits in, as the view has it, and the spelling as
  served. For a skill it starts at the skill's entry, after the entry's place in the part when the part holds several.
- The signer. It is left out when nobody checked the signatures or when a key set that could verify them was not read: an
  outage says nothing about the card. A comparison in which a side has no `signer` names it in `not_judged`, never as a change:
  the card names its own key sets, so a new signer beside one that cannot be read must not look like the approved signer.
- The hash of a part: SHA-256 hex of `PART_PREFIX` and the RFC 8785 form of `{"value": material}`, with a second member
  `dropped`, the sorted list of `[pointer, value]`, when a member of the part is spelled twice. A form RFC 8785 refuses
  here (an integer above 2**53, a number that overflows a double) is hashed as `PART_TEXT_PREFIX` and its sorted-key compact
  JSON text: there `1` and `1.0` are two values, which can report a change too many and hides none.
- One limit. Two number literals that both overflow a double (`1e999` and `2e999`) are one value to the reader of the card,
  which has lost the literal before this module sees it, so a change from one to the other is in no part and not in the
  digest. Two literals with a fraction or an exponent that name one double (`0.1` and `0.10000000000000000001`) are one value
  the same way.

Pure and linear in the size of the card."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from spellwarden_scan._json import Obj
from spellwarden_scan.a2a import CAPS, AgentCardDocument, ProtoAlias, capped, pointer_of, read_as_client
from spellwarden_scan.jcs import JcsError, jcs_canonicalize
from spellwarden_scan.model import SignatureOutcome

__all__ = ["PART_KINDS", "CardDiff", "CardParts", "card_diff", "card_parts", "skill_ids"]

PART_KINDS = ("card", "interfaces", "security", "skill", "extensions", "signer")
PART_PREFIX = b"spellwarden-card-part-v1\x00"
PART_TEXT_PREFIX = b"spellwarden-card-part-text-v1\x00"
CARD_TEXT_PREFIX = b"spellwarden-card-text-v1\x00"  # the canonical form of the whole card has no prefix
_INTERFACES = ("supportedInterfaces", "url", "preferredTransport", "additionalInterfaces")
_SECURITY = ("securitySchemes", "securityRequirements", "security")
_PLAIN_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_NO_ID = "skill:#none"
_REST = "skills_rest"
_ORDER = {key: at for at, key in enumerate(("card", "interfaces", "security", "extensions", "signer", _REST))}

# One spelling the client's view leaves out: its pointer and its value as served.
_Dropped = tuple[str, object]


@dataclass(frozen=True)
class CardParts:
    """`digest` names the card as served; `parts` is the hash of each part by its key. Both are lower-case SHA-256 hex, and two
    stored values make a `CardParts` again."""
    digest: str
    parts: dict[str, str]


@dataclass(frozen=True)
class CardDiff:
    """The part keys that differ, each of the first three in one order: `card`, `interfaces`, `security`, `extensions`, `signer`,
    `skills_rest`, then the skills by key. `not_judged` names what was not compared: `("signer",)` when a side has no `signer`
    part, else empty. Only when all four are empty did the comparison cover the whole card and find no change."""
    changed: tuple[str, ...]
    added: tuple[str, ...]
    removed: tuple[str, ...]
    not_judged: tuple[str, ...]


def card_parts(document: AgentCardDocument, signatures: Sequence[SignatureOutcome] | None = None) -> CardParts:
    """The parts of one card. `signatures` are the outcomes of the signature check, which the engine never does itself; without
    them, or when a key set was not read, there is no `signer` part. Raises ValueError for a card that could not be read: an
    empty set of parts would look like a card that lost everything."""
    card = _read(document)
    dropped = _dropped_of(document)
    capabilities = card.get("capabilities")
    rest = {name: value for name, value in card.items() if name not in (*_INTERFACES, *_SECURITY, "signatures")}
    extensions = {}
    if isinstance(capabilities, dict):
        rest["capabilities"] = {name: value for name, value in capabilities.items() if name != "extensions"}
        extensions = {name: value for name, value in capabilities.items() if name == "extensions"}
    if isinstance(card.get("skills"), list):
        del rest["skills"]
    parts = {
        "card": _part_hash(rest, dropped.get("card", ())),
        "interfaces": _part_hash({name: card[name] for name in _INTERFACES if name in card}, dropped.get("interfaces", ())),
        "security": _part_hash({name: card[name] for name in _SECURITY if name in card}, dropped.get("security", ())),
        "extensions": _part_hash(extensions),
        **_skill_parts(card.get("skills"), dropped),
    }
    signer = _signer(document, signatures)
    if signer is not None:
        parts["signer"] = _part_hash(signer)
    served = {name: value for name, value in document.root.items() if name != "signatures"}
    return CardParts(_hash(served, b"", CARD_TEXT_PREFIX), parts)


def card_diff(baseline: CardParts, current: CardParts) -> CardDiff:
    """What `current` has changed, added and removed against `baseline`. A `signer` that a side lacks was not judged there: it is
    in none of the three, and `not_judged` names it."""
    before, after = baseline.parts, current.parts
    not_judged = () if "signer" in before and "signer" in after else ("signer",)
    if not_judged:
        before, after = ({key: value for key, value in side.items() if key != "signer"} for side in (before, after))
    return CardDiff(changed=_in_order(key for key in after if key in before and after[key] != before[key]),
                    added=_in_order(after.keys() - before.keys()), removed=_in_order(before.keys() - after.keys()),
                    not_judged=not_judged)


def skill_ids(document: AgentCardDocument) -> dict[str, str]:
    """The id as the card writes it, by part key, for the first 500 skills with a string id: what a hashed key stands for. Raises
    ValueError as `card_parts` does."""
    ids: dict[str, str] = {}
    for entry in capped(_read(document).get("skills"), "skills"):
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            ids.setdefault(_skill_key(entry), entry["id"])
    return ids


def _read(document: AgentCardDocument) -> Obj:
    if document.root is None:
        raise ValueError(f"the card could not be read: {document.error}")
    return read_as_client(document)


def _in_order(keys: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(keys, key=lambda key: (_ORDER.get(key, len(_ORDER)), key)))


def _hash(value: object, prefix: bytes, text_prefix: bytes) -> str:
    try:
        preimage = prefix + jcs_canonicalize(value)
    except JcsError:
        preimage = text_prefix + json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(preimage).hexdigest()


def _part_hash(material: object, dropped: Sequence[_Dropped] = ()) -> str:
    preimage = {"value": material}
    if dropped:
        preimage["dropped"] = [list(item) for item in sorted(dropped, key=lambda item: item[0])]
    return _hash(preimage, PART_PREFIX, PART_TEXT_PREFIX)


def _skill_key(entry: object) -> str:
    skill_id = entry.get("id") if isinstance(entry, dict) else None
    if not isinstance(skill_id, str):
        return _NO_ID
    if _PLAIN_ID.fullmatch(skill_id):
        return f"skill:{skill_id}"
    return "skill:#" + hashlib.sha256(skill_id.encode("utf-8")).hexdigest()[:16]


def _skill_parts(skills: object, dropped: dict[str | int, list[_Dropped]]) -> dict[str, str]:
    if not isinstance(skills, list):
        return {}
    judged = CAPS["skills"]
    places: dict[str, list[int]] = {}
    for index, entry in enumerate(skills[:judged]):
        places.setdefault(_skill_key(entry), []).append(index)
    parts = {}
    for key, indexes in places.items():
        if len(indexes) == 1:
            left_out = dropped.get(indexes[0], [])
        else:  # the pointer starts with the entry's place in the part: which of them has the spelling is a fact of the card
            left_out = [(pointer_of(place) + pointer, value)
                        for place, index in enumerate(indexes) for pointer, value in dropped.get(index, ())]
        parts[key] = _part_hash([skills[index] for index in indexes], left_out)
    if len(skills) > judged:
        parts[_REST] = _part_hash(sorted(_part_hash(skills[index], dropped.get(index, ()))
                                         for index in range(judged, len(skills))))
    return parts


def _signer(document: AgentCardDocument, signatures: Sequence[SignatureOutcome] | None) -> dict | None:
    # Here, not at the top: importing `rules.a2a` closes a circle through `scan`, as in `scan.evaluate_agent_card`.
    from spellwarden_scan.rules.a2a import signature_status_of

    if signatures is None or any(one.outcome == "key_unavailable" and one.detail != "no_key_source" for one in signatures):
        return None
    served = document.root.get("signatures")
    return {"status": signature_status_of(signatures, signed=isinstance(served, list) and bool(served)),
            "thumbprints": sorted({one.key_thumbprint for one in signatures if one.key_thumbprint is not None})}


def _dropped_of(document: AgentCardDocument) -> dict[str | int, list[_Dropped]]:
    """The spellings the client's view leaves out, by the part they belong to, a skill by its index in `skills`. A pointer is that
    of the object in the view and the spelling as served, so another spelling of an object around it is no change; for a skill
    it starts at the entry, so another place of the skill is none. One pass over the aliases: a card can hold tens of
    thousands."""
    found: dict[str | int, list[_Dropped]] = {}
    for alias in document.aliases:
        if alias.outcome == "alias_only":
            continue
        node: object = document.root
        for step in _steps(alias.pointer)[:-1]:
            node = node[int(step)] if isinstance(node, list) else node[step]
        name = _dropped_name(alias, node)
        inside = alias.view_pointer.rpartition("/")[0]
        member, *deeper = _steps(alias.view_pointer)
        if member == "skills":
            part: str | int = int(deeper[0])
            inside = inside.removeprefix(pointer_of("skills", part))
        else:
            part = "interfaces" if member in _INTERFACES else "security" if member in _SECURITY else "card"
        found.setdefault(part, []).append((inside + pointer_of(name), node[name]))
    return found


def _dropped_name(alias: ProtoAlias, node: Obj) -> str:
    """Which of the two spellings of a doubled member in `node` the view left out: the snake_case one of a 0.x member, else the
    earlier one (`a2a.client_view`)."""
    if alias.legacy:
        return alias.alias
    return next(name for name in node if name in (alias.alias, alias.name))


def _steps(pointer: str) -> list[str]:
    return [step.replace("~1", "/").replace("~0", "~") for step in pointer.split("/")[1:]]
