"""1.47.0: the parts of an agent card and their comparison (`spellwarden_scan.a2a_cardhash`). Every card goes through
`parse_agent_card`, so the client's view and the doubled spellings are the real ones."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import string
import time

import pytest
from a2a_cards import card_bytes, clean_card, spec_card
from a2a_rule_cases import outcome, signed_card

from spellwarden_scan.a2a import parse_agent_card
from spellwarden_scan.a2a_cardhash import PART_KINDS, CardDiff, CardParts, card_diff, card_parts, skill_ids
from spellwarden_scan.a2a_proto import LEGACY, PROTO_NAMES
from spellwarden_scan.jcs import jcs_canonicalize

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
SAME = CardDiff((), (), (), ())
FIXED = {"card", "interfaces", "security", "extensions"}
EXTENSION = {"uri": "https://example.com/ext", "params": {"limit": 1, "name": "A"}}
A, B = "A" * 43, "B" * 43  # two thumbprints


def doc(card: dict | bytes):
    document = parse_agent_card("agent-card.json", card if isinstance(card, bytes) else card_bytes(card))
    assert document.error is None, document.error
    return document


def parts(card: dict | bytes, signatures=None) -> CardParts:
    found = card_parts(doc(card), signatures)
    assert all(len(key) <= 80 for key in found.parts)  # whatever the card, no key is long
    return found


def diff(before: dict | bytes, after: dict | bytes) -> CardDiff:
    """Of two cards whose signatures were checked, so that every part is compared."""
    return card_diff(parts(before, ()), parts(after, ()))


def changed(*keys: str) -> CardDiff:
    return CardDiff(keys, (), (), ())


def edited(card: dict, path: tuple, value: object) -> dict:
    """A copy of `card` with `value` at `path` (a new member goes last)."""
    copied = copy.deepcopy(card)
    node = copied
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return copied


def without(card: dict, *names: str) -> dict:
    return {name: value for name, value in card.items() if name not in names}


def renamed(node: dict, name: str, to: str) -> dict:
    """`node` with its member `name` spelled `to`, in the same place."""
    return {to if key == name else key: value for key, value in node.items()}


def skill(skill_id: object, **members) -> dict:
    return {"id": skill_id, "name": "n", "description": "d", "tags": ["t"], **members}


def with_skills(*skills: object) -> dict:
    return {**clean_card(), "skills": list(skills)}


def rich_card() -> dict:
    """The clean card with a member in every place the table of single changes touches."""
    card = clean_card()
    card.update(documentationUrl="https://example.com/docs", iconUrl="https://example.com/icon.png", vendorNote="n")
    card["capabilities"]["extensions"] = [copy.deepcopy(EXTENSION)]
    card["skills"][0]["securityRequirements"] = [{"schemes": {"oauth": {"list": ["invoices.read"]}}}]
    return card


# --- the parts and the digest ----------------------------------------------------------------------------------------------------

def test_the_clean_card_has_the_four_fixed_parts_and_one_a_skill_and_the_signer_with_outcomes():
    plain, checked = parts(clean_card()), parts(clean_card(), ())
    assert set(plain.parts) == FIXED | {"skill:summarise"}
    assert set(checked.parts) == set(plain.parts) | {"signer"}
    assert {key: checked.parts[key] for key in plain.parts} == plain.parts
    for value in (plain.digest, *checked.parts.values()):
        assert len(value) == 64 and set(value) <= set("0123456789abcdef")
    assert PART_KINDS == ("card", "interfaces", "security", "skill", "extensions", "signer")


def test_the_digest_is_the_sha256_of_the_canonical_card_without_its_signatures():
    expected = hashlib.sha256(jcs_canonicalize(clean_card())).hexdigest()
    assert parts(clean_card()).digest == parts(signed_card()).digest == expected


def test_the_order_of_members_whitespace_and_the_spelling_of_a_value_are_no_change():
    def turned(value):
        if isinstance(value, dict):
            return {key: turned(value[key]) for key in reversed(value)}
        return [turned(item) for item in value] if isinstance(value, list) else value

    card = rich_card()
    text = json.dumps(turned(card), separators=(" ,\t", " :  ")).replace("A", "\\u0041").replace('"limit" :  1', '"limit" :  1.0')
    assert "\\u0041" in text and "1.0 ," not in text and '"limit" :  1.0' in text and text.index("skills") < text.index('"name"')
    assert parts(text.encode()) == parts(card)


@pytest.mark.parametrize("part, path, value", [
    ("card", ("name",), "Other"),
    ("card", ("description",), "Other."),
    ("card", ("provider", "url"), "https://example.org"),
    ("card", ("version",), "1.2.1"),
    ("card", ("documentationUrl",), "https://example.com/other"),
    ("card", ("iconUrl",), "https://example.com/other.png"),
    ("card", ("capabilities", "streaming"), False),
    ("card", ("defaultInputModes",), ["text/html"]),
    ("card", ("defaultOutputModes",), ["text/html"]),
    ("card", ("vendorNote",), "m"),
    ("card", ("x-new",), None),
    ("interfaces", ("supportedInterfaces", 0, "url"), "https://other.example.com/a2a"),
    ("security", ("securitySchemes", "key"), {"httpAuthSecurityScheme": {"scheme": "Bearer"}}),
    ("security", ("securityRequirements", 0, "schemes", "oauth", "list"), []),
    ("skill:summarise", ("skills", 0, "description"), "Sends one invoice."),
    ("skill:summarise", ("skills", 0, "securityRequirements"), []),
    ("extensions", ("capabilities", "extensions"), [EXTENSION, {"uri": "https://example.com/more"}]),
    ("extensions", ("capabilities", "extensions", 0, "params", "limit"), 2),
])
def test_one_change_of_one_member_changes_exactly_its_part_and_the_digest(part, path, value):
    card = rich_card()
    after = edited(card, path, value)
    assert diff(card, after) == changed(part)
    assert parts(card).digest != parts(after).digest


def test_a_member_taken_out_changes_exactly_its_part():
    card = rich_card()
    for name, part in {"documentationUrl": "card", "vendorNote": "card", "provider": "card", "supportedInterfaces": "interfaces",
                       "securitySchemes": "security", "securityRequirements": "security"}.items():
        assert diff(card, without(card, name)) == changed(part), name
    assert diff(card, edited(card, ("capabilities",), {"streaming": True})) == changed("extensions")
    assert diff(card, without(card, "capabilities")) == changed("card", "extensions")


def test_a_change_of_the_signatures_alone_changes_no_part_and_not_the_digest():
    outcomes = (outcome("bad_signature"),)
    other = signed_card(signatures=[{"protected": "eyJhbGciOiJFUzI1NiJ9", "signature": "b3RoZXI", "header": {"x": 9007199254740993}}])
    assert parts(signed_card(), outcomes) == parts(other, outcomes)
    assert parts(signed_card()) == parts(clean_card())


@pytest.mark.parametrize("part, path, value", [
    ("interfaces", ("url",), "https://other.example.com/a2a/v1"),
    ("interfaces", ("preferredTransport",), "GRPC"),
    ("interfaces", ("additionalInterfaces", 1, "url"), "https://other.example.com/a2a/grpc"),
    ("security", ("security",), []),
    ("security", ("securitySchemes", "google", "openIdConnectUrl"), "https://accounts.example.com/openid-configuration"),
    ("card", ("protocolVersion",), "0.3.0"),
    ("card", ("supportsAuthenticatedExtendedCard",), False),
    ("card", ("supportsExtendedAgentCard",), True),
    ("skill:custom-map-generator", ("skills", 1, "security"), [{"google": ["maps"]}]),
])
def test_the_members_of_a_0x_card_are_in_the_parts_of_their_1_0_successors(part, path, value):
    card = json.loads(spec_card("v0.3.0"))
    assert doc(card).card_format == "0.3"
    assert diff(card, edited(card, path, value)) == changed(part)


def test_a_0x_address_beside_the_interfaces_of_a_1_0_card_is_in_interfaces():
    assert diff(clean_card(), {**clean_card(), "url": "https://other.example.com/a2a"}) == changed("interfaces")


# --- order and spelling ----------------------------------------------------------------------------------------------------------

def test_the_order_of_the_skills_is_no_change_and_the_order_of_the_interfaces_is_one():
    skills = [skill(f"s{index}") for index in range(500)]
    before, after = parts(with_skills(*skills), ()), parts(with_skills(*reversed(skills)), ())
    assert card_diff(before, after) == SAME and before.digest != after.digest
    card = json.loads(spec_card("v1.0.1"))
    assert diff(card, {**card, "supportedInterfaces": card["supportedInterfaces"][::-1]}) == changed("interfaces")


def test_a_member_under_its_proto_field_name_is_no_change():
    legacy = json.loads(spec_card("v0.3.0"))
    for card, name, to in ((clean_card(), "securityRequirements", "security_requirements"),
                           (legacy, "preferredTransport", "preferred_transport")):
        before, after = parts(card, ()), parts(renamed(card, name, to), ())
        assert card_diff(before, after) == SAME and before.digest != after.digest, name


def test_another_spelling_of_the_object_around_a_doubled_member_is_no_change():
    card = clean_card()
    card["supportedInterfaces"][0]["protocol_binding"] = "GRPC"
    assert diff(clean_card(), card) == changed("interfaces")
    assert diff(card, renamed(card, "supportedInterfaces", "supported_interfaces")) == SAME


def _doubled(card: dict, path: tuple, first: tuple | None, second: tuple) -> dict:
    """`card` with the member at `path` spelled twice: `first`, then `second`, each `(name, value)`, at the end of the object."""
    copied = copy.deepcopy(card)
    node = copied
    for step in path:
        node = node[step]
    for name, value in filter(None, (first, second)):
        node.pop(name, None)
        node[name] = value
    return copied


FLOW = ("securitySchemes", "oauth", "oauth2SecurityScheme", "flows", "authorizationCode")


@pytest.mark.parametrize("part, path, name, alias", [
    ("card", (), "defaultInputModes", "default_input_modes"),
    ("card", (), "documentationUrl", "documentation_url"),  # both spellings of an `optional` member: a protobuf client refuses the card
    ("card", ("capabilities",), "pushNotifications", "push_notifications"),
    ("security", (), "securityRequirements", "security_requirements"),
    ("security", FLOW, "tokenUrl", "token_url"),
    ("interfaces", (), "supportedInterfaces", "supported_interfaces"),
    ("interfaces", ("supportedInterfaces", 0), "protocolBinding", "protocol_binding"),
    ("skill:summarise", ("skills", 0), "inputModes", "input_modes"),
    ("skill:summarise", ("skills", 0), "securityRequirements", "security_requirements"),
])
def test_both_spellings_of_a_member_count_in_its_part_and_in_no_other(part, path, name, alias):
    for kept, dropped in ((name, alias), (alias, name)):  # a protobuf client keeps the later of the two
        card = _doubled(clean_card(), path, (dropped, ["a"]), (kept, ["b"]))
        single = _doubled(clean_card(), path, None, (kept, ["b"]))
        if kept == alias:
            node = single
            for step in path:
                node = node[step]
            node.pop(name, None)
        for after in (
            _doubled(card, path, (dropped, ["a"]), (kept, ["c"])),  # the kept value
            _doubled(card, path, (dropped, ["c"]), (kept, ["b"])),  # the dropped value
            single,  # the dropped spelling taken out
            _doubled(card, path, (kept, ["b"]), (dropped, ["a"])),  # their places swapped: the other is kept
        ):
            assert diff(card, after) == changed(part) and diff(after, card) == changed(part), (kept, after)


@pytest.mark.parametrize("part, name, alias", [
    ("interfaces", "preferredTransport", "preferred_transport"),
    ("interfaces", "additionalInterfaces", "additional_interfaces"),
    ("card", "protocolVersion", "protocol_version"),
])
def test_both_spellings_of_a_0x_member_count_and_their_order_does_not(part, name, alias):
    card = json.loads(spec_card("v0.3.0"))  # a 0.x client keeps the camelCase spelling whatever the order
    both = _doubled(card, (), (name, ["b"]), (alias, ["a"]))
    assert diff(both, _doubled(card, (), (alias, ["a"]), (name, ["b"]))) == SAME
    for after in (_doubled(card, (), (name, ["c"]), (alias, ["a"])), _doubled(card, (), (name, ["b"]), (alias, ["c"])),
                  without(both, alias), without(both, name), _doubled(card, (), (name, ["a"]), (alias, ["b"]))):
        assert diff(both, after) == changed(part), after


@pytest.mark.parametrize("scheme", ["", "a/b", "~1", "~0/", "skills", "0"])
def test_a_doubled_member_is_found_under_a_name_of_any_shape(scheme):
    def card(left_out: str) -> dict:
        flows = {"device_code": {"tokenUrl": left_out}, "deviceCode": {"tokenUrl": "b"}}
        return {**clean_card(), "securitySchemes": {scheme: {"oauth2SecurityScheme": {"flows": flows}}}}

    assert diff(card("a"), card("c")) == changed("security")


def test_two_doubled_members_of_one_part_count_in_any_order_of_the_card():
    card = clean_card()
    twice = {**card, "default_input_modes": ["a"], "default_output_modes": ["b"]}
    turned = {**card, "default_output_modes": ["b"], "default_input_modes": ["a"]}
    assert diff(twice, turned) == SAME
    assert diff(twice, {**card, "default_input_modes": ["b"], "default_output_modes": ["a"]}) == changed("card")


def test_no_member_of_an_extension_or_a_signature_has_a_second_spelling():
    """The module files a doubled member by the card member it is under; `extensions` sits deeper and `signatures` is in no part. A
    proto that gives a member there a second spelling needs a case for it."""
    for message in ("AgentExtension", "AgentCardSignature"):
        assert not PROTO_NAMES[message] and message not in LEGACY


# --- skills ----------------------------------------------------------------------------------------------------------------------

def test_a_skill_is_added_removed_or_changed_by_its_id():
    before = with_skills(skill("a"), skill("b"), skill("c"))
    after = with_skills(skill("d"), skill("c", examples=["x"]), skill("a"))
    assert diff(before, after) == CardDiff(changed=("skill:c",), added=("skill:d",), removed=("skill:b",), not_judged=())
    assert diff(with_skills(skill("a")), with_skills(skill("z"))) == CardDiff((), ("skill:z",), ("skill:a",), ())


def test_a_skill_id_is_its_key_when_it_is_short_and_plain_and_a_hash_of_it_otherwise():
    plain = (string.ascii_letters + string.digits + "._-")[-64:]
    assert len(plain) == 64
    for skill_id in (plain, "a", ".", "summarise-2.0_x"):
        assert set(parts(with_skills(skill(skill_id))).parts) == FIXED | {f"skill:{skill_id}"}
    for skill_id in ("a" * 65, "two words", "a/b", "#none", "caf\u00e9", "a\nb", "summarise\n", "", "x" * 100_000):
        hashed = "skill:#" + hashlib.sha256(skill_id.encode()).hexdigest()[:16]
        assert len(hashed) == 23
        assert set(parts(with_skills(skill(skill_id))).parts) == FIXED | {hashed}, skill_id[:80]


def test_entries_without_a_usable_id_are_one_part_and_none_is_skipped():
    entries = [skill("a"), {"name": "no id"}, "text", 7, None, ["x"], {"id": 5}, {"id": None}]
    before = with_skills(*entries)
    assert set(parts(before).parts) == FIXED | {"skill:a", "skill:#none"}
    for index in range(1, len(entries)):
        for other in ({"name": "other"}, "other"):
            assert diff(before, with_skills(*entries[:index], other, *entries[index + 1:])) == changed("skill:#none"), index
        assert diff(before, with_skills(*entries[:index], *entries[index + 1:])) == changed("skill:#none"), index


def test_two_skills_with_one_id_are_one_part_that_a_change_in_either_changes():
    before = with_skills(skill("a", examples=["1"]), skill("b"), skill("a", examples=["2"]))
    assert set(parts(before).parts) == FIXED | {"skill:a", "skill:b"}
    for after in (with_skills(skill("a", examples=["3"]), skill("b"), skill("a", examples=["2"])),
                  with_skills(skill("a", examples=["1"]), skill("b"), skill("a", examples=["3"])),
                  with_skills(skill("a", examples=["1"]), skill("b"))):
        assert diff(before, after) == changed("skill:a")


@pytest.mark.parametrize("skill_id", ["a", 5])
def test_a_dropped_spelling_that_moves_between_two_skills_of_one_part_changes_it(skill_id):
    twice, once = skill(skill_id, input_modes=["x"], inputModes=["y"]), skill(skill_id, inputModes=["y"])
    key = "skill:a" if skill_id == "a" else "skill:#none"
    assert diff(with_skills(twice, once), with_skills(once, twice)) == changed(key)
    assert diff(with_skills(twice, once), with_skills(skill("b"), twice, once)) == CardDiff((), ("skill:b",), (), ())


def test_the_place_of_a_skill_with_a_doubled_member_is_no_change():
    doubled = skill("a", input_modes=["x"], inputModes=["y"])
    assert diff(with_skills(doubled, skill("b")), with_skills(skill("b"), doubled)) == SAME


def test_the_skills_after_the_500th_are_one_part_that_any_change_among_them_changes():
    skills = [skill(f"s{index}") for index in range(503)]
    assert "skills_rest" not in parts(with_skills(*skills[:500])).parts
    one, two = with_skills(*skills[:501]), with_skills(*skills[:502])
    assert set(parts(one).parts) == FIXED | {f"skill:s{index}" for index in range(500)} | {"skills_rest"}
    assert diff(one, with_skills(*skills[:500], skill("s500", examples=["x"]))) == changed("skills_rest")
    assert diff(one, two) == changed("skills_rest") and diff(two, one) == changed("skills_rest")
    assert diff(with_skills(*skills[:500]), one) == CardDiff((), ("skills_rest",), (), ())
    assert diff(one, with_skills(*skills[:500])) == CardDiff((), (), ("skills_rest",), ())
    assert diff(two, with_skills(*skills[:500], skills[501], skills[500])) == SAME
    assert diff(two, with_skills(*skills[:499], skills[500], skills[499], skills[501])) == CardDiff(
        ("skills_rest",), ("skill:s500",), ("skill:s499",), ())


def test_a_dropped_spelling_after_the_500th_skill_counts_with_its_own_entry():
    first = [skill(f"s{index}") for index in range(500)]
    twice, once = {"input_modes": ["x"], "inputModes": ["y"]}, {"inputModes": ["y"]}
    before = with_skills(*first, skill("a", **twice), skill("b", **once))
    assert diff(before, with_skills(*first, skill("b", **once), skill("a", **twice))) == SAME
    for a, b in ((once, once), (once, twice), ({"input_modes": ["z"], "inputModes": ["y"]}, once)):
        assert diff(before, with_skills(*first, skill("a", **a), skill("b", **b))) == changed("skills_rest")


def test_a_card_of_2000_skills_has_506_parts():
    card = with_skills(*(skill(f"s{index}") for index in range(2000)))
    assert (len(parts(card, ()).parts), len(parts(card).parts)) == (506, 505)


def test_skill_ids_gives_the_id_as_the_card_writes_it_by_part_key():
    long_id = "two words " * 50
    first = [skill("a"), skill(long_id), {"name": "no id"}, "text", skill(5), skill("a", examples=["x"])]
    card = with_skills(*first, *(skill(f"s{index}") for index in range(494)), skill("past"))
    found = skill_ids(doc(card))
    assert found == {"skill:a": "a", "skill:#" + hashlib.sha256(long_id.encode()).hexdigest()[:16]: long_id,
                     **{f"skill:s{index}": f"s{index}" for index in range(494)}}
    assert set(found) < set(parts(card).parts)
    for other in ({"a": skill("a")}, "text", None):
        assert skill_ids(doc({**clean_card(), "skills": other})) == {}


# --- cards of any shape ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["skills", "capabilities"])
def test_a_member_of_another_type_is_in_the_card_part_whole(name):
    values = [{"id": "a"}, {"id": "b"}, "text", "other", None, 5] if name == "skills" else ["text", "other", None, 5, [], ["extensions"]]
    for before in values:
        assert set(parts({**clean_card(), name: before}).parts) - {"skill:summarise"} == FIXED
        for after in values:
            assert diff({**clean_card(), name: before}, {**clean_card(), name: after}) == (
                SAME if before == after else changed("card")), (before, after)


def test_a_card_without_skills_and_one_with_an_empty_list_hold_the_same_skills():
    """A repeated field of a protobuf message has no "absent": both cards have no skill, for every client."""
    before, after = parts(without(clean_card(), "skills"), ()), parts(with_skills(), ())
    assert card_diff(before, after) == SAME and before.digest != after.digest


PLACES = {
    "card": ("vendor",), "interfaces": ("supportedInterfaces", 0, "vendor"), "security": ("securitySchemes", "vendor"),
    "extensions": ("capabilities", "extensions"), "skill:summarise": ("skills", 0, "vendor"),
}


def _with_number(path: tuple, literal: str) -> bytes:
    return card_bytes(edited(clean_card(), path, "NUMBER")).replace(b'"NUMBER"', literal.encode())


@pytest.mark.parametrize("part, path", PLACES.items())
@pytest.mark.parametrize("before, after", [
    ("9007199254740993", "9007199254740995"),
    ("1" * 4000, "1" * 3999 + "2"),
    ("-9007199254740993", "9007199254740993"),
    ("1e999", "-1e999"),
    ("1e999", "1e308"),
    ("1e999", '"Infinity"'),
    ("9007199254740993", '"9007199254740993"'),
])
def test_a_number_the_canonical_form_refuses_is_compared_all_the_same(part, path, before, after):
    first, second = parts(_with_number(path, before), ()), parts(_with_number(path, after), ())
    assert card_diff(first, second) == changed(part) and first.digest != second.digest
    small = parts(_with_number(path, "1"), ())
    assert card_diff(small, first) == changed(part) and small.digest != first.digest


def test_a_refused_number_after_the_500th_skill_changes_the_rest_only():
    first = [skill(f"s{index}") for index in range(500)]
    before, after = (with_skills(*first, skill("a"), skill("b", n=number)) for number in (9007199254740993, 9007199254740995))
    assert diff(before, after) == changed("skills_rest")
    assert diff(before, with_skills(*first, skill("b", n=9007199254740993), skill("a"))) == SAME


@pytest.mark.parametrize("one, other", [("1e999", "2e999"), ("0.1", "0.10000000000000000001")])
def test_two_literals_the_reader_takes_for_one_number_are_one_value(one, other):
    """The limit the module states: both overflow a double, or both name one, and the reader has lost the literal by then."""
    assert parts(_with_number(("vendor",), one)) == parts(_with_number(("vendor",), other))


@pytest.mark.parametrize("bottom", ["1", "9007199254740993"])
def test_the_deepest_card_the_reader_accepts_is_hashed(bottom):
    def nested(levels: int) -> bytes:
        return _with_number(("capabilities", "extensions"), '[{"params":' + '{"a":' * levels + bottom + "}" * levels + "}]")

    deepest = 128 - 4  # the card, its capabilities, the list and the extension
    assert parse_agent_card("agent-card.json", nested(deepest + 1)).error == "too_deep"
    assert diff(nested(deepest), nested(deepest - 1)) == changed("extensions")


@pytest.mark.parametrize("content, error", [
    (b"no card", "not_json"), (b'{"name": "a", "name": "b"}', "duplicate_key"), (b" " * (2**20 + 1), "too_large"), (b"[]", "not_an_object"),
])
def test_a_card_that_was_not_read_is_refused(content, error):
    document = parse_agent_card("agent-card.json", content)
    for function in (card_parts, skill_ids):
        with pytest.raises(ValueError) as raised:
            function(document)
        assert str(raised.value) == f"the card could not be read: {error}"


def test_an_object_that_is_no_card_is_compared():
    for other in ({}, {"hello": 1}):
        assert set(parts(other).parts) == FIXED
        gone = ("skill:summarise",)
        assert diff(clean_card(), other) == CardDiff(("card", "interfaces", "security"), (), gone, ())
        assert diff(rich_card(), other) == CardDiff(("card", "interfaces", "security", "extensions"), (), gone, ())
    assert diff({}, {"hello": 1}) == changed("card")


# --- the signer ------------------------------------------------------------------------------------------------------------------

def verified(thumbprint: str | None, index: int = 0):
    return outcome("verified", index, key_source="keys_file", payload_form="as_served", key_thumbprint=thumbprint)


def unavailable(detail: str | None, index: int = 0):
    return outcome("key_unavailable", index, detail=detail)


NOT_READ = ("network", "timeout", "http_status", "not_json", "limit", "budget", "keys_file_missing", "keys_file_invalid",
            "signature_check_unavailable", None)


@pytest.mark.parametrize("before, after, same", [
    ((verified(A),), (verified(B),), False),
    ((verified(A),), (outcome("bad_signature"),), False),
    ((verified(A),), (unavailable("no_key_source"),), False),
    ((verified(A),), (verified(None),), False),
    ((verified(A),), (verified(A), verified(B, 1)), False),
    ((verified(A),), (verified(A), verified(A, 1)), True),
    ((verified(A), verified(B, 1)), (verified(B), verified(A, 1)), True),
    ((verified(A), outcome("no_key", 1)), (outcome("no_key"), verified(A, 1)), True),
    ((outcome("bad_signature"),), (outcome("untrusted_key"),), True),  # both `invalid`, and no key verified
    ((outcome("refused_alg"),), (outcome("no_key"),), False),
])
def test_the_signer_changes_with_the_status_or_the_key_that_verified(before, after, same):
    found = card_diff(parts(signed_card(), before), parts(signed_card(), after))
    assert found == (SAME if same else changed("signer"))


def test_the_thumbprints_are_hashed_in_sorted_order():
    prints = [letter * 43 for letter in "hcfaebgd"]
    material = {"value": {"status": "verified", "thumbprints": sorted(prints)}}
    found = parts(signed_card(), tuple(verified(thumbprint, index) for index, thumbprint in enumerate(prints)))
    assert found.parts["signer"] == hashlib.sha256(b"spellwarden-card-part-v1\x00" + jcs_canonicalize(material)).hexdigest()


def test_a_signature_taken_off_changes_the_signer():
    signed = parts(signed_card(), (verified(A),))
    assert card_diff(signed, parts(clean_card(), ())) == changed("signer")
    for signatures in ([], {}, "text", None):  # no list of signatures: unsigned, as the report says
        assert card_diff(parts(clean_card(), ()), parts(signed_card(signatures=signatures), ())) == SAME


@pytest.mark.parametrize("detail", NOT_READ)
def test_the_signer_is_left_out_when_a_key_set_was_not_read(detail):
    for outcomes in ((unavailable(detail),), (verified(A), unavailable(detail, 1)), (unavailable(detail), unavailable("no_key_source", 1))):
        assert "signer" not in parts(signed_card(), outcomes).parts
    assert "signer" in parts(signed_card(), (verified(A), unavailable("no_key_source", 1))).parts


# --- the diff --------------------------------------------------------------------------------------------------------------------

def test_a_signer_that_one_side_has_not_is_neither_changed_nor_added_nor_removed():
    with_signer, without_signer = parts(signed_card(), (verified(A),)), parts(signed_card(description="Other."))
    assert "signer" in with_signer.parts and "signer" not in without_signer.parts
    named = CardDiff(changed=("card",), added=(), removed=(), not_judged=("signer",))
    assert card_diff(with_signer, without_signer) == card_diff(without_signer, with_signer) == named


def test_the_comparison_names_the_signer_it_did_not_judge():
    checked, unchecked = parts(signed_card(), (verified(A),)), parts(signed_card())
    assert card_diff(checked, checked).not_judged == ()
    for before, after in ((checked, unchecked), (unchecked, checked), (unchecked, unchecked)):
        assert card_diff(before, after) == CardDiff((), (), (), ("signer",))


@pytest.mark.parametrize("detail", NOT_READ)
def test_another_signer_beside_a_key_set_that_was_not_read_is_not_taken_for_the_same_signer(detail):
    """The card names its own key sets, so one that cannot be read must not make a new signer look like the approved one."""
    twice = signed_card(signatures=[{"protected": "cA", "signature": "Yg"}, {"protected": "cB", "signature": "Yw"}])
    approved = parts(signed_card(), (verified(A),))
    served = parts(twice, (verified(B), unavailable(detail, 1)))
    assert approved.digest == served.digest  # the digest does not cover the signatures
    assert card_diff(approved, served) == CardDiff((), (), (), ("signer",)) != card_diff(approved, approved)
    assert card_diff(approved, parts(twice, (verified(B), verified(B, 1)))) == changed("signer")  # once the key set is read


def test_a_diff_is_in_one_order_whatever_the_order_of_the_stored_parts():
    keys = ["card", "interfaces", "security", "extensions", "signer", "skills_rest", "skill:#none", "skill:B", "skill:a", "skill:b"]
    rng = random.Random(7)
    for _ in range(5):
        shuffled = rng.sample(keys, len(keys))
        empty = {"signer": "0"}
        some, other = {key: "1" for key in shuffled}, {key: "2" for key in reversed(shuffled)}
        rest = tuple(key for key in keys if key != "signer")
        assert card_diff(CardParts("x", some), CardParts("x", other)) == changed(*keys)
        assert card_diff(CardParts("x", empty), CardParts("x", some)) == CardDiff(("signer",), rest, (), ())
        assert card_diff(CardParts("x", some), CardParts("x", empty)) == CardDiff(("signer",), (), rest, ())


def test_a_card_against_itself_is_no_change_and_a_call_changes_nothing_in_the_document():
    card = _doubled(rich_card(), (), ("security_requirements", []), ("securityRequirements", [{}]))
    card["skills"][0]["input_modes"] = ["x"]
    document = doc(card)
    before = (json.dumps(document.root), json.dumps(document.view), dict(document.root.lines), dict(document.view.lines))
    first, second = card_parts(document, (verified(A),)), card_parts(document, (verified(A),))
    assert first == second and card_diff(first, first) == card_diff(first, second) == SAME
    skill_ids(document)
    assert before == (json.dumps(document.root), json.dumps(document.view), dict(document.root.lines), dict(document.view.lines))


# --- the format and the time -----------------------------------------------------------------------------------------------------

EMPTY = "4199199eb240e8600b052a2f61962f03102280628b20f6e16ea3f735926a24cf"  # the hash of a part without a member


def test_the_hashes_are_the_ones_others_have_stored():
    """Computed by hand from the format, not with the module. When this fails, the format moved, and every stored card with it: put
    the format back, never these values."""
    small = b"""{"name": "A", "version": "1", "supportedInterfaces": [{"url": "https://a.example/a2a"}],
        "capabilities": {"streaming": true, "extensions": [{"uri": "https://a.example/x", "params": {"n": 1.50}}]},
        "securitySchemes": {}, "skills": [{"id": "s1", "tags": []}, {"id": "two words"}, {"name": "no id"}],
        "signatures": [{"protected": "cA", "signature": "cw"}]}"""
    assert parts(small, (verified(A),)) == CardParts("5ca0e2b1bc8af1e170a0802f0695805285fb817494189af7811e89fa845eba92", {
        "card": "1459b25dbd3438feaffb0509f93ddce9256b2c63fa224655f7d33fd4ba41c785",
        "interfaces": "156d8ecab1591e98968a4e1133439ed86715fb45112b000f30c6eeaf0000523b",
        "security": "9d5c1c5faeab6ca77e44ae68c5c11b6785e7e0873692a9333a67875d36af15b4",
        "extensions": "1b247e039e5398181a99853cc92ecada4bbbe6af053f651180d4a9ef86d485e4",
        "skill:s1": "54ec0ecab3dd253f4612133b8bcf9a08d201f5d9ad4b4b5da62e4ab03044782e",
        "skill:#a03f1d611645eb53": "698a239be0e972eb459039b3a6aa8c8ee7c6bcde63cad4b6d6222b1fb877d8c2",
        "skill:#none": "d293910fdd634b10795331b13c66873f17c5d80f8935b4f396904daf6ee2b78e",
        "signer": "a1cf0db15f09794b8115546ff505fad742daa467f399fda73e59d02bb807f2d3"})
    doubled = b"""{"name": "A", "icon_url": "a", "iconUrl": "b",
        "supported_interfaces": [{"protocolBinding": "GRPC", "protocol_binding": "JSONRPC"}],
        "skills": [{"id": "s1", "input_modes": ["x"], "inputModes": ["y"]}, {"id": "s2"},
                   {"id": "s2", "input_modes": ["x"], "inputModes": ["y"]}]}"""
    assert parts(doubled) == CardParts("a5197275a361558238877eb24beb5729cc1866a2b850cae1580f313f85d6d770", {
        "card": "22c8ba9068a1131b1f5e82b25e236365b9d266688044572368445be81052fd4b",
        "interfaces": "84bcb9182de9c591de600d62045eb37cfcda4e1baf4e3020e794b75f6c922e11",
        "security": EMPTY, "extensions": EMPTY,
        "skill:s1": "30e65a276d77ad174d981809078e19015a0b18cda3e1651b8febcf4a92931558",
        "skill:s2": "3d5628ff939203d0de70005d2132b445a76cf7719ac6ab139a451a7d36db3c96"})
    number = '{"vendor": 9007199254740993, "name": "\u00c9", "supportedInterfaces": [], "skills": []}'.encode()
    assert parts(number) == CardParts("36feb7a3cf869cac28b44f9401f07db639646c3ef1674efe2c4153d31b9367fa", {
        "card": "0ada60827378c1b87e7d1e39d192ca159fd11db47b4beb793ae4a48d75ab71d0",
        "interfaces": "b8489a53859176111bdfde2c718418617f9113d32530b4e0475804877872aa9f", "security": EMPTY, "extensions": EMPTY})
    many = b'{"skills": [' + b'{"id": "s"}, ' * 500 + b'{"id": "r1", "input_modes": ["x"], "inputModes": ["y"]}, {"id": "r2"}]}'
    found = parts(many).parts
    assert {key: found[key] for key in found.keys() - FIXED} == {
        "skill:s": "9dc2cee0cb7ab973486cc6c2c1de6f0c4ab6e607eac7bd25588cd5da9d83e29a",
        "skills_rest": "4500028f4f9a9cfff21a15bcebe1bc19e04d09c657c8a22c7cacc3a50278c0ca"}


def test_15000_skills_with_a_doubled_member_each_are_hashed_in_linear_time():
    entries = ",".join(f'{{"id":"s{index}","input_modes":["a"],"inputModes":["b"]}}' for index in range(15_000))
    document = doc(f'{{"name":"n","supportedInterfaces":[],"skills":[{entries}]}}'.encode())
    assert len(document.aliases) == 15_000
    started = time.perf_counter()
    found = card_parts(document)
    assert time.perf_counter() - started < 5.0 * SPEED_FACTOR
    assert len(found.parts) == 505
