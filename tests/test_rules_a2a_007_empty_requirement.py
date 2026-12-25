"""SW-A2A-007 on a card whose requirements ask for nothing. The entries of `securityRequirements` are alternatives, and A2A 1.0
reads an empty one as "no sign-in needed", so a card that lists only empty ones lets anyone in, as a card without any does. A card
with one requirement that names a scheme declares authentication, and this rule leaves it to SW-A2A-022."""
from __future__ import annotations

import pytest
from a2a_cards import clean_card
from test_rules_a2a import fired

from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.model import CardOrigin

OAUTH = {"schemes": {"oauth": {"list": []}}}
SAID = "empty requirement, which asks for no sign-in"
ABSENT = object()


def card(required=ABSENT, *skills, member="securityRequirements", **changes) -> dict:
    """A card whose own list is `required` and whose skills hold one list each; `ABSENT` for one that has none."""
    out = {**clean_card(), **changes}
    del out["securityRequirements"]
    if required is not ABSENT:
        out[member] = required
    skill = out["skills"][0]
    out["skills"] = [{**skill, "id": f"s{index}", **({} if listed is ABSENT else {member: listed})}
                     for index, listed in enumerate(skills or (ABSENT,))]
    return out


OPEN = {
    "an empty object": (card([{}]), "/securityRequirements/0"),
    "no scheme in it": (card([{"schemes": {}}]), "/securityRequirements/0"),
    "null for the schemes": (card([{"schemes": None}]), "/securityRequirements/0"),
    "two empty ones": (card([{}, {"schemes": {}}]), "/securityRequirements/0"),
    "after an entry that is none": (card(["oauth", {}]), "/securityRequirements/1"),
    "an older card": (card([{}], member="security"), "/security/0"),
    "an older card, no scheme in it": (card([{"schemes": {}}], member="security"), "/security/0"),
    "an older card, null for the schemes": (card([{"schemes": None}], member="security"), "/security/0"),
    "on the card, a skill without a list": (card([{}], []), "/securityRequirements/0"),
    "on the card and on a skill": (card([{}], [{}]), "/securityRequirements/0"),
    "on the only skill": (card(ABSENT, [{}]), "/skills/0/securityRequirements/0"),
    "on one skill of two": (card(ABSENT, ABSENT, [{"schemes": {}}]), "/skills/1/securityRequirements/0"),
    "on a skill, the card's list empty": (card([], [{}]), "/skills/0/securityRequirements/0"),
}
SIGN_IN = {
    "a scheme": card([OAUTH]),
    "a scheme or nothing": card([OAUTH, {}]),
    "nothing or a scheme": card([{}, OAUTH]),
    "nothing on the card, a scheme on a skill": card([{}], [OAUTH]),
    "a scheme on the card, nothing on a skill": card([OAUTH], [{}]),
    "no list on the card, a scheme on one skill of two": card(ABSENT, [OAUTH], ABSENT),
    "no list on the card, a scheme on one skill, nothing on the other": card(ABSENT, [{}], [OAUTH]),
    "a scheme the card does not declare": card([{"schemes": {"other": {"list": []}}}]),
    "an older card, a scheme or nothing": card([{}, {"oauth": []}], member="security"),
    "an older card, a scheme beside a member named schemes": card([{"schemes": {}, "oauth": ["x"]}], member="security"),
    "an older card, a scheme beside null for the schemes": card([{"schemes": None, "oauth": ["x"]}], member="security"),
    "an older card, the same on a skill": card(ABSENT, [{"schemes": {}, "oauth": []}], member="security"),
    "an older card, a scheme named schemes": card([{"schemes": []}], member="security"),
    "an older card, the form of 1.0": card([OAUTH], member="security"),
    "a scheme past the entries the other rules read": card([{}] * 60 + [OAUTH]),
    "a scheme on a skill past those": card([{}], *[ABSENT] * 510, [OAUTH]),
}
UNCHANGED = {
    "no list": (card(), "no_requirement"), "an empty list": (card([]), "no_requirement"), "an empty list on a skill": (card([], []), "no_requirement"),
    "entries that are none": (card(["oauth"]), "no_requirement"), "no scheme, an empty requirement": (card([{}], securitySchemes={}), "no_scheme"),
}


@pytest.mark.parametrize(("content", "pointer"), OPEN.values(), ids=OPEN.keys())
def test_a_card_that_lists_only_empty_requirements_is_reported_once(content, pointer):
    (finding,) = fired(content)["SW-A2A-007"]
    assert (finding.severity, finding.evidence) == ("medium", f"{pointer}: {SAID}")
    assert finding.fingerprint == fingerprint("SW-A2A-007", finding.location.path, "card\x00securitySchemes\x00empty_requirement")
    assert finding.location.line is not None and finding.location.line > 1


@pytest.mark.parametrize("content", SIGN_IN.values(), ids=SIGN_IN.keys())
def test_a_card_with_a_requirement_that_names_a_scheme_is_not(content):
    assert "SW-A2A-007" not in fired(content)


@pytest.mark.parametrize(("content", "reason"), UNCHANGED.values(), ids=UNCHANGED.keys())
def test_a_card_that_was_reported_keeps_its_finding(content, reason):
    (finding,) = fired(content)["SW-A2A-007"]
    assert (finding.evidence, finding.location.line) == (f"/: {reason}", 1)
    assert finding.fingerprint == fingerprint("SW-A2A-007", finding.location.path, f"card\x00securitySchemes\x00{reason}")


@pytest.mark.parametrize("entry", [{"oauth": ["read"]}, {"oauth": []}])
@pytest.mark.parametrize("on_a_skill", [False, True])
def test_an_older_entry_in_the_list_of_1_0_is_left_to_the_rule_on_the_format(entry, on_a_skill):
    """`{"oauth": [...]}` under `securityRequirements` is the form of the older cards. SW-A2A-001 reports the entry on the same card, so
    the author hears of it, and this rule does not say that the card asks for nothing."""
    where = "/skills/0" if on_a_skill else ""
    found = fired(card(ABSENT, [entry]) if on_a_skill else card([entry]))
    assert [finding.evidence for finding in found["SW-A2A-001"]] == [f"{where}/securityRequirements/0/schemes: missing"]
    assert "SW-A2A-007" not in found


def test_a_member_beside_an_empty_schemes_is_no_scheme_in_the_list_of_1_0():
    """A 1.0 reader reads `schemes` alone. SW-A2A-001 has nothing to say of such an entry, so this rule does."""
    found = fired(card([{"schemes": {}, "oauth": ["read"]}]))
    assert [finding.evidence for finding in found["SW-A2A-007"]] == [f"/securityRequirements/0: {SAID}"] and "SW-A2A-001" not in found


def test_a_local_development_card_is_left_out():
    local = [{"url": "http://localhost:9000/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]
    assert "SW-A2A-007" not in fired(card([{}], supportedInterfaces=local))


def test_a_fetched_card_has_no_line():
    url = "https://agent.example.com/.well-known/agent-card.json"
    (finding,) = fired(card([{}]), origin=CardOrigin("remote", "configured", requested_url=url), at=url)["SW-A2A-007"]
    assert (finding.evidence, finding.location.line) == (f"/securityRequirements/0: {SAID}", None)
