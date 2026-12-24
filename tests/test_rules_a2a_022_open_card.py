"""SW-A2A-022 on a card that declares no authentication at all. The weakest card must not pass a policy that names the ways to sign
in it accepts, while a card with an API key fails it."""
from __future__ import annotations

import pytest
from a2a_cards import card_bytes
from test_rules_a2a_delegation import (
    ADDRESS, CARD, ENDPOINT, OPEN, at, by_skill, in_repository, judged, listed, policy_agent, policy_of, shown, signing_in,
    skills_of, way,
)

from spellwarden_scan.evidence import fingerprint
from spellwarden_scan.model import CardOrigin
from spellwarden_scan.packs import IDENTITY_KINDS
from spellwarden_scan.rules import a2a as rules


def without(card: dict, *members: str) -> dict:
    return {key: value for key, value in card.items() if key not in members}


def open_card(**changes) -> dict:
    return without(signing_in([], **changes), "securitySchemes", "securityRequirements")


OPEN_CARDS = {
    "no member of it": open_card(),
    "no scheme": signing_in([way("key")], schemes={}),
    "schemes that are no object": signing_in([way("key")], schemes="none"),
    "schemes that are null": {**signing_in([way("key")]), "securitySchemes": None},
    "no requirement": without(signing_in([]), "securityRequirements"),
    "an empty requirement list": signing_in([]),
    "requirements that are no object": signing_in(["x"]),
    "requirements that are no list": signing_in("oauth"),
    "an older card": signing_in([], "security"),
    "skills that ask for nothing": signing_in([], skills=skills_of("pay", "refund", "old")),
    "skills that are no list": signing_in([], skills="pay"),
}


@pytest.mark.parametrize("card", OPEN_CARDS.values(), ids=OPEN_CARDS.keys())
def test_a_card_without_any_authentication_is_one_finding_of_the_policy(card):
    verdict = judged(listed(ADDRESS, card), policy_of(policy_agent()))
    assert [(finding.rule_id, finding.severity, finding.evidence) for finding in verdict.findings] == [
        ("SW-A2A-022", "high", f"/: {OPEN}")]
    assert verdict.truncated == 0


@pytest.mark.parametrize("card", OPEN_CARDS.values(), ids=OPEN_CARDS.keys())
def test_the_rule_on_the_card_alone_still_reports_it(card):
    subject = rules.CardSubject(listed(ADDRESS, card).document, CardOrigin("repository", "well_known"), (), CARD)
    assert [finding.rule_id for finding in rules._a2a_007(subject)] == ["SW-A2A-007"]


def test_no_kind_a_policy_can_accept_covers_a_caller_without_authentication():
    policy = policy_of(policy_agent(), kinds=IDENTITY_KINDS)
    assert shown(judged(listed(ADDRESS, open_card()), policy)) == [f"/: {OPEN}"]


def test_the_open_card_is_a_finding_whatever_skills_the_policy_allows():
    card = open_card(skills=skills_of("pay", "refund"))
    for allowed in (["*"], ["pay"], ["another"]):
        assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent(skills=allowed))), "SW-A2A-022") == [f"/: {OPEN}"]


def test_an_open_card_with_addresses_on_this_machine_is_judged_as_any_card_of_the_agent():
    """SW-A2A-007 leaves out a local development card. The policy names this agent by its https address, so it is none."""
    card = {**open_card(), "supportedInterfaces": at("http://localhost:9000/a2a")["supportedInterfaces"]}
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent()))) == [f"/: {OPEN}"]


def test_the_finding_keeps_its_fingerprint_when_the_card_changes_elsewhere():
    policy = policy_of(policy_agent(endpoint=ENDPOINT))
    interfaces = at(ENDPOINT)["supportedInterfaces"]
    expected = fingerprint("SW-A2A-022", CARD, "billing/card\x00securityRequirements\x00not_accepted")
    for card in (open_card(), {"description": "Another text.", **signing_in([])}, open_card(skills=skills_of("another"))):
        card = {**card, "supportedInterfaces": interfaces}
        verdict = judged(in_repository(card), policy)
        [finding] = verdict.findings
        assert verdict.delegation == "governed" and finding.fingerprint == expected
        assert finding.location.path == CARD and card_bytes(card).decode("utf-8").splitlines()[finding.location.line - 1] == "{"


def test_each_agent_of_the_policy_that_the_card_belongs_to_has_the_finding_once():
    card = {**open_card(), "supportedInterfaces": at(ENDPOINT)["supportedInterfaces"]}
    policy = policy_of(policy_agent("archive", endpoint=ENDPOINT), policy_agent("billing", endpoint=ENDPOINT))
    findings = judged(in_repository(card), policy).findings
    assert [finding.evidence for finding in findings] == [f"/: {OPEN}"] * 2 and len({f.fingerprint for f in findings}) == 2


def test_an_open_card_of_an_agent_the_policy_does_not_govern_is_no_finding_of_it():
    policy = policy_of(policy_agent("archive", endpoint="https://archive.example.com/a2a"))
    verdict = judged(in_repository(open_card()), policy)
    assert verdict.delegation == "not_governed" and verdict.findings == ()
    assert "SW-A2A-022" not in [finding.rule_id for finding in judged(listed(ADDRESS, open_card()), policy).findings]


def test_a_card_that_leaves_the_sign_in_to_a_skill_has_no_finding_on_the_card():
    card = by_skill(closed=[way("oauth")], open=None)
    assert shown(judged(listed(ADDRESS, card), policy_of(policy_agent()))) == [f"/skills/1: {OPEN}"]
