"""1.47.0: a delegation policy in whole runs: what a signed statement says of a card whose call the policy refuses, and the exit
code for a card of the repository that declares no authentication."""
from __future__ import annotations

import json
from datetime import date

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire
from conftest import write_tree
from test_a2a_probe import card_routes
from test_a2a_run import scan as scan_repository
from test_attestation_output import by_subject
from test_delegation_run import CONFIG, ENDPOINT, HERE, POLICY, REPOSITORY, on_push, policy_of, settings_of
from test_rules_a2a_delegation import policy_agent

from spellwarden_cli import run
from spellwarden_cli.output import FORMATS
from spellwarden_cli.output import attestation as output
from spellwarden_cli.settings import A2a, Settings

CALLED = "https://agent.example.com/"
SUBJECT = f"agent-card:{CALLED}"


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    """Scans of one repository that calls `CALLED`, whose card is fetched, under the policy given."""
    Wire(monkeypatch, card_routes(body=card_bytes(clean_card())))
    root = write_tree(tmp_path / "repo", {"README.md": "x\n"})

    def scan(policy: str | None):
        a2a = A2a(agents=(CALLED,)) if policy is None else A2a(agents=(CALLED,), policy=POLICY, policy_bytes=policy.encode())
        return run.scan(run.ScanOptions(root=str(root), settings=Settings(probe=True, a2a=a2a), as_of=date(2026, 12, 21), env={},
                                        context=HERE, attestation=True))
    return scan


def statement_of(report) -> dict:
    return json.loads(FORMATS["attestation"](report))


@pytest.mark.parametrize("policy", [
    policy_of(policy_agent("archive")),
    policy_of(policy_agent(card_url=CALLED, callers=["repo:github:github.com/acme/other"])),
], ids=["agent not listed", "caller not named"])
def test_a_statement_files_a_call_the_policy_refuses_outside_the_agents_card(scanned, policy):
    plain, refused = scanned(None), scanned(policy)
    before, after = statement_of(plain), statement_of(refused)
    assert by_subject(before, SUBJECT)["rules"]  # the card has a finding of its own, and keeps it
    assert by_subject(after, SUBJECT) == by_subject(before, SUBJECT)
    was, now = before["predicate"]["outside_items"], after["predicate"]["outside_items"]
    assert now == {**was, "open_counts": {**was["open_counts"], "high": was["open_counts"]["high"] + 1}}
    outside = output.outside_items(refused, refused.attestation)
    assert [(row.finding.rule_id, counts) for row, counts in outside if row.finding.rule_id.startswith("SW-A2A-")] == [
        ("SW-A2A-020", True)]
    assert refused.exit_code() == 1


def test_a_statement_keeps_what_the_policy_finds_on_the_card_with_the_card(scanned):
    plain, judged = scanned(None), scanned(policy_of(policy_agent(card_url=CALLED), kinds=("mtls",)))
    before, after = statement_of(plain), statement_of(judged)
    assert by_subject(after, SUBJECT)["open_counts"]["high"] == by_subject(before, SUBJECT)["open_counts"]["high"] + 1
    assert after["predicate"]["outside_items"] == before["predicate"]["outside_items"]


def test_a_card_without_authentication_fails_the_policy_that_a_card_with_an_api_key_fails(run_cli, make_repo, tmp_path):
    key = {"securitySchemes": {"key": {"apiKeySecurityScheme": {"location": "header", "name": "X-Key"}}},
           "securityRequirements": [{"schemes": {"key": {"list": []}}}]}
    nothing = {name: value for name, value in clean_card().items() if name not in ("securitySchemes", "securityRequirements")}
    own = policy_agent("agent", repository=REPOSITORY, endpoint=ENDPOINT, card_url=CALLED)
    results = {}
    for name, card in (("oauth", clean_card()), ("key", {**clean_card(), **key}), ("nothing", nothing)):
        files = {CONFIG: settings_of(cards=["agent-card.json"]), POLICY: policy_of(own), "agent-card.json": card_bytes(card).decode()}
        code, report, _ = scan_repository(run_cli, make_repo, tmp_path / name, files, env=on_push(tmp_path))
        results[name] = code, [row["evidence"] for row in report["findings"] if row["rule_id"] == "SW-A2A-022"]
        assert [entry["delegation"] for entry in report["agents"]] == ["governed"]
    assert results == {"oauth": (0, []), "key": (1, ["/securityRequirements/0: accepts api_key only"]),
                       "nothing": (1, ["/: accepts a caller without authentication"])}
