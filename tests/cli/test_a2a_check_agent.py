"""One agent checked on its own (1.47.0): `a2a_probe.check_agent` over the real fetcher on a scripted wire. It gives what the
scanner's own task gives for the same card, and the parsed card; it differs in one case, a key set the caller's budget did not
cover, where the card is judged all the same."""
from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from a2a_cards import card_bytes, clean_card
from a2a_wire import Wire

from spellwarden_scan import RuleSet, parse_agent_card
from spellwarden_scan.a2a_cardhash import card_parts
from spellwarden_scan.identity import agent_identity, server_identity

from spellwarden_cli import jws, net, probing
from spellwarden_cli.a2a_probe import AgentCheck, AgentTask, check_agent
from spellwarden_cli.agents import Trust
from spellwarden_cli.settings import agent_url_problem

SIGNED = Path(__file__).resolve().parents[1] / "fixtures" / "a2a" / "signed"
VECTORS = Path(__file__).resolve().parents[1] / "vectors"
RULES = RuleSet.baseline()
JSON = {"Content-Type": "application/json"}
SETTINGS = ".spellwarden/config.yml"
BASE = "https://agent.example.com/"
CARD_AT = "https://agent.example.com/.well-known/agent-card.json"
LEGACY_AT = "https://agent.example.com/.well-known/agent.json"
KEYS_AT = "https://agent.example.com/.well-known/jwks.json"  # what the card `es256-jku` names


def signed(name: str) -> bytes:
    return (SIGNED / f"{name}.json").read_bytes()


def keyset(name: str) -> jws.KeySet:
    return jws.load_jwks(signed(name), max_keys=jws.KEYS_MAX)


def check(url: str = BASE, fetcher: net.Fetcher | None = None, **options) -> AgentCheck:
    return check_agent(fetcher or net.Fetcher(), url, rules=RULES, location_path=SETTINGS, **options)


def by_the_scanner(url: str = BASE, fetcher: net.Fetcher | None = None):
    budget = probing._Budget(time.monotonic, seconds=60, requests=60)
    return AgentTask(url, RULES, Trust(), SETTINGS).run(lambda: fetcher or net.Fetcher(), budget)


def signature_naming(key_set_url: str) -> dict:
    """A signature entry whose header names `key_set_url`; it verifies under no key."""
    header = json.dumps({"alg": "ES256", "kid": "es256", "jku": key_set_url}).encode()
    return {"protected": base64.urlsafe_b64encode(header).rstrip(b"=").decode(), "signature": "AQ" * 42 + "AQ"}


def card_with_key_sets(*urls: str) -> bytes:
    """The signed card, with one more signature for each of `urls`."""
    card = json.loads(signed("es256-jku"))
    card["signatures"].extend(signature_naming(url) for url in urls)
    return json.dumps(card).encode()


def http_card() -> bytes:
    card = clean_card()
    card["supportedInterfaces"][0]["url"] = "http://agent.example.com/a2a"
    return card_bytes(card)


class Asked(net.Fetcher):
    """The real fetcher, which records what it was asked for and has no budget left from the request number `spent_from` on."""

    def __init__(self, spent_from: int | None = None) -> None:
        super().__init__()
        self.asked: list[str] = []
        self.spent_from = spent_from

    def get(self, url, **options):
        self.asked.append(url)
        if self.spent_from is not None and len(self.asked) >= self.spent_from:
            raise net.FetchError("budget")
        return super().get(url, **options)


# --- a card that was read ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [card_bytes(clean_card()), http_card(), signed("es256-jku"), signed("es256")],
                         ids=["clean", "a high finding", "signed with a jku", "signed without a key source"])
def test_a_card_is_judged_as_the_scanners_own_task_judges_it(monkeypatch, body):
    Wire(monkeypatch, {CARD_AT: (200, JSON, body), KEYS_AT: (200, JSON, signed("jwks"))})
    checked, task = check(), by_the_scanner()
    assert checked.report.status == "checked" and checked.report == task.report
    assert checked.report.card_sha256 == task.report.card_sha256 is not None
    assert (checked.findings, checked.notices) == (task.findings, task.notices)


def test_findings_name_the_agent_and_point_at_the_path_the_caller_gave(monkeypatch):
    Wire(monkeypatch, {CARD_AT: (200, JSON, http_card())})
    found = next(one for one in check().findings if one.finding.rule_id == "SW-A2A-004")
    assert (found.item, found.finding.location.path) == (f"a2a-agent:{BASE}", SETTINGS)


def test_the_parsed_card_and_the_signature_outcomes_make_the_cards_parts(monkeypatch):
    body = signed("es256-jku")
    Wire(monkeypatch, {CARD_AT: (200, JSON, body), KEYS_AT: (200, JSON, signed("jwks"))})
    checked = check()
    assert checked.document.root == json.loads(body)
    [signature] = checked.report.result.signatures
    assert (signature.outcome, signature.key_source) == ("verified", "jku")
    parts = card_parts(checked.document, checked.report.result.signatures)
    assert "signer" in parts.parts and parts.digest == card_parts(parse_agent_card("card", body)).digest


def test_every_request_has_two_headers_and_no_body(monkeypatch):
    wire = Wire(monkeypatch, {LEGACY_AT: (200, JSON, signed("es256-jku")), KEYS_AT: (200, JSON, signed("jwks"))})
    check()
    assert wire.urls == [CARD_AT, LEGACY_AT, KEYS_AT]
    for call in wire.calls:
        assert (call["method"], call["body"], set(call["headers"])) == ("GET", None, {"Accept", "User-Agent"}), call


# --- trusted keys ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("keys", "outcome", "status"), [("jwks", "verified", "verified"),
                                                         ("jwks-stranger", "untrusted_key", "invalid")])
def test_trusted_keys_judge_the_signature_and_no_key_set_is_requested(monkeypatch, keys, outcome, status):
    wire = Wire(monkeypatch, {CARD_AT: (200, JSON, signed("es256-jku")), KEYS_AT: (200, JSON, signed("jwks"))})
    result = check(trust=Trust("keys.json", "loaded", keyset(keys))).report.result
    assert [(one.outcome, one.key_source) for one in result.signatures] == [(outcome, "keys_file")]
    assert result.signature_status == status and wire.urls == [CARD_AT]


@pytest.mark.parametrize("options", [{}, {"trust": None}, {"trust": Trust()}], ids=["left out", "None", "no trusted keys"])
def test_without_trusted_keys_at_most_two_key_sets_are_fetched(monkeypatch, options):
    others = [f"https://agent.example.com/k{n}.json" for n in range(2)]
    wire = Wire(monkeypatch, {CARD_AT: (200, JSON, card_with_key_sets(*others)), KEYS_AT: (200, JSON, signed("jwks"))})
    signatures = check(**options).report.result.signatures
    assert wire.urls == [CARD_AT, KEYS_AT, others[0]]
    assert [(one.outcome, one.detail) for one in signatures] == [
        ("verified", None), ("key_unavailable", "http_status"), ("key_unavailable", "limit")]


@pytest.mark.parametrize("trust", [Trust(None, "loaded", keyset("jwks")), Trust(None, "none", keyset("jwks")),
                                   Trust(None, "missing"), Trust(None, "invalid")],
                         ids=["loaded", "a key set alone", "missing", "invalid"])
def test_trusted_keys_without_a_path_are_refused_before_any_request(monkeypatch, trust):
    wire = Wire(monkeypatch, {CARD_AT: (200, JSON, signed("es256-jku"))})
    with pytest.raises(ValueError, match="path"):
        check(trust=trust)
    assert wire.calls == []


# --- an approved card --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("options", "severity"), [({}, "medium"), ({"pinned": True}, "high")])
def test_a_card_that_differs_from_the_approved_one_is_a_finding(monkeypatch, options, severity):
    Wire(monkeypatch, {CARD_AT: (200, JSON, card_bytes(clean_card()))})
    approved = clean_card()
    approved["supportedInterfaces"][0]["url"] = "https://agent.example.com/before"
    baseline = card_parts(parse_agent_card("card", card_bytes(approved)))
    checked = check(baseline=baseline, **options)
    assert [(one.finding.rule_id, one.finding.severity) for one in checked.findings if one.finding.rule_id == "SW-A2A-024"] == [
        ("SW-A2A-024", severity)]


def test_the_approved_card_itself_is_no_finding_and_neither_is_a_card_with_nothing_to_compare(monkeypatch):
    Wire(monkeypatch, {CARD_AT: (200, JSON, card_bytes(clean_card()))})
    first = check()
    again = check(baseline=card_parts(first.document, first.report.result.signatures), pinned=True)
    assert first == again and "SW-A2A-024" not in {one.finding.rule_id for one in again.findings}


@pytest.mark.parametrize("more", [["https://down.example.com/jwks.json"], ["http://agent.example.com/jwks.json"],
                                  ["https://a.example.com/1", "https://b.example.com/2"]],
                         ids=["a key set that does not answer", "a key set not on https", "more key sets than are read"])
def test_a_check_that_could_not_compare_the_signer_says_so(monkeypatch, more):
    """The card names its own key sets, so it can bring about each of these: the approved signer is then not known to be the
    signer, and the caller hears it although nothing else changed."""
    Wire(monkeypatch, {CARD_AT: (200, JSON, signed("es256-jku")), KEYS_AT: (200, JSON, signed("jwks"))})
    first = check()
    assert (first.report.result.signature_status, first.not_judged) == ("verified", ())
    approved = card_parts(first.document, first.report.result.signatures)
    assert "signer" in approved.parts and check(baseline=approved).not_judged == ()
    Wire(monkeypatch, {CARD_AT: (200, JSON, card_with_key_sets(*more)), KEYS_AT: (200, JSON, signed("jwks"))})
    again = check(baseline=approved, pinned=True)
    assert again.not_judged == ("signer",) and "SW-A2A-024" not in {one.finding.rule_id for one in again.findings}
    assert check().not_judged == ()  # nothing to compare with


# --- the address -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("address", ["https://agent.example.com:99999/", "https://agent.example.com:abc/", "https://[::1",
                                     "https://deploy:hunter2@agent.example.com/", "https://agent.example.com/#hunter2",
                                     "https://agent.example.com:0/", "agent.example.com", "",
                                     "https://agent.example.com/" + "x" * 1000])
def test_an_address_the_settings_refuse_is_refused_before_any_request(monkeypatch, address):
    wire = Wire(monkeypatch)
    with pytest.raises(ValueError, match=r"^the agent's address (is|holds|has) ") as said:
        check(address)
    assert wire.calls == [] and "hunter2" not in str(said.value) and "example" not in str(said.value)


@pytest.mark.parametrize("status", [404, 410])
def test_a_base_address_without_a_card_is_asked_once_more_at_the_old_path(monkeypatch, status):
    wire = Wire(monkeypatch, {CARD_AT: (status, {}, b""), LEGACY_AT: (200, JSON, card_bytes(clean_card()))})
    checked = check()
    assert (checked.report.status, checked.report.path_form) == ("checked", "legacy_path")
    assert wire.urls == [CARD_AT, LEGACY_AT] and checked.document.root is not None


@pytest.mark.parametrize("status", [404, 410])
def test_a_direct_address_without_a_card_is_asked_once(monkeypatch, status):
    wire = Wire(monkeypatch, {"https://agent.example.com/card.json": (status, {}, b"")})
    checked = check("https://agent.example.com/card.json")
    assert (checked.report.status, checked.report.fail_reason, checked.report.path_form) == ("failed", "http_status", "direct")
    assert checked.report.fetch["http_status"] == status and wire.urls == ["https://agent.example.com/card.json"]


def test_the_address_asked_for_first_is_the_address_identified(monkeypatch):
    Wire(monkeypatch)
    rows = json.loads((VECTORS / "agent_identity.json").read_text(encoding="utf-8"))["identities"]
    fetched = [row["listed"] for row in rows if row["identity"] is not None and row["listed"].lower().startswith("https:")
               and agent_url_problem(row["listed"]) is None]
    assert len(fetched) > 10
    for listed in fetched:
        fetcher = Asked()
        check(listed, fetcher)
        assert server_identity(fetcher.asked[0]) == agent_identity(listed), listed


# --- no card was read --------------------------------------------------------------------------------------------------

def assert_no_card(checked: AgentCheck, reason: str) -> None:
    assert (checked.report.status, checked.report.fail_reason, checked.report.result) == ("failed", reason, None)
    assert checked.document is None and checked.findings == []
    [notice] = checked.notices
    assert (notice.code, notice.path) == ("a2a_fetch_failed", f"a2a-agent:{BASE}") and reason in notice.message


@pytest.mark.parametrize(("answer", "reason"), [
    ((500, {}, b""), "http_status"), ((200, JSON, b"x" * (2**20 + 1)), "too_large"),
    ((200, JSON, b'{"a":' * 130 + b"1" + b"}" * 130), "too_deep"), ((200, JSON, b"{nope"), "not_json"),
    ((200, JSON, b"\xff\xfe"), "not_utf8"), ((200, JSON, b"[1]"), "not_an_object"),
    ((200, JSON, b'{"a": 1, "a": 2}'), "duplicate_key"),
    ((302, {"Location": "http://agent.example.com/card.json"}, b""), "not_https"),
], ids=lambda value: value if isinstance(value, str) else "")
def test_an_answer_that_is_no_card_is_a_failed_check_with_its_reason(monkeypatch, answer, reason):
    Wire(monkeypatch, {CARD_AT: answer})
    checked = check()
    assert_no_card(checked, reason)
    assert checked.report.fetch["http_status"] == {"http_status": 500, "too_large": None, "not_https": None}.get(reason, 200)


def test_an_agent_on_a_private_address_is_a_failed_check(monkeypatch):
    wire = Wire(monkeypatch, addresses={"agent.example.com": "10.0.0.7"})
    assert_no_card(check(), "private_address")
    assert wire.calls == []


@pytest.mark.parametrize(("error", "reason"), [(net.FetchError("fetch_failed", "deadline"), "timeout"),
                                               (net.FetchError("fetch_failed", "ConnectionRefusedError"), "network")])
def test_an_agent_that_does_not_answer_is_a_failed_check(error, reason):
    class Silent(net.Fetcher):
        def get(self, url, **options):  # noqa: ARG002 -- the fetcher's shape
            raise error

    assert_no_card(check(fetcher=Silent()), reason)


def test_a_plain_http_address_is_refused_without_a_connection(monkeypatch):
    wire = Wire(monkeypatch, {CARD_AT: (200, JSON, card_bytes(clean_card()))})
    checked = check("http://agent.example.com/")
    assert (checked.report.status, checked.report.fail_reason, checked.document) == ("failed", "not_https", None)
    assert wire.calls == []


# --- the caller's budget -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("spent_from", [1, 2], ids=["at the first address", "at the old path"])
def test_a_budget_spent_before_the_card_is_a_skipped_check(monkeypatch, spent_from):
    Wire(monkeypatch)
    checked = check(fetcher=Asked(spent_from))
    assert (checked.report.status, checked.report.skip_reason, checked.report.fail_reason) == ("skipped", "budget", None)
    assert (checked.document, checked.findings, checked.notices) == (None, [], [])


def test_a_budget_spent_at_a_key_set_leaves_the_card_judged_and_says_which_signature_was_not_checked(monkeypatch):
    other = "https://agent.example.com/other.json"
    Wire(monkeypatch, {CARD_AT: (200, JSON, card_with_key_sets(other)), KEYS_AT: (200, JSON, signed("jwks"))})
    checked = check(fetcher=Asked(spent_from=3))
    assert checked.report.status == "checked" and checked.document.root is not None
    assert [(one.outcome, one.detail) for one in checked.report.result.signatures] == [
        ("verified", None), ("key_unavailable", "budget")]
    [notice] = [one for one in checked.notices if one.code == "a2a_keys_unavailable"]
    assert other in notice.message and "budget" in notice.message


def test_a_budget_spent_at_a_key_set_hides_no_finding_of_the_card(monkeypatch):
    card = json.loads(http_card())
    card["signatures"] = [signature_naming(KEYS_AT)]
    Wire(monkeypatch, {CARD_AT: (200, JSON, card_bytes(card))})
    assert "SW-A2A-004" in {one.finding.rule_id for one in check(fetcher=Asked(spent_from=2)).findings}


def test_the_scanners_own_task_is_skipped_when_the_budget_ends_during_a_key_set(monkeypatch):
    wire = Wire(monkeypatch, {CARD_AT: (200, JSON, signed("es256-jku")), KEYS_AT: (200, JSON, signed("jwks"))})
    task = AgentTask(BASE, RULES, Trust(), SETTINGS)
    assert by_the_scanner(fetcher=Asked(spent_from=2)) == task.skipped()  # the fetcher says so
    budget = probing._Budget(time.monotonic, seconds=60, requests=1)
    assert task.run(net.Fetcher, budget) == task.skipped() and wire.urls == [CARD_AT, CARD_AT]  # the phase's own budget
