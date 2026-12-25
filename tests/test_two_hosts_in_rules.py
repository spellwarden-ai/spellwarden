"""Rules and identities that read an address judge one that names two hosts (`hosts.names_two_hosts`) as an address without one known
host: it is never taken for a loopback address or for the host of the card, and the evidence shows it with both hosts."""
from __future__ import annotations

import pytest
from a2a_cards import card_bytes, clean_card

from spellwarden_scan import CardOrigin, RuleSet, SignatureOutcome, evaluate_agent_card, parse_agent_card
from spellwarden_scan.identity import command_identity

REPOSITORY = CardOrigin("repository", "well_known")
LOOPBACK_FOR_SOME = ["http://public.example\\@127.0.0.1/a2a", "http://localhost\\@public.example/a2a", "HTTP://public.example\\@[::1]/a2a",
                     "http:\\\\public.example/a2a", "ht\ttp://public.example\\@localhost/a2a"]


def judged(card: dict, *, jku: str | None = None, origin: CardOrigin = REPOSITORY) -> dict[str, list[str]]:
    signatures = () if jku is None else (SignatureOutcome(index=0, alg="ES256", kid="k", jku=jku, key_source=None,
                                                          outcome="key_unavailable", detail="network"),)
    if jku is not None:
        card = {**card, "signatures": [{"protected": "e30", "signature": "AA"}]}
    result = evaluate_agent_card(parse_agent_card("card.json", card_bytes(card)), RuleSet.baseline(), origin=origin,
                                 signatures=signatures, location_path="card.json")
    found: dict[str, list[str]] = {}
    for finding in result.findings:
        found.setdefault(finding.rule_id, []).append(finding.evidence)
    return found


def at(url: str, **more) -> dict:
    card = {**clean_card(), **more}
    card["supportedInterfaces"] = [{**card["supportedInterfaces"][0], "url": url}]
    return card


@pytest.mark.parametrize("url", LOOPBACK_FOR_SOME)
def test_plain_http_to_two_hosts_is_reported_whichever_of_them_is_loopback(url):
    [evidence] = judged(at(url))["SW-A2A-004"]
    assert "public.example" in evidence and "\\" in evidence


@pytest.mark.parametrize("url", ["http://127.0.0.1/a2a", "http://localhost:8080/a\\b", "http://[::1]/a2a"])
def test_plain_http_to_a_loopback_host_is_still_not_reported(url):
    assert "SW-A2A-004" not in judged(at(url))


@pytest.mark.parametrize("url", LOOPBACK_FOR_SOME)
def test_plain_http_to_two_hosts_is_reported_for_a_sign_in_address_and_a_key_set(url):
    schemes = {"oidc": {"openIdConnectSecurityScheme": {"openIdConnectUrl": url}}}
    evidence = judged({**clean_card(), "securitySchemes": schemes}, jku=url)["SW-A2A-004"]
    assert len(evidence) == 2 and all("public.example" in text for text in evidence)


@pytest.mark.parametrize("url", ["https://public.example\\@127.0.0.1/a2a", "https://127.0.0.1\\@public.example/a2a"])
def test_a_card_at_two_hosts_is_no_local_development_card(url):
    open_card = {key: value for key, value in at(url).items() if key not in ("securitySchemes", "securityRequirements")}
    assert "SW-A2A-007" in judged(open_card)
    open_card["supportedInterfaces"][0]["url"] = "https://127.0.0.1/a2a"
    assert "SW-A2A-007" not in judged(open_card)


@pytest.mark.parametrize(("jku", "shown"), [
    ("https://evil.example\\@agent.example.com/keys?token=1", "https://evil.example\\@agent.example.com/keys"),
    ("https://agent.example.com\\@evil.example/keys", "https://agent.example.com\\@evil.example/keys"),
    ("https:\\\\agent.example.com/keys", "https:\\\\agent.example.com/keys"),
])
@pytest.mark.parametrize("origin", [REPOSITORY, CardOrigin("remote", "well_known", "https://agent.example.com/", "https://agent.example.com/")],
                         ids=["repository", "remote"])
def test_a_key_set_at_two_hosts_is_on_another_host_and_the_evidence_names_both(jku, shown, origin):
    [evidence] = judged(at("https://agent.example.com/a2a"), jku=jku, origin=origin)["SW-A2A-013"]
    assert evidence.endswith(f"key set on another host: {shown}")


def test_an_interface_at_two_hosts_gives_no_host_a_key_set_may_be_on():
    assert "SW-A2A-013" in judged(at("https://evil.example\\@agent.example.com/a2a"), jku="https://agent.example.com/keys")
    assert "SW-A2A-013" not in judged(at("https://agent.example.com/a2a"), jku="https://agent.example.com/keys")


@pytest.mark.parametrize(("url", "shown"), [
    ("https://a.example\\@b.example/x?q#f", "https://a.example\\@b.example/x"),
    ("HTTPS://A.example\\b.example/X", "https://a.example\\b.example/X"),
    ("https://user:secret@a.example\\@b.example/x", "https://a.example\\@b.example/x"),
    ("https://user:secret\\@b.example/x", "https://user:***\\@b.example/x"),
    ("https://a.example\\user:secret@b.example/x", "https://a.example\\***@b.example/x"),
    ("https://[::1]:80\\@b.example/x", "https://[::1]:***\\@b.example/x"),
    ("https:/\t/a.example\\", "https://a.example\\"),
])
def test_the_text_of_such_an_address_names_both_hosts_and_no_credential(url, shown):
    from spellwarden_scan.evidence import two_host_address
    assert two_host_address(url) == shown
    assert two_host_address(shown) == shown


@pytest.mark.parametrize("source", ["https://evil.example\\@registry.example/", "https:\\\\registry.example/"])
def test_a_command_that_loads_from_two_hosts_has_no_identity(source):
    result = command_identity("npx", ["-y", f"--registry={source}", "@scope/tool@1.2.3"], {})
    assert (result.identity, result.reason) == (None, "unresolved")
    good = command_identity("npx", ["-y", "--registry=https://registry.example/", "@scope/tool@1.2.3"], {})
    assert good.identity is not None and "src=https://registry.example/" in good.identity


@pytest.mark.parametrize(("address", "expected"), [
    ("https://stra\u00dfe.example/", True), ("https://STRA\u1e9eE.example/", True), ("https://\u03b1\u03c2.example:8443/x", True),
    ("https://a\u200cb.example", True), ("https://a\u200db.example?q", True), ("https:/\t/stra\u00dfe.example/", True),
    ("https://m\u00fcnchen.example/", False), ("https://\u0391\u03a3.example/", False), ("https://xn--strae-oqa.example/", False),
    ("https://strasse.example/stra\u00dfe?\u200d", False), ("https://stra\u00dfe@b.example/", False),
])
def test_a_host_the_two_versions_of_the_standard_read_differently(address, expected):
    from spellwarden_scan.hosts import name_read_two_ways
    assert name_read_two_ways(address) is expected
