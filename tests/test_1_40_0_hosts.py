"""Engine 1.40.0: one reading of a bracketed host. A plain IPv6 address is a host (its identity is the same on every Python
version and every spelling of it); `[abc:]` and an address with a zone are no host, so they get no server identity, no trace
address and no agent-card address. `url_parts` is unchanged."""
from __future__ import annotations

import hashlib

import pytest
from a2a_cards import clean_card

from spellwarden_scan import cyclonedx as cdx
from spellwarden_scan.a2a import parse_agent_card, validate_1_0
from spellwarden_scan.agentconfig import url_parts
from spellwarden_scan.hosts import bracketed_host, ipv6_text, is_plain_ipv6
from spellwarden_scan.identity import normalise_url, server_identity
from spellwarden_scan.otel.normalise import kept_url

PLAIN = [
    ("::1", "::1"), ("2001:DB8:0:0::1", "2001:db8::1"), ("::ffff:1.2.3.4", "::ffff:102:304"), ("::1:8080", "::1:8080"),
    ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"), ("0:0:0:0:0:0:0:0", "::"), ("1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"),
    ("0:0:1:0:0:0:0:2", "0:0:1::2"), ("FE80:0:0:0:0:0:0:1", "fe80::1"), ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
    ("0001:0002:0003:0004:0005:0006:0007:0000", "1:2:3:4:5:6:7:0"),
]


@pytest.mark.parametrize("host, text", PLAIN)
def test_the_canonical_text_of_a_plain_address_is_written_from_its_bytes(host, text):
    assert is_plain_ipv6(host) and ipv6_text(host) == text and bracketed_host(host) == f"[{text}]"
    assert ipv6_text(text) == text


@pytest.mark.parametrize("host", ["abc:", "::1%eth0", "fe80::1%25eth0", "fe80::1%1", "1.2.3.4", "", ":::", "1:2:3:4:5:6:7:8:9", "g::1",
                                  "::1/64", "v1.fe", "[::1]"])
def test_a_host_that_is_no_plain_address_is_refused(host):
    assert not is_plain_ipv6(host) and bracketed_host(host) is None


def test_url_parts_is_unchanged_and_gives_a_bracketed_host_without_its_brackets():
    assert url_parts("https://[2001:DB8::1]:443/x").host == "2001:db8::1"
    assert url_parts("https://[abc:]/mcp").host == "abc:"


def test_the_identity_of_every_spelling_of_one_address_is_one_hash_of_the_canonical_text():
    spellings = ["https://[2001:DB8:0:0::1]/mcp", "https://[2001:db8::1]:443/mcp/", "HTTPS://[2001:0db8:0000:0000:0000:0000:0000:0001]/mcp"]
    assert {server_identity(url) for url in spellings} == {hashlib.sha256(b"https://[2001:db8::1]/mcp").hexdigest()}
    assert server_identity("https://[::ffff:1.2.3.4]/mcp") == hashlib.sha256(b"https://[::ffff:102:304]/mcp").hexdigest()


@pytest.mark.parametrize("url", ["https://[abc:]/mcp", "https://[::1%25eth0]/mcp", "https://[fe80::1%eth0]/mcp",
                                 "https://[v1.fe]/mcp"])
def test_a_bracketed_host_that_is_no_plain_address_has_no_identity_and_no_trace_address(url):
    assert normalise_url(url) is None and server_identity(url) is None
    assert kept_url(url) is None


def test_a_plain_address_is_kept_in_a_trace_url():
    assert kept_url("https://[::1]:8080/mcp") == "https://[::1]:8080/mcp"
    assert kept_url("https://[2001:db8::1]/mcp/") == "https://[2001:db8::1]/mcp"


def test_a_cyclonedx_url_keeps_a_plain_address_as_written_and_drops_a_zone():
    assert cdx.reduce_url("https://[2001:db8::1]:8443/mcp?x=1") == "https://[2001:db8::1]:8443/mcp"
    assert cdx.reduce_url("https://[fe80::1%25eth0]/mcp") is None
    assert cdx.reduce_url("https://[abc:]/mcp") is None


def _url_reasons(url: str, binding: str = "JSONRPC") -> list[str]:
    card = clean_card()
    card["supportedInterfaces"][0].update(url=url, protocolBinding=binding)
    document = parse_agent_card("public/.well-known/agent-card.json", __import__("a2a_cards").card_bytes(card))
    return [issue.reason for issue in validate_1_0(document) if issue.pointer == "/supportedInterfaces/0/url"]


def test_an_agent_card_address_with_a_bracketed_host_that_is_no_address_is_not_absolute():
    assert _url_reasons("https://[abc:]/a2a") == ["not_absolute_uri"]
    assert _url_reasons("https://[fe80::1%25eth0]/a2a") == ["not_absolute_uri"]
    assert _url_reasons("https://[2001:db8::1]:8443/a2a") == []
    assert _url_reasons("[2001:db8::1]:50051", "GRPC") == []
    for host in ("[abc:]", "[....]", "[1.2.3.4]", "[:]"):  # brackets hold a plain IPv6 address or no host
        assert _url_reasons(f"{host}:50051", "GRPC") != [], host
