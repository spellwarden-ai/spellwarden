"""Engine 1.41.0, Cloudflare sandbox egress export: `egress_origin`, `EgressSnapshot`, `route_origins` and the policy file."""
from __future__ import annotations

import json
import re

import pytest

from spellwarden_scan.exports.cloudflare import (
    MAX_EGRESS_ORIGINS, MAX_PORT_TARGETS, EgressSnapshot, PortTarget, Unroutable, egress_origin, policy_document, policy_ts,
    route_origins,
)

BUILT = "2026-12-20T10:00:00Z"


@pytest.mark.parametrize("url, origin", [
    ("https://mcp.example.com/mcp", "https://mcp.example.com"),
    ("HTTPS://MCP.Example.COM:443/x?y#z", "https://mcp.example.com"),
    ("http://mcp.example.com:80", "http://mcp.example.com"),
    ("https://mcp.example.com:8443/", "https://mcp.example.com:8443"),
    ("http://10.0.0.7:8080/mcp", "http://10.0.0.7:8080"),
    ("https://10.0.0.8", "https://10.0.0.8"),
    ("https://a-b.example.com:65535", "https://a-b.example.com:65535"),
    ("https://localhost", "https://localhost"),
])
def test_an_address_the_export_can_name_is_read_as_its_origin(url, origin):
    assert egress_origin(url) == origin


@pytest.mark.parametrize("url", [
    None, "", "mcp.example.com", "ftp://mcp.example.com", "wss://mcp.example.com", "stdio://x", "https://", "https://[::1]/mcp",
    "https://[2001:db8::1]:8443", "https://user@mcp.example.com", "https://user:pw@mcp.example.com",
    "https://mcp.example.com:0", "https://mcp.example.com:65536", "https://mcp.example.com:08", "https://mcp.example.com:+8",
    "https://mcp.example.com:\u00b2", "https://mcp.example.com:80a", "https://mcp.example.com:",
    "https://0x7f.1", "https://0x7f000001", "https://2130706433", "https://127.1", "https://1.2.3", "https://01.2.3.4",
    "https://256.1.1.1", "https://1.2.3.4.5", "https://a_b.example.com", "https://-a.example.com", "https://a-.example.com",
    "https://a..example.com", "https://.example.com", "https://m\u00fcnchen.example", "https://" + "a" * 64 + ".example",
    "https://" + ".".join(["a" * 60] * 5), "https://mcp.example.com\n", "https://mcp .example.com", "https://*.example.com",
])
def test_an_address_it_cannot_name_safely_is_refused(url):
    assert egress_origin(url) is None


def snapshot(*urls: str, **more) -> EgressSnapshot:
    return EgressSnapshot(tuple(sorted({egress_origin(u) for u in urls})), 3, BUILT, **more)


def test_a_snapshot_holds_sorted_unique_origins_the_export_reads_as_they_are():
    ok = snapshot("https://b.example.com", "https://a.example.com:8443")
    assert ok.origins == ("https://a.example.com:8443", "https://b.example.com") and ok.servers_without_host == 0
    for origins in (("https://b.example.com", "https://a.example.com"), ("https://a.example.com", "https://a.example.com"),
                    ("https://A.example.com",), ("https://a.example.com:443",), ("https://a.example.com/x",), ("ftp://a.example.com",)):
        with pytest.raises(ValueError):
            EgressSnapshot(origins, 1, BUILT)


def test_a_snapshot_is_bounded_and_its_other_fields_are_checked():
    many = tuple(sorted(f"https://h{n:04d}.example.com" for n in range(MAX_EGRESS_ORIGINS)))
    assert len(EgressSnapshot(many, 1, BUILT).origins) == 1000
    with pytest.raises(ValueError):
        EgressSnapshot(tuple(sorted((*many, "https://zzz.example.com"))), 1, BUILT)
    for bad in ({"registry_version": -1}, {"registry_version": True}, {"registry_version": 1.0}, {"read_at": ""},
                {"read_at": "\u00e9"}, {"read_at": "x" * 41}, {"read_at": "2026\n\n## Injected heading"}, {"read_at": BUILT + "\n"}, {"servers_without_host": -1}, {"servers_denied": True},
                {"servers_unreachable": "1"}):
        with pytest.raises(ValueError):
            EgressSnapshot((), **{"registry_version": 1, "read_at": BUILT, **bad})


def test_route_origins_sorts_each_origin_into_broad_a_port_target_or_unroutable():
    origins = tuple(sorted(egress_origin(u) for u in (
        "https://a.example.com", "http://b.example.com", "https://c.example.com:8443", "http://10.0.0.7:8080",
        "https://10.0.0.8", "https://10.0.0.9:8443", "http://d.example.com:8081", "http://10.0.0.10")))
    broad, ports, unroutable = route_origins(origins)
    assert broad == ("http://10.0.0.10", "http://b.example.com", "https://a.example.com")
    assert ports == (PortTarget("http://10.0.0.7:8080", "http", "10.0.0.7:8080"),
                     PortTarget("https://c.example.com:8443", "https", "c.example.com:8443"))
    assert unroutable == (Unroutable("http://d.example.com:8081", "plain HTTP on a port other than 80"),
                          Unroutable("https://10.0.0.8", "HTTPS to an IP address"),
                          Unroutable("https://10.0.0.9:8443", "HTTPS to an IP address"))


def test_route_origins_takes_forty_port_targets_in_sorted_order_and_names_the_rest():
    origins = tuple(sorted(f"https://h{n:03d}.example.com:8443" for n in range(MAX_PORT_TARGETS + 3)))
    _broad, ports, unroutable = route_origins(origins)
    assert [p.origin for p in ports] == list(origins[:40]) and MAX_PORT_TARGETS == 40
    assert [(u.origin, u.reason) for u in unroutable] == [(o, "more than 40 servers on other ports") for o in origins[40:]]


def test_the_policy_file_holds_the_snapshot_and_nothing_of_the_pack_but_its_name_version_and_time():
    shown = snapshot("https://a.example.com", "https://b.example.com:8443", "http://c.example.com:81")
    text = policy_ts("Demo Pack", "1.0", BUILT, shown).decode("ascii")
    assert text.startswith("// Spellwarden egress policy (SW-EG-005)")
    assert 'import type { Policy } from "./spellwarden-egress-decide.ts";\n\nexport const POLICY: Policy = {' in text
    assert text.endswith("};\n")
    document = json.loads(text[text.index("= {") + 2:text.rindex(";")])
    assert document == policy_document("Demo Pack", "1.0", BUILT, shown)
    assert document["registry_version"] == 3 and document["origins"] == list(shown.origins)
    assert document["port_targets"] == [{"method": "https", "origin": "https://b.example.com:8443", "target": "b.example.com:8443"}]
    assert document["unroutable"] == [{"origin": "http://c.example.com:81", "reason": "plain HTTP on a port other than 80"}]


def test_without_a_snapshot_the_policy_holds_no_host_and_no_registry_version():
    document = policy_document("Demo Pack", "1.0", BUILT, None)
    assert document == {"pack": "Demo Pack", "version": "1.0", "built": BUILT, "registry_version": None, "origins": [],
                        "port_targets": [], "unroutable": []}


def test_the_policy_file_is_ascii_and_the_same_for_the_same_input():
    shown = snapshot("https://a.example.com")
    one = policy_ts('Pack "\u00e9"\n', "1.0", BUILT, shown)
    assert one == policy_ts('Pack "\u00e9"\n', "1.0", BUILT, shown) and one.isascii()
    assert "\\u00e9" in one.decode("ascii") and re.search(r"\\n", one.decode("ascii"))
