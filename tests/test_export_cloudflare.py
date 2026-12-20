"""Engine 1.41.0, Cloudflare sandbox egress export: the six files, the README and the refusals of `cloudflare_files`."""
from __future__ import annotations

import dataclasses
import hashlib
import re

import pytest

from spellwarden_scan.exports.cloudflare import (
    DECIDE_PATH, EGRESS_PATH, EXAMPLE_PATH, POLICY_PATH, EgressSnapshot, cloudflare_files, egress_origin,
)
from spellwarden_scan.exports.cloudflare_proxy import DECIDE_TS, EGRESS_TS, EXAMPLE_TS
from spellwarden_scan.packs import baseline_pack

BUILT = "2026-12-20T10:00:00Z"
URLS = ("https://a.example.com/mcp", "https://b.example.com:8443/mcp", "http://c.example.com:8080/mcp", "https://10.0.0.1/mcp")
SNAPSHOT = EgressSnapshot(tuple(sorted(egress_origin(u) for u in URLS)), 3, "2026-12-20T09:00:00Z", servers_without_host=2)


def readme(files) -> str:
    return files["SPELLWARDEN-README.md"].decode("ascii")


def off():
    pack = baseline_pack()
    return dataclasses.replace(pack, rules=tuple((i, i != "SW-EG-005" and on) for i, on in pack.rules))


def test_the_export_holds_six_files_and_the_three_fixed_ones_are_the_proxy_text():
    files = cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT)
    assert sorted(files) == ["SHA256SUMS", "SPELLWARDEN-README.md", "cloudflare/example-sandbox.ts", "cloudflare/spellwarden-egress-decide.ts",
                             "cloudflare/spellwarden-egress-policy.ts", "cloudflare/spellwarden-egress.ts"]
    assert files[EGRESS_PATH] == EGRESS_TS.encode() and files[DECIDE_PATH] == DECIDE_TS.encode() and files[EXAMPLE_PATH] == EXAMPLE_TS.encode()
    assert all(content.isascii() and b"\r" not in content for content in files.values())


def test_the_sums_name_the_five_other_files_and_equal_their_digests():
    files = cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT)
    lines = files["SHA256SUMS"].decode("ascii").splitlines()
    assert [line.split("  ", 1)[1] for line in lines] == sorted(path for path in files if path != "SHA256SUMS")
    assert all(line.split("  ", 1)[0] == hashlib.sha256(files[line.split("  ", 1)[1]]).hexdigest() for line in lines)


def test_the_same_input_gives_the_same_bytes_and_a_snapshot_changes_only_the_policy_the_sums_and_the_readme():
    one = cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT)
    assert one == cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT)
    none = cloudflare_files(baseline_pack(), built_at=BUILT)
    assert {path for path in one if one[path] != none[path]} == {POLICY_PATH, "SPELLWARDEN-README.md", "SHA256SUMS"}


def test_the_readme_with_a_snapshot_names_the_registry_the_counts_and_what_the_proxy_cannot_route():
    text = readme(cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT))
    assert "- Hosts from: the private registry at version 3, read 2026-12-20T09:00:00Z (4 server addresses)" in text
    assert "- SW-EG-005 (hosts admitted when the export was built; HTTP and HTTPS only):" in text
    assert "this file holds the server addresses admitted at version 3, read at 2026-12-20T09:00:00Z, and it does not follow the registry" in text
    assert "- 2 admitted servers have an address the proxy cannot match (for example an IPv6 address) and add nothing." in text
    assert "advisory denies them" not in text and "could not reach them" not in text
    assert ("## Admitted but not reachable through this proxy\n\n- http://c.example.com:8080: plain HTTP on a port other than 80\n"
            "- https://10.0.0.1: HTTPS to an IP address\n\nCloudflare blocks requests to these addresses; nothing outside your registry "
            "is allowed because of them.") in text
    more = dataclasses.replace(SNAPSHOT, servers_denied=1, servers_unreachable=4)
    both = readme(cloudflare_files(baseline_pack(), built_at=BUILT, egress=more))
    assert "- 1 admitted servers are left out because a published advisory denies them." in both
    assert "- 4 servers are out of your registry because the latest scan could not reach them, so their addresses are not in this file." in both


def test_the_readme_says_what_was_checked_and_claims_nothing_more():
    text = readme(cloudflare_files(baseline_pack(), built_at=BUILT, egress=SNAPSHOT))
    assert "Cloudflare documents that with `enableInternet: false` all other traffic is denied." in text
    assert "wrangler dev 4.176.0, checked on 20 December 2026), other TCP connections opened and carried nothing, but UDP packets" in text
    assert "This export does not stop them, and we have not checked UDP on Cloudflare's network" in text
    assert "container API (Sandbox SDK 1.0) as documented on 20 December 2026.\n" in text  # and no date of a run of this export
    assert "The proxy decides by address: scheme, host and port, never the path." in text
    assert "compatibility date must be 2025-11-17 or later" in text and "HTTPS requests to a bare IP address fail." in text
    assert not re.search(r"[\u2013\u2014!]", text) and re.search(r"\b(blocks|blocked) all\b", text) is None


def test_without_a_registry_the_policy_holds_no_host_and_the_readme_says_so():
    files = cloudflare_files(baseline_pack(), built_at=BUILT)
    text = readme(files)
    assert "- Hosts from: none (this organisation has no private registry)" in text
    assert "this file holds no registry host, and it does not follow the registry" in text
    assert "Not enforced here: this organisation has no private registry, so no host is admitted; the proxy allows only the hosts you add yourself." in text
    assert '"registry_version": null' in files[POLICY_PATH].decode() and "## Admitted but not reachable" not in text


def test_with_sw_eg_005_off_the_export_is_built_with_no_host_and_says_nothing_is_enforced():
    files = cloudflare_files(off(), built_at=BUILT)
    text = readme(files)
    assert "- Hosts from: none (SW-EG-005 is off in this pack)" in text
    assert "- Nothing is enforced: SW-EG-005 is off in this pack. The proxy in this export holds no registry host and allows only the hosts you add." in text
    assert '"origins": []' in files[POLICY_PATH].decode()
    with pytest.raises(ValueError, match="SW-EG-005 is off"):
        cloudflare_files(off(), built_at=BUILT, egress=SNAPSHOT)
