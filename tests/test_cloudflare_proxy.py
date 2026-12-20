"""Engine 1.41.0, Cloudflare sandbox egress export: the text of the three TypeScript files that never change, and the writer of the
files the Node tests read (`tests/cloudflare_ci.py`). What the proxy does is run by `tests/node/cloudflare_decide.test.mjs`."""
from __future__ import annotations

import re

import cloudflare_ci

from spellwarden_scan.exports.cloudflare_proxy import DECIDE_TS, EGRESS_TS, EXAMPLE_TS


def test_the_files_are_ascii_with_unix_line_ends_and_one_final_newline():
    for text in (DECIDE_TS, EGRESS_TS, EXAMPLE_TS):
        assert text.isascii() and "\r" not in text and text.endswith("}\n") and not text.endswith("\n\n")


def test_the_decision_module_has_no_import_so_node_and_cloudflare_read_it_as_it_is():
    assert not re.search(r"^\s*import\b", DECIDE_TS, re.MULTILINE) and "require(" not in DECIDE_TS
    assert "cloudflare:workers" not in DECIDE_TS and "fetch(" not in DECIDE_TS


def test_the_entrypoint_registers_only_what_the_policy_lists_and_starts_with_the_internet_off():
    assert 'from "cloudflare:workers"' in EGRESS_TS
    assert "for (const { method, target } of registrations(POLICY))" in EGRESS_TS
    assert EGRESS_TS.count('"*"') == 0 and "interceptAllOutboundHttp(handler)" in EGRESS_TS
    assert "export const SPELLWARDEN_START = { enableInternet: false } as const;" in EGRESS_TS
    assert 'redirect: "manual"' in EGRESS_TS and "enableInternet: true" not in EGRESS_TS


def test_the_example_registers_the_proxy_before_start_and_says_why():
    assert EXAMPLE_TS.index("registerSpellwardenEgress(container") < EXAMPLE_TS.index("container.start(")
    assert "...SPELLWARDEN_START" in EXAMPLE_TS and "before any other outbound intercept and before start()" in EXAMPLE_TS


def test_no_file_names_a_secret_or_reads_the_environment():
    for text in (DECIDE_TS, EGRESS_TS, EXAMPLE_TS):
        assert "process.env" not in text and "Authorization" not in text


def test_the_writer_puts_the_four_files_of_each_case_under_the_directory(tmp_path):
    cloudflare_ci.write(tmp_path / "out")
    for case in ("registry", "empty"):
        names = sorted(path.name for path in (tmp_path / "out" / case).iterdir())
        assert names == ["example-sandbox.ts", "spellwarden-egress-decide.ts", "spellwarden-egress-policy.ts", "spellwarden-egress.ts"]
    registry = (tmp_path / "out" / "registry" / "spellwarden-egress-policy.ts").read_text(encoding="ascii")
    empty = (tmp_path / "out" / "empty" / "spellwarden-egress-policy.ts").read_text(encoding="ascii")
    assert '"registry_version": 7' in registry and '"registry_version": null' in empty and '"origins": []' in empty


def test_the_writer_refuses_a_call_it_does_not_know(capsys):
    assert cloudflare_ci.main([]) == 2 and cloudflare_ci.main(["write"]) == 2 and cloudflare_ci.main(["read", "x"]) == 2
    assert "usage" in capsys.readouterr().err
