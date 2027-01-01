"""Spec 6.2 and 6.12, claim C10: the exit code precedence 2 > 1 > 3 and the
total orders of spec 6.9, on `Report` values built directly."""
from __future__ import annotations

import itertools
import json
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest
from a2a_cards import card_bytes
from a2a_rule_cases import VERIFIED, WELL_KNOWN, outcome, signed_card

from spellwarden_scan import (RULES_VERSION, CardOrigin, Finding, Location, RuleSet, __version__, evaluate_agent_card,
                              parse_agent_card)
from spellwarden_scan.gate import gate_finding
from spellwarden_scan.rules.a2a import DELEGATION_VALUES
from spellwarden_cli.discover import Item
from spellwarden_cli.report import AgentReport, LockState, Notice, ProbeReport, Report, ReportFinding, to_json_dict

SCHEMA = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "report.schema.json").read_text(encoding="utf-8"))


def _finding(rule_id="SW-SKL-007", severity="high", path="a/run.sh", line=1, fingerprint="f" * 64):
    return Finding(rule_id, severity, "title", Location(path, line), "evidence", fingerprint)


def _report(*, errors=(), findings=(), lock=None, fail_on="high", notices=(), items=(), probes=()):
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of="2026-12-01", fail_on=fail_on,
                  items=tuple(items), findings=tuple(findings), probes=tuple(probes), lock=lock or LockState(), notices=tuple(notices),
                  errors=tuple(errors), repo_prefix="", rules=RuleSet.baseline())


ERROR = Notice("not_json", ".mcp.json", "broken")
FAILING = ReportFinding(_finding(), "a")
STALE = LockState("stale", added=({"kind": "skill", "path": "a"},))


@pytest.mark.parametrize("error, failing, stale, expected", [
    (e, f, s, 2 if e else 1 if f else 3 if s else 0) for e, f, s in itertools.product((False, True), repeat=3)])
def test_exit_code_precedence(error, failing, stale, expected):
    report = _report(errors=[ERROR] if error else [], findings=[FAILING] if failing else [],
                     lock=STALE if stale else LockState())
    assert report.exit_code() == expected


def test_absent_lock_is_three_and_not_checked_is_zero():
    assert _report(lock=LockState("absent")).exit_code() == 3
    assert _report(lock=LockState("ok")).exit_code() == 0
    assert _report(lock=LockState()).exit_code() == 0


@pytest.mark.parametrize("fail_on, severity, expected", [
    ("high", "critical", 1), ("high", "high", 1), ("high", "medium", 0), ("medium", "medium", 1), ("low", "low", 1),
    ("critical", "high", 0), ("never", "critical", 0)])
def test_fail_on_threshold(fail_on, severity, expected):
    assert _report(findings=[ReportFinding(_finding(severity=severity), "a")], fail_on=fail_on).exit_code() == expected


def test_suppressed_findings_do_not_fail():
    accepted = ReportFinding(_finding(severity="critical"), "a", suppressed=True,
                             baseline={"reason": "r", "added": "2026-11-01", "expires": "2026-12-31"})
    assert _report(findings=[accepted]).exit_code() == 0


AGENT = "a2a-agent:https://agent.example.com/"
CARD_FINDING = ReportFinding(_finding("SW-A2A-004", "high", ".spellwarden/config.yml", None), AGENT)
NOT_ADMITTED = ReportFinding(
    gate_finding("agent", ".spellwarden/config.yml", None, "https://agent.example.com/", "a" * 64, "not_admitted"), AGENT)
ACCEPTED = replace(NOT_ADMITTED, suppressed=True, baseline={"reason": "r", "added": "2026-11-01", "expires": "2026-12-31"})


def _with_agent(counts, **parts):
    """A report with one remote agent whose card was read; `counts` is false for an agent on a pull or merge request."""
    return replace(_report(**parts), agents=(AgentReport(AGENT, "remote", "well_known", "checked", counts_toward_exit=counts),))


@pytest.mark.parametrize("parts, expected", [
    ({"findings": [CARD_FINDING]}, 0),
    ({"findings": [NOT_ADMITTED]}, 1),
    ({"findings": [CARD_FINDING, NOT_ADMITTED]}, 1),
    ({"findings": [ACCEPTED]}, 0),
    ({"findings": [CARD_FINDING, ACCEPTED]}, 0),
    ({"findings": [NOT_ADMITTED], "fail_on": "critical"}, 0),
    ({"findings": [NOT_ADMITTED], "fail_on": "never"}, 0),
    ({"findings": [NOT_ADMITTED], "errors": [ERROR]}, 2)])
def test_the_registry_gate_counts_for_a_remote_agent_on_a_request(parts, expected):
    assert _with_agent(False, **parts).exit_code() == expected


def test_a_registry_finding_on_an_item_without_an_agent_report_fails():
    assert _report(findings=[NOT_ADMITTED]).exit_code() == 1
    assert _with_agent(False, findings=[replace(NOT_ADMITTED, item="a2a-agent:https://other.example.com/")]).exit_code() == 1


@pytest.mark.parametrize("counts, findings, lock, expected", [
    (False, [], LockState(), 0), (True, [], LockState(), 0),
    (False, [CARD_FINDING], LockState(), 0), (True, [CARD_FINDING], LockState(), 1),
    (False, [CARD_FINDING], STALE, 3), (True, [CARD_FINDING], STALE, 1),
    (False, [CARD_FINDING, FAILING], LockState(), 1)])
def test_without_a_registry_finding_only_the_agents_that_count_can_fail(counts, findings, lock, expected):
    assert _with_agent(counts, findings=findings, lock=lock).exit_code() == expected


def test_sorted_applies_every_total_order():
    findings = [ReportFinding(_finding("SW-SKL-009", "medium", "b", 2), "b"), ReportFinding(_finding("SW-SKL-004", "critical", "z", 9), "z"),
                ReportFinding(_finding("SW-SKL-009", "medium", "b", None), "b"), ReportFinding(_finding("SW-SKL-007", "high", "a", 3), "a")]
    report = _report(findings=findings, items=[Item("skill", "z", "z"), Item("mcp-config", ".mcp.json", ".mcp.json")],
                     notices=[Notice("b", "x", "m"), Notice("a", "y", "m")], errors=[Notice("unreadable", "b", "m"), Notice("crash", "", "m")],
                     probes=[ProbeReport("y", "skipped", "limit", None), ProbeReport("x", "skipped", "budget", None)],
                     lock=LockState("stale", changed=({"kind": "skill", "path": "b"}, {"kind": "document", "path": "z"})))
    ordered = report.sorted()
    assert [(rf.finding.rule_id, rf.finding.location.line) for rf in ordered.findings] == [
        ("SW-SKL-004", 9), ("SW-SKL-007", 3), ("SW-SKL-009", None), ("SW-SKL-009", 2)]
    assert [i.kind for i in ordered.items] == ["mcp-config", "skill"]
    assert [n.code for n in ordered.notices] == ["a", "b"]
    assert [e.code for e in ordered.errors] == ["crash", "unreadable"]
    assert [p.item for p in ordered.probes] == ["x", "y"]
    assert [c["kind"] for c in ordered.lock.changed] == ["document", "skill"]


def test_json_dict_shape():
    document = to_json_dict(_report(findings=[FAILING], items=[Item("skill", "a", "a")]))
    assert sorted(document) == ["as_of", "errors", "exit_code", "fail_on", "findings", "items", "lock", "notices", "probes",
                                "rules_version", "scanner_version", "schema"]
    assert document["findings"][0]["item"] == "a" and document["findings"][0]["suppressed"] is False
    assert document["findings"][0]["baseline"] is None
    assert document["lock"] == {"status": "not_checked", "added": [], "removed": [], "changed": []}
    assert document["items"] == [{"kind": "skill", "path": "a", "name": "a", "plugin": None}]


# --- O3 spec 6.9 ---------------------------------------------------------------------------------------------------

TODAYS_NOTICE_CODES = (
    "no_agent_content", "git_unavailable", "exec_bits_unknown", "symlink_skipped", "file_too_large", "non_utf8_path",
    "upload_paths_scan_root", "findings_truncated", "baseline_mismatch", "baseline_expired", "probe_private_untrusted",
    "probe_fork_disabled", "probe_skipped", "comment_permission", "comment_failed", "comment_token_missing",
    "comment_no_request", "ping_url_ignored", "file_missing", "reference_not_config", "settings_from_base",
    "base_unavailable", "skill_name_case")
TODAYS_ERROR_CODES = (
    "too_large", "not_utf8", "not_json", "duplicate_key", "too_deep", "not_an_object", "truncated", "unsafe_path",
    "case_collision", "unreadable", "package_too_large", "path_not_directory", "settings_invalid", "baseline_invalid",
    "lock_unreadable", "invalid_input", "crash")


def test_notice_and_error_codes_are_todays_plus_the_closed_lists_of_spec_6_9():
    from spellwarden_cli.report import ERROR_CODES, NOTICE_CODES

    assert NOTICE_CODES == TODAYS_NOTICE_CODES + (
        "connected", "connected_fallback", "dependabot_free_mode", "fork_free_mode", "api_url_override",
        "reg_baseline_from_base", "gate_scope_all", "org_rules_skipped", "plugin_marketplace_unknown", "uploaded",
        "upload_failed", "upload_skipped", "upload_ci_only", "upload_disabled", "registry_gate_off",
        "mcp_rules_need_probe", "policy_newer_than_scanner",
        "a2a_not_card", "a2a_agents_need_probe", "a2a_fetch_failed", "a2a_signature_unverified",
        "a2a_keys_unavailable", "a2a_keys_missing", "a2a_key_without_kid", "a2a_private_key_in_jwks",
        "instructions_front_matter", "probe_list_incomplete", "workstation_uploaded", "client_not_found",
        # 1.15.0: the probed tool hashes of the lock file
        "tools_changed", "tools_not_compared",
        # 1.17.0: the description lint and the model-assisted analyzer
        "description_lint", "model_assisted", "analysis_incomplete",
        # 1.17.0: `ci-run gitlab` on a merge request from a fork without SPELLWARDEN_MODEL_KEY
        "analyzer_no_key",
        # 1.18.0: a preset other than balanced applied
        "preset",
        # 1.19.0: `scan --staged` ignored SPELLWARDEN_ORG or SPELLWARDEN_API_KEY, or, in CI, `connected.required`
        "staged_credentials_ignored", "staged_connected_required",
        # 1.31.0: a framework declaration with a value computed at run time
        "framework_declaration_computed",
        # 1.31.0: the dependency lookup of --osv and --osv-db, and the SW-DEP findings the upload leaves out
        "osv_fork_disabled", "osv_lookup_incomplete", "osv_record_unread", "osv_not_looked_up", "osv_db_age",
        "dependency_findings_not_uploaded",
        # 1.31.0 (review m5): a guard the scanner does not read through
        "guard_not_read",
        # 1.33.0: the engine's notices about caches, archive members and document text
        "bytecode_not_judged", "archive_members_not_read", "document_text_not_read",
        # 1.33.0 (verification r6 Z9): a text or script name whose bytes start as a data file, read as text
        "binary_named_as_text", "text_read_with_errors",
        # 1.34.0 (text reading model spec 5): the hosts the `package_sources` setting accepted
        "package_sources_accepted",
        # 1.37.0: the advisory check
        "advisories_live", "advisories_not_looked_up", "advisories_cache_unused", "advisories_feed_disagrees", "advisories_not_compared",
        "advisory_withdrawn", "advisory_findings_truncated", "advisory_findings_not_uploaded", "advisories_ignored_files",
        # 1.40.0: the registry does not admit a server because the latest scan could not reach it
        "registry_server_unreachable",
        # 1.45.0: an archive the scanner does not open; no current attestation for an item; attestations that could not be saved
        "archive_not_read", "attestation_not_available", "attestations_not_saved",
        # 1.46.0: a submodule, a nested repository or a linked worktree the scan did not enter
        "nested_repository",
        # 1.49.0: a dependency folder inside a skill, read for hidden payloads only
        "dependency_folder",
        # 2.3.0: the dependency folders the scan left out
        "dependency_dir_skipped",
        # 1.47.0: a probed server whose texts were not all judged in the time for one server or before --time-limit
        "probe_not_judged",
        # 1.47.0: the delegation policy
        "a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing",
        # 1.47.0: a request scanned with --config whose base revision's settings file cannot be read
        "a2a_base_settings_unread",
        # 1.47.0: a judged agent whose card the probe phase did not reach in time
        "a2a_card_not_checked",
        # 2.0.0: `--follow-references`
        "references_fork_disabled", "reference_not_judged", "reference_not_pinned", "reference_not_locked", "reference_changed",
        # 2.0.0: `--inspect-packages`
        "packages_fork_disabled", "package_not_inspected", "package_hash_mismatch", "second_opinion",
        "model_hosts_accepted", "package_findings_not_uploaded",
        # the files that are not clean UTF-8, one notice for the scan
        "text_not_clean_utf8")
    assert ERROR_CODES == TODAYS_ERROR_CODES + (
        "connected_config", "connected_key_invalid", "connected_no_credential", "connected_auth", "connected_subscription",
        "connected_ci_key_required", "connected_forbidden", "connected_rate_limited", "connected_unavailable",
        "connected_required", "policy_not_found", "policy_invalid", "org_rules_incomplete", "registry_check_failed",
        "registry_check_too_large",
        # 1.13.0: repository content left unread by a limit is an incomplete scan
        "a2a_cards_limit", "instructions_limit",
        # 1.14.0 (phase 3 batch 2a spec 11.6)
        "user_instructions_limit", "user_skills_limit", "workstation_no_credential", "workstation_label_missing",
        "workstation_upload_too_large", "workstation_upload_failed",
        # 1.17.0: spec:Q4, written when `analysis.incomplete_analysis_is_scan_error` says so
        "analysis_incomplete",
        # 1.19.0: `scan --staged` outside a git repository, or the index could not be read
        "staged_unavailable",
        # 1.24.0: a scan that reached `--time-limit`; the package was not judged
        "time_limit",
        # 1.31.0: more framework source than the scan reads
        "framework_code_limit",
        # 1.31.0: more dependency manifests, entries or packages than a lookup reads; an unusable --osv-db directory
        "dependencies_limit", "osv_db_unusable",
        # 1.34.0 (spec 11): a signature that could not be checked, a source file whose parser could not be loaded
        "signature_check_unavailable", "parser_unavailable",
        # 1.45.0: --save-attestations named a directory inside a skill or plugin folder of the scan
        "attestations_inside_content",
        # 1.46.0: a submodule or a nested repository with agent content the scan did not read
        "nested_repository_unread")
    assert len(set(NOTICE_CODES)) == len(NOTICE_CODES) and len(set(ERROR_CODES)) == len(ERROR_CODES)


def test_every_output_shows_the_advisory_checks_notices_a_server_not_judged_in_full_and_those_of_a_delegation_policy():
    from spellwarden_cli.report import ADVISORY_NOTICES, DELEGATION_NOTICES, EVERY_OUTPUT_NOTICES, of_advisory_check

    assert EVERY_OUTPUT_NOTICES == (*ADVISORY_NOTICES, "probe_not_judged", "a2a_card_not_checked", "reference_not_judged",
                                    "package_not_inspected", "package_hash_mismatch", "dependency_dir_skipped",
                                    *DELEGATION_NOTICES, "text_not_clean_utf8")
    for code in ("probe_not_judged", "a2a_card_not_checked", "reference_not_judged", "package_not_inspected", "package_hash_mismatch",
                 "dependency_dir_skipped", *DELEGATION_NOTICES, "text_not_clean_utf8"):
        assert code not in ADVISORY_NOTICES and not of_advisory_check(code, "any words")


def test_the_1_45_0_codes_change_no_group_of_codes():
    from spellwarden_cli.output.attestation import OUTPUT_NOTICES, REMOTE_NOTICES
    from spellwarden_cli.report import ADVISORY_NOTICES, CONNECTED_ERRORS

    assert CONNECTED_ERRORS[-1] == "registry_check_too_large" and "attestations_inside_content" not in CONNECTED_ERRORS
    added = {"archive_not_read", "attestation_not_available", "attestations_not_saved", "attestations_inside_content"}
    assert not added & (set(ADVISORY_NOTICES) | REMOTE_NOTICES | OUTPUT_NOTICES)


def test_report_connected_is_absent_unless_set():
    assert "connected" not in to_json_dict(_report())
    assert _report().connected is None
    block = {"credential": "key", "org": {"slug": "acme", "name": "Acme"}}
    assert to_json_dict(replace(_report(), connected=block))["connected"] == block
    assert replace(_report(), connected=block).sorted().connected == block


# --- 1.47.0: which agents count, and what a delegation policy says of each ---------------------------------------------

SHARED = "a2a-agent:https://agents.example.com/card.json"
THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def _remote(item=SHARED, *, counts):
    return AgentReport(item, "remote", "direct", "skipped", skip_reason="probe_off", counts_toward_exit=counts)


@pytest.mark.parametrize("rule_id", ["SW-A2A-020", "SW-A2A-004"])
def test_an_item_is_exempt_only_when_no_agent_of_it_counts(rule_id):
    """Two addresses that differ only in the query are one item: the finding on it counts as soon as one of the two agents does,
    in whichever order they come, whatever the rule."""
    report = _report(findings=[ReportFinding(_finding(rule_id), SHARED)])
    base, added = _remote(counts=False), _remote(counts=True)
    for agents in ((base, added), (added, base)):
        shared = replace(report, agents=agents)
        assert shared.exempt_items() == frozenset() and shared.exit_code() == 1
        assert replace(shared, fail_on="critical").exit_code() == 0
        assert replace(shared, fail_on="never").exit_code() == 0
    neither = replace(report, agents=(base, base))
    assert neither.exempt_items() == {SHARED} and neither.exit_code() == 0


def test_an_agent_that_counts_brings_back_its_own_item_only():
    other = "a2a-agent:https://other.example.com/card.json"
    agents = (_remote(counts=False), _remote(other, counts=False), _remote(other, counts=True))
    report = replace(_report(findings=[ReportFinding(_finding(), SHARED)]), agents=agents)
    assert report.exempt_items() == {SHARED} and report.exit_code() == 0
    assert replace(report, findings=(ReportFinding(_finding(), other),)).exit_code() == 1
    assert replace(report, findings=(FAILING,)).exit_code() == 1  # an item that is no agent's


def _checked(signatures=VERIFIED, **more):
    origin = CardOrigin("repository", "well_known")
    result = evaluate_agent_card(parse_agent_card(WELL_KNOWN, card_bytes(signed_card())), RuleSet.baseline(), origin=origin,
                                 signatures=signatures, location_path=WELL_KNOWN)
    return AgentReport(f"a2a-card:{WELL_KNOWN}", "repository", "well_known", "checked", result=result, **more)


def _entry(agent):
    """The agent's entry in the JSON report, which the published schema accepts."""
    document = to_json_dict(replace(_report(), agents=(agent,)))
    jsonschema.validate(document, SCHEMA)
    return document["agents"][0]


def test_an_agent_without_a_delegation_value_is_written_as_before():
    with_key = (replace(VERIFIED[0], key_thumbprint=THUMBPRINT),)
    assert _entry(_checked(with_key)) == _entry(_checked())
    assert list(_entry(_checked(with_key))) == [
        "item", "source", "path_form", "status", "skip_reason", "fail_reason", "fetch", "card_format", "protocol_versions",
        "migration_status", "signature_status", "signatures", "truncated", "counts_toward_exit", "checklist"]
    assert list(_entry(_checked(with_key))["signatures"][0]) == [
        "index", "alg", "kid", "jku", "key_source", "outcome", "payload_form", "unsigned_members", "detail"]


@pytest.mark.parametrize("value", DELEGATION_VALUES)
def test_an_agent_with_a_delegation_value_carries_it_and_the_thumbprint_of_each_key_that_verified(value):
    signatures = (outcome("verified", 0, key_source="keys_file", payload_form="as_served", key_thumbprint=THUMBPRINT),
                  outcome("verified", 1, key_source="keys_file", payload_form="as_served"), outcome("no_key", 2))
    before, entry = _entry(_checked(signatures)), _entry(_checked(signatures, delegation=value))
    assert entry.pop("delegation") == value
    assert [signature.pop("key_thumbprint", None) for signature in entry["signatures"]] == [THUMBPRINT, None, None]
    assert entry == before
    skipped = _entry(replace(_remote(counts=True), skip_reason="from_request", delegation=value))
    assert (skipped["delegation"], skipped["skip_reason"], skipped["signatures"]) == (value, "from_request", [])


def test_what_the_pass_over_the_policy_reads_is_never_written_compared_or_shown():
    document, origin = parse_agent_card(WELL_KNOWN, card_bytes(signed_card())), CardOrigin("repository", "well_known")
    plain = _checked(delegation="governed")
    held = replace(plain, url="https://agents.example.com/card.json?tenant=a", document=document, origin=origin)
    assert held == plain and repr(held) == repr(plain) and hash(replace(held, result=None)) == hash(replace(plain, result=None))
    assert held.to_dict() == plain.to_dict()
    assert (plain.url, plain.document, plain.origin) == (None, None, None)


def test_the_report_schema_takes_null_and_refuses_any_other_value_of_the_new_members():
    document = to_json_dict(replace(_report(), agents=(
        _checked((replace(VERIFIED[0], key_thumbprint=THUMBPRINT),), delegation="governed"),)))
    document["connected"] = {"credential": "key", "org": {"slug": "acme", "name": "Acme"}, "run": {}, "policy": {"delegation": True}}
    agent, policy = document["agents"][0], document["connected"]["policy"]
    jsonschema.validate(document, SCHEMA)
    for holder, name, good, bad in ((agent, "delegation", None, "maybe"), (agent["signatures"][0], "key_thumbprint", THUMBPRINT, "x" * 42),
                                    (agent["signatures"][0], "key_thumbprint", THUMBPRINT, "x" * 44), (policy, "delegation", False, "yes")):
        jsonschema.validate(document, SCHEMA)
        holder[name] = bad
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(document, SCHEMA)
        holder[name] = good
    jsonschema.validate(document, SCHEMA)
