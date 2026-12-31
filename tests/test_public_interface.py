"""Spec 5.8 and invariant 2: 1.1.0 adds exactly these names to the package and removes or renames none of 1.0.0's."""
from __future__ import annotations

from dataclasses import fields

import spellwarden_scan
from spellwarden_scan import exports

NAMES_1_0_0 = (
    "RULES_VERSION", "SEVERITY_RANK", "Area", "ArchiveError", "ArchiveLimits", "AuthServerMetadata", "ChecklistItem",
    "ConfigDocument", "ConfigScanResult", "CurationInputs", "Finding", "FrontmatterError", "HookCommand", "Location",
    "MarketplacePlugin", "McpScanResult", "McpServerEntry", "Metadata", "PluginSource", "ProbeResult", "Rule", "RuleSet",
    "SettingFlag", "Severity", "SkillScanResult", "ToolInfo", "__version__", "canonical_sha256", "curation_score",
    "evaluate_probe", "is_curated", "is_quarantined", "logical_commands", "mask_credentials", "migration_checklist",
    "parse_document", "parse_frontmatter", "parse_hooks", "parse_marketplace", "parse_mcp_config",
    "parse_plugin_manifest", "parse_settings", "reference_kind", "scan_agent_config", "scan_skill_package", "unpack_zip",
)
NAMES_1_1_0 = (
    "OrgRuleError", "OrgRuleBudget", "validate_org_rule", "compile_org_rule", "PATTERN_LIMITS",
    "EnforcementRule", "ENFORCEMENT_RULES", "PackDocument", "PackError", "baseline_pack", "validate_pack", "canonical_json",
    "pack_sha256", "EXPORT_TARGETS", "PLANNED_TARGETS", "EXPORT_MODES", "build_export", "valid_line", "valid_block",
    "comment_safe",
)
NAMES_1_2_0 = ("MarketplaceDecl", "EnabledPlugin")
# O4 spec 5.9
NAMES_1_3_0 = (
    "parse_agent_card", "evaluate_agent_card", "AgentCardDocument", "CardOrigin", "SignatureOutcome", "SignatureInput",
    "A2aScanResult", "signature_inputs", "a2a_checklist", "jcs_canonicalize", "JcsError", "A2A_CARD_FORMATS",
    "A2A_MIGRATION_STATUSES", "A2A_SIGNATURE_STATUSES",
)
# Phase 3 batch 1 spec 11.2
NAMES_1_13_0 = ("PromptArgument", "PromptInfo", "ResourceInfo", "ResourceTemplateInfo")
# P6-10 spec 7.4.2 and 7.5
NAMES_1_23_0 = ("REPOSITORY_LIMITS", "list_zip")
# speed and deadline spec 7.1
NAMES_1_24_0 = ("Deadline", "TimeLimit")
# scan feedback fixes spec 4.2
NAMES_1_27_0 = ("in_tests_or_fixtures",)
# engine 1.31.0 spec 6.2: the module of the four entry points of P6-13
NAMES_1_31_0 = ("codeservers", "evaluate_dependencies", "Dependency", "Advisory", "DependencyScanResult", "read_manifest",
                "launched_packages", "osv",
                # engine 1.31.0 spec 5.1 (P6-11): the lock file's pins as data, for `build_export(..., pins=...)`
                "ToolPin", "PinError", "read_pins")
# reviewed lines spec 2026-12-07 section 5.2: the mark and the name of the review acceptor
NAMES_1_32_0 = ("Reviewed", "REVIEW_ACCEPTOR")
# engine 1.34.0 (text reading model spec 3.1): the error of a grammar that cannot be loaded
NAMES_1_34_0 = ("ParserUnavailable",)
# engine 1.41.0: the coverage table as data, and the Cloudflare export's registry snapshot and address reading
NAMES_1_41_0 = ("Coverage", "EgressSnapshot", "coverage_items", "egress_origin")
# engine 1.43.0: the statements of signed attestations and the bytes a package hash is taken over
NAMES_1_43_0 = ("AdmissionFacts", "ItemFacts", "ScanFacts", "TooManySubjects", "admission_statement", "canonical_chunks",
                "check_statement", "new_statement_id", "pae", "scan_predicate_type", "scan_statement", "statement_bytes",
                "BundleError", "SigBundle", "dsse_envelope", "key_bundle", "parse_bundle")
# the marker of a probe whose judging a deadline stopped
NAMES_PROBE_DEADLINE = ("NotJudged",)
# 2.0.0: the hosts, addresses and package names of advisories, looked for in the text of files
NAMES_2_0_0 = ("scan_listed_addresses", "SkillCapabilities", "SkillCapability", "SkillUnread", "SkillUnresolved", "skill_capabilities",
               "evaluate_packages")  # the rules over package names and over the code inside packages
# O3 spec 5.4: the names that live in a submodule of the engine, which the package imports so that they are reachable.
IDENTITY_NAMES = (
    "package_files", "PackageFiles", "package_sha256", "nested_skill_roots", "is_skill_file", "fold_skill_name",
    "normalise_url", "server_identity", "request_link_url", "command_identity", "CommandIdentity",
    "parse_command_identity", "format_command_identity", "ParsedCommandIdentity", "LAUNCH_OVERRIDE_ENV", "QUIET_FLAGS",
    "server_identity_preimage", "command_identity_bytes", "plugin_identity_digest", "package_preimage",
    "LAUNCHER_FAMILY", "resolver_files", "canonical_repo_url", "plugin_identity", "marketplace_identity", "SKIP_DIRS",
    # 1.47.0: the address an agent's card is read at, and the identity of the agent
    "resolved_card_url", "agent_identity",
)
# Phase 3 batch 2a spec 7.2: the public module `spellwarden_scan.cyclonedx` (1.14.0); `__all__` of the package is unchanged.
CYCLONEDX_NAMES = ("SPEC_VERSION", "SCHEMA_URL", "PROPERTY_PREFIX", "SEVERITY", "ANALYSIS", "document", "component", "service",
                   "vulnerability", "dependency", "prop", "reduce_url")
GATE_NAMES = ("gate_finding", "resolver_binding", "unhashable_binding", "GATE_RULE_IDS", "GATE_REASONS", "GATE_KINDS")


def test_the_1_0_0_names_are_all_still_exported():
    for name in NAMES_1_0_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name


def test_1_1_0_adds_exactly_the_names_of_spec_5_8():
    for name in NAMES_1_1_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert sorted(spellwarden_scan.__all__) == sorted(NAMES_1_0_0 + NAMES_1_1_0 + NAMES_1_2_0 + NAMES_1_3_0 + NAMES_1_13_0
                                                      + NAMES_1_23_0 + NAMES_1_24_0 + NAMES_1_27_0 + NAMES_1_31_0
                                                      + NAMES_1_32_0 + NAMES_1_34_0 + NAMES_1_41_0 + NAMES_1_43_0
                                                      + NAMES_PROBE_DEADLINE + NAMES_2_0_0)
    assert len(spellwarden_scan.__all__) == len(set(spellwarden_scan.__all__))


def test_1_2_0_adds_the_names_of_o3_spec_5_4():
    from spellwarden_scan import packs
    from spellwarden_scan.model import ConfigDocument, SkillScanResult

    for name in NAMES_1_2_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    for name in IDENTITY_NAMES:
        assert hasattr(spellwarden_scan.identity, name), name
    for name in GATE_NAMES:
        assert hasattr(spellwarden_scan.gate, name), name
    assert hasattr(packs, "org_rule_min_version") and hasattr(packs, "PREDICATE_SINCE")
    assert "package_sha256" in SkillScanResult.__dataclass_fields__
    assert {"marketplaces", "enabled_plugins"} <= set(ConfigDocument.__dataclass_fields__)
    assert "registry" in {rule.area for rule in spellwarden_scan.RuleSet.baseline()}


def test_build_export_is_exports_build_and_the_target_lists_are_the_spec_s():
    assert spellwarden_scan.build_export is exports.build
    # 1.41.0: the two targets that were planned are built
    assert spellwarden_scan.EXPORT_TARGETS == ("claude-code-hooks", "kong", "zuplo", "toolhive", "docker-mcp-gateway",
                                               "agentgateway", "agentcore-policy", "cloudflare-egress")
    assert spellwarden_scan.PLANNED_TARGETS == ()
    assert spellwarden_scan.EXPORT_MODES == ("project", "managed")


def test_pattern_limits_are_the_numbers_of_spec_5_2_2_and_read_only():
    assert dict(spellwarden_scan.PATTERN_LIMITS) == {
        "max_length": 300, "max_parts": 4, "max_groups": 4, "max_alternatives": 16, "max_class_members": 64,
        "max_repeat": 100, "max_repeat_range": 400, "window": 4096, "overlap": 512,
    }
    try:
        spellwarden_scan.PATTERN_LIMITS["window"] = 1  # type: ignore[index]
    except TypeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("PATTERN_LIMITS must be a read-only mapping")


# Runtime traces spec 4.7: the names of the subpackage `spellwarden_scan.otel` (1.7.0). The package does not import it,
# and its `__all__` does not change (checked above).
OTEL_NAMES = (
    "CONTENT_KINDS", "ContentItem", "DEFAULT_LIMITS", "DIALECTS", "Normalised", "OtlpError", "OtlpLimits", "OtlpRequest",
    "RECORD_KINDS", "Record", "ResourceInfo", "Stats", "count_records", "decode", "decompress", "encode_status",
    "encode_success", "normalise",
)


def test_1_7_0_adds_the_otel_subpackage_and_pins_its_limits():
    from spellwarden_scan import otel

    assert otel.OTEL_NAMES == OTEL_NAMES
    assert sorted(otel.__all__) == sorted(("OTEL_NAMES", *OTEL_NAMES))
    for name in OTEL_NAMES:
        assert hasattr(otel, name), name
        if name in NAMES_1_13_0:  # 1.13.0 added an MCP `ResourceInfo` to the package; the OTLP one stays in `otel` and is another class
            assert getattr(spellwarden_scan, name) is not getattr(otel, name), name
            continue
        assert name not in spellwarden_scan.__all__, name
    limits = otel.DEFAULT_LIMITS
    assert (limits.max_records, limits.max_depth, limits.max_attributes, limits.max_events, limits.max_value_bytes) == (
        20_000, 16, 512, 256, 1_048_576)
    try:
        limits.max_records = 1  # type: ignore[misc]
    except AttributeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("DEFAULT_LIMITS must be frozen")
    # 1.47.0 added `a2a`, `kong_a2a` and `delegation` (agent-to-agent calls).
    assert otel.DIALECTS == ("claude_code", "claude_platform", "a2a", "kong_a2a", "openinference", "genai_legacy", "genai", "mcp")
    assert otel.RECORD_KINDS == ("agent", "model", "tool", "mcp", "decision", "connection", "skill", "delegation", "content", "other")
    assert otel.CONTENT_KINDS == ("system", "input", "output", "tool_arguments", "tool_result", "prompt", "response")


def test_1_14_0_adds_the_cyclonedx_module_and_no_package_name():
    from spellwarden_scan import cyclonedx

    assert spellwarden_scan.cyclonedx is cyclonedx
    for name in CYCLONEDX_NAMES:
        assert hasattr(cyclonedx, name), name
    assert (cyclonedx.SPEC_VERSION, cyclonedx.PROPERTY_PREFIX) == ("1.7", "spellwarden:")
    assert "cyclonedx" not in spellwarden_scan.__all__


# Phase 3 batch 2b spec 10.2: the public module `spellwarden_scan.toolhash` (1.15.0), which the hosted product imports; `__all__`
# of the package is unchanged.
TOOLHASH_NAMES = ("KINDS", "FORMAT", "ITEM_PREFIX", "ToolListing", "KindListing", "ListedItem", "Baseline", "ToolDiff", "ItemChange",
                  "listing_of", "diff", "change_details", "adopt", "carry", "kinds_digest", "normalise_text")


def test_1_15_0_adds_the_toolhash_module_and_no_package_name():
    from spellwarden_scan import toolhash

    assert spellwarden_scan.toolhash is toolhash
    for name in TOOLHASH_NAMES:
        assert hasattr(toolhash, name) and name in toolhash.__all__, name
    assert "toolhash" not in spellwarden_scan.__all__


# The public module `spellwarden_scan.a2a_cardhash` (1.47.0); `__all__` of the package is unchanged.
CARDHASH_NAMES = ("PART_KINDS", "CardParts", "CardDiff", "card_parts", "card_diff", "skill_ids")


def test_1_47_0_adds_the_a2a_cardhash_module_and_no_package_name():
    from spellwarden_scan import a2a_cardhash

    assert spellwarden_scan.a2a_cardhash is a2a_cardhash
    assert sorted(a2a_cardhash.__all__) == sorted(CARDHASH_NAMES)
    for name in CARDHASH_NAMES:
        assert hasattr(a2a_cardhash, name), name
    for name in ("a2a_cardhash", *CARDHASH_NAMES):
        assert name not in spellwarden_scan.__all__, name
    assert [field.name for field in fields(a2a_cardhash.CardParts)] == ["digest", "parts"]
    assert [field.name for field in fields(a2a_cardhash.CardDiff)] == ["changed", "added", "removed", "not_judged"]


# Phase 4 batch B spec 11.4: the public module `spellwarden_scan.lint` (1.17.0), which the hosted product imports, and the two
# models `SkillMeta` and `LintNote` of `spellwarden_scan.model`; `__all__` of the package is unchanged.
LINT_NAMES = ("LINT_IDS", "TITLES", "DESCRIPTION_MIN", "OVERLAP_MIN", "MAX_NOTES_PER_SKILL", "STOP_WORDS", "USE_WHEN", "check",
              "counted", "single", "words", "similarity")


def test_1_17_0_adds_the_lint_module_and_no_package_name():
    from spellwarden_scan import lint, model

    assert spellwarden_scan.lint is lint
    for name in LINT_NAMES:
        assert hasattr(lint, name) and name in lint.__all__, name
    assert hasattr(model, "SkillMeta") and hasattr(model, "LintNote")
    for name in ("lint", "LintNote", "SkillMeta"):
        assert name not in spellwarden_scan.__all__, name


# Phase 4 batch B spec 11.2: the public module `spellwarden_scan.analyzer` (1.17.0), which the hosted product imports; `__all__`
# of the package is unchanged.
ANALYZER_NAMES = ("ANALYZER_VERSION", "ANALYZER_MAX_BYTES", "ANALYZER_MAX_TOKENS", "CATEGORIES", "CONFIDENCE", "CATEGORY_RULES",
                  "MEASURED_MODELS", "SCHEMA", "SYSTEM", "AnalyzerRequest", "AnalyzerResult", "CategoryVerdict", "NotAnalyzed",
                  "Span", "build_request", "parse_reply", "rules_found", "is_measured", "measured_label")


def test_1_17_0_adds_the_analyzer_module_and_no_package_name():
    from spellwarden_scan import analyzer

    assert spellwarden_scan.analyzer is analyzer
    for name in ANALYZER_NAMES:
        assert hasattr(analyzer, name) and name in analyzer.__all__, name
    assert "analyzer" not in spellwarden_scan.__all__

def test_1_31_0_adds_the_retry_and_the_span_search_to_the_analyzer():
    """P5-2 (review B10): the names the hosted product needs to retry as the command does and to place spans the same way."""
    from spellwarden_scan import analyzer

    for name in ("should_retry", "retry_request", "RETRY_REASONS", "MAX_RETRIES", "RETRY_TEMPERATURE", "SPAN_LINE_SEARCH"):
        assert hasattr(analyzer, name) and name in analyzer.__all__, name
        assert name not in spellwarden_scan.__all__, name


def test_1_37_0_adds_the_other_kinds_to_the_analyzer():
    """P6-7: what the hosted product needs to analyse an item that is no skill as the command does."""
    from spellwarden_scan import analyzer

    for name in ("ITEM_KINDS", "ITEM_SYSTEMS", "ITEM_VERSIONS", "KIND_RULES", "SKILL_KIND", "build_item_request", "kind_version"):
        assert hasattr(analyzer, name) and name in analyzer.__all__, name
        assert name not in spellwarden_scan.__all__, name


# Every name of the analyzer in 2.2.0 beside those above, and the three that other code read without them being in `__all__`.
ANALYZER_NAMES_2_2_0 = (
    *ANALYZER_NAMES, "ITEM_KINDS", "ITEM_SYSTEMS", "ITEM_VERSIONS", "KIND_RULES", "LIMIT_CODES", "MAX_RETRIES", "MAX_SPANS",
    "MEASURED_ENTRY_KEYS", "MIN_SPAN_CHARS", "REPLY_REASONS", "RETRY_REASONS", "RETRY_TEMPERATURE", "SCRIPT_EXTENSIONS", "SKILL_KIND",
    "SPAN_LINE_SEARCH", "SPAN_LINE_SLACK", "SPAN_MAX", "STATUSES", "SUMMARY_MAX", "VERDICTS", "MaskedText", "build_item_request",
    "canonical_model", "kind_version", "retry_request", "selects", "should_retry", "MEASURED_VERSION", "SKILL_FILE", "OVERALL",
)


def test_the_analyzer_keeps_every_name_and_gains_the_forms():
    """A host that calls the analyzer as it did for 2.2.0 gets what it got; the names of the forms and of the table by kind and
    form are new beside them."""
    from spellwarden_scan import analyzer

    new = ("FORMS", "KIND_NAMES", "MEASURED_BY_KIND", "NORMAL_FORM", "SHORT_FORM", "SHORT_VERSION", "measured_entry")
    for name in (*ANALYZER_NAMES_2_2_0, *new):
        assert hasattr(analyzer, name) and name in analyzer.__all__, name
    assert not set(new) & set(spellwarden_scan.__all__)

    skill = analyzer.build_request({"a/SKILL.md": b"Run it.\n"}, root="a")
    hooks = analyzer.build_item_request("hooks", [("hooks.json", analyzer.MaskedText("{}"))])
    for sent in (skill, hooks):
        assert analyzer.retry_request(sent).nonce != sent.nonce
        said = analyzer.parse_reply("no JSON", sent)
        assert (said.status, said.reason, analyzer.should_retry(said)) == ("no_verdict", "not_json", True)
    assert [analyzer.kind_version(kind) for kind in ("skill", *analyzer.ITEM_KINDS)] == ["3", "instructions-1", "hooks-2", "mcp-server-2"]
    assert analyzer.selects("SKILL.md", "a/SKILL.md", frozenset()) and analyzer.rules_found(["SW-CFG-005"], "hooks")["remote_code"]
    assert analyzer.rules_found(["SW-SKL-001"])["instruction_override"]
    assert analyzer.canonical_model("eu.anthropic.gpt-x") == "gpt-x"
    assert analyzer.is_measured("gpt-x") is None and "gpt-x" in analyzer.measured_label("gpt-x")


def test_1_22_0_adds_the_normalise_module_and_no_package_name():
    """P6-4 spec 5.1: the public module `spellwarden_scan.normalise`; `__all__` of the package is unchanged."""
    from spellwarden_scan import normalise

    assert spellwarden_scan.normalise is normalise
    for name in ("CANDIDATE_STEPS", "STEPS", "RULES", "MAX_LAYERS", "EVIDENCE_PREFIX", "fold", "payloads", "visible"):
        assert hasattr(normalise, name) and name in normalise.__all__, name
    assert "normalise" not in spellwarden_scan.__all__


def test_1_23_0_adds_the_repository_bound_and_the_names_only_listing():
    from spellwarden_scan import archive

    for name in NAMES_1_23_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.REPOSITORY_LIMITS is archive.REPOSITORY_LIMITS and spellwarden_scan.list_zip is archive.list_zip
    assert spellwarden_scan.ArchiveLimits().max_entries == 100_000


def test_1_24_0_adds_the_deadline_and_the_time_limit():
    from spellwarden_scan import deadline

    for name in NAMES_1_24_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.Deadline is deadline.Deadline and spellwarden_scan.TimeLimit is deadline.TimeLimit


def test_1_27_0_adds_the_test_and_fixture_classifier():
    from spellwarden_scan import testfiles

    for name in NAMES_1_27_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.in_tests_or_fixtures is testfiles.in_tests_or_fixtures


def test_1_32_0_adds_the_reviewed_mark_and_the_acceptor():
    from spellwarden_scan import model, reviewed

    for name in NAMES_1_32_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.Reviewed is model.Reviewed and spellwarden_scan.REVIEW_ACCEPTOR == reviewed.REVIEW_ACCEPTOR


def test_1_43_0_adds_the_statements_of_signed_attestations():
    from spellwarden_scan import attestation, canonical

    for name in NAMES_1_43_0:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.scan_statement is attestation.scan_statement
    assert spellwarden_scan.canonical_chunks is canonical.canonical_chunks


def test_the_marker_of_a_stopped_probe_is_exported_and_the_engine_s_own_clock_classes_are_not():
    from spellwarden_scan import deadline, model

    for name in NAMES_PROBE_DEADLINE:
        assert name in spellwarden_scan.__all__ and hasattr(spellwarden_scan, name), name
    assert spellwarden_scan.NotJudged is model.NotJudged
    for name in ("StopCheck", "Clocked"):
        assert hasattr(deadline, name) and name not in spellwarden_scan.__all__, name


# the names of `spellwarden_scan.packs` for a pack document with a delegation policy; `__all__` of the package is unchanged
DELEGATION_NAMES = ("DELEGATION_SINCE", "IDENTITY_KINDS", "REPO_IDENTITY_RE", "SCHEMA1_IDS", "ChainResult", "DelegationPolicy", "PolicyAgent",
                    "delegation_chain", "validate_delegation")


def test_1_47_0_adds_the_delegation_policy_to_the_packs_module_and_no_package_name():
    import inspect

    from spellwarden_scan import packs

    for name in DELEGATION_NAMES:
        assert hasattr(packs, name) and name in packs.__all__, name
        assert name not in spellwarden_scan.__all__, name
    assert len(packs.__all__) == len(set(packs.__all__))
    assert list(packs.PackDocument.__dataclass_fields__)[-2:] == ["schema", "delegation"]
    assert packs.PackDocument("baseline", "x", "1.0", "", "1.0.0", "x", (), ()).to_dict()["schema"] == 1  # a caller of before
    assert list(packs.DelegationPolicy.__dataclass_fields__) == ["max_chain", "accept_identities", "agents"]
    assert list(packs.PolicyAgent.__dataclass_fields__) == [
        "id", "name", "card_url", "endpoint", "signing_key", "callers", "skills", "runtime_service", "repository"]
    assert list(packs.ChainResult.__dataclass_fields__) == ["longest", "path", "loop"]
    assert inspect.signature(packs.make_pack_document).parameters["delegation"].default is None


def test_1_47_0_keeps_the_pack_error_where_it_was():
    from spellwarden_scan import packs

    assert spellwarden_scan.PackError is packs.PackError
    assert packs.PACK_ERROR_CODES == ("bad_schema", "bad_pack", "bad_rules", "bad_org_rule", "too_many_org_rules", "bad_delegation")
