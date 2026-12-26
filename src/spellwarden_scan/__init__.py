"""spellwarden_scan: the Spellwarden scan engine (spec 5). Pure code: it
takes bytes and recorded probe results and returns findings: skill packages
(`scan_skill_package`), probed MCP servers (`evaluate_probe`) and agent
configuration documents (`parse_*`, `scan_agent_config`). Since 1.3.0 it also reads
A2A agent cards (`parse_agent_card`, `evaluate_agent_card`) and rebuilds what their
signatures cover (`signature_inputs`); the command verifies them. Since 1.2.0
`identity` and `gate` hold the identities and findings of the connected command's
registry gate. Since 1.1.0 it also compiles organisation rules
(`compile_org_rule`), validates policy pack documents (`validate_pack`) and
builds their exports (`build_export`). Since 1.14.0 `cyclonedx` writes CycloneDX 1.7
documents (the scanner's `--format cyclonedx` and the hosted AI bill of materials). Since 1.15.0 `toolhash` computes the
canonical listing and hashes of what a probed MCP server advertised (SW-MCP-012 and the lock file's probed pins). Since 1.31.0
`codeservers` reads the MCP servers that agent framework code declares (LangChain and the OpenAI Agents SDK, in Python, notebooks,
JavaScript and TypeScript) into configuration documents the `config` rules judge. Since 1.31.0 also `osv`, `read_manifest`,
`launched_packages` and `evaluate_dependencies`, which judge the npm and PyPI packages a repository pins or a server launches
against OSV records (SW-DEP-001, SW-DEP-002). Since 1.31.0 also `ToolPin`, `PinError` and `read_pins`, the lock file's tool pins
as data, which `build_export(..., pins=...)` turns into the agentgateway export's allow rules. Since 1.41.0 `build_export(...,
egress=...)` takes an `EgressSnapshot` of a private registry's hosts for the Cloudflare sandbox egress export (`egress_origin`
reads a server address as the origin the export admits), and `coverage_items` gives the coverage table of a target as data. Since
1.43.0 `scan_statement` and `admission_statement` write the in-toto statements of signed attestations (the modules `attestation`
and `sigbundle`), `check_statement` checks them, and `canonical_chunks` gives the bytes a package hash is taken over. Since 1.47.0
`a2a_cardhash` hashes an agent card into parts and compares them with those of an approved card. Since 2.0.0 `skill_capabilities`
says what a skill can do (the programs it starts, the hosts it reaches, ...) and `capabilities.change` what a new version adds."""
from __future__ import annotations

from spellwarden_scan.a2a import CARD_FORMATS as A2A_CARD_FORMATS
from spellwarden_scan.a2a import MIGRATION_STATUSES as A2A_MIGRATION_STATUSES
from spellwarden_scan.a2a import SIGNATURE_STATUSES as A2A_SIGNATURE_STATUSES
from spellwarden_scan.a2a import AgentCardDocument, parse_agent_card
from spellwarden_scan.a2a_checklist import a2a_checklist
from spellwarden_scan.a2a_signing import SignatureInput, signature_inputs
from spellwarden_scan.agentconfig import (
    parse_document, parse_hooks, parse_marketplace, parse_mcp_config, parse_plugin_manifest, parse_settings,
    reference_kind,
)
from spellwarden_scan import a2a_cardhash, cyclonedx, frameworks, gate, identity, toolhash  # noqa: F401 (`spellwarden_scan.gate`, `.identity`: O3 spec 5.4; `.frameworks`: 1.13.0; `.cyclonedx`: 1.14.0; `.toolhash`: 1.15.0; `.a2a_cardhash`: 1.47.0)
from spellwarden_scan import lint  # noqa: F401 (`spellwarden_scan.lint`, the description lint: Phase 4 batch B spec 11.4, 1.17.0)
from spellwarden_scan import analyzer  # noqa: F401 (`spellwarden_scan.analyzer`, the analyzer's interface: Phase 4 batch B spec 11.2)
from spellwarden_scan import codeservers  # MCP servers declared in agent framework code (engine 1.31.0 spec 6.2)
from spellwarden_scan import capabilities  # noqa: F401 (`spellwarden_scan.capabilities`, what a skill can do and what changed: 2.0.0)
from spellwarden_scan import advisories  # noqa: F401 (`spellwarden_scan.advisories`, the advisory matcher and the shipped pack: 1.37.0)
from spellwarden_scan import osv  # OSV records and their matcher (engine 1.31.0 spec 5.6)
from spellwarden_scan.manifests import read_manifest
from spellwarden_scan.rules.config import launched_packages
from spellwarden_scan.archive import REPOSITORY_LIMITS, ArchiveError, ArchiveLimits, list_zip, unpack_zip
from spellwarden_scan.attestation import (
    AdmissionFacts, ItemFacts, ScanFacts, TooManySubjects, admission_statement, check_statement, new_statement_id, pae,
    scan_predicate_type, scan_statement, statement_bytes,
)
from spellwarden_scan.canonical import canonical_chunks, canonical_sha256
from spellwarden_scan.sigbundle import BundleError, SigBundle, dsse_envelope, key_bundle, parse_bundle
from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.rules.textparse import ParserUnavailable
from spellwarden_scan.evidence import mask_credentials
from spellwarden_scan.exports import EXPORT_MODES, EXPORT_TARGETS, PLANNED_TARGETS
from spellwarden_scan.exports import Coverage, coverage_items
from spellwarden_scan.exports import build as build_export
from spellwarden_scan.exports.cloudflare import EgressSnapshot, egress_origin
from spellwarden_scan.frontmatter import FrontmatterError, parse_frontmatter
from spellwarden_scan.jcs import JcsError, jcs_canonicalize
from spellwarden_scan.model import (
    SEVERITY_RANK, A2aScanResult, Area, AuthServerMetadata, CardOrigin, ChecklistItem, ConfigDocument, ConfigScanResult,
    CurationInputs, EnabledPlugin, Finding, HookCommand, Location, MarketplaceDecl, MarketplacePlugin, McpScanResult,
    McpServerEntry, Metadata, NotJudged, PluginSource, PromptArgument, PromptInfo, ProbeResult, ResourceInfo,
    ResourceTemplateInfo, SettingFlag, Severity, SignatureOutcome, SkillScanResult, ToolInfo,
)
from spellwarden_scan.model import Advisory, Dependency, DependencyScanResult
from spellwarden_scan.model import Reviewed
from spellwarden_scan.model import SkillCapabilities, SkillCapability, SkillUnread, SkillUnresolved
from spellwarden_scan.reviewed import REVIEW_ACCEPTOR
from spellwarden_scan.checklist import migration_checklist
from spellwarden_scan.curation import curation_score, is_curated, is_quarantined
from spellwarden_scan.orgrules import PATTERN_LIMITS, OrgRuleBudget, OrgRuleError, compile_org_rule, validate_org_rule
from spellwarden_scan.pins import PinError, ToolPin, read_pins
from spellwarden_scan.packs import (
    ENFORCEMENT_RULES, EnforcementRule, PackDocument, PackError, baseline_pack, canonical_json, pack_sha256,
    validate_pack,
)
from spellwarden_scan.probe import evaluate_probe
from spellwarden_scan.rules import Rule, RuleSet
from spellwarden_scan.rules.skill import logical_commands
from spellwarden_scan.scan import (
    evaluate_agent_card,
    evaluate_dependencies,
    evaluate_packages,
    scan_agent_config,
    scan_skill_package,
    skill_capabilities,
)
from spellwarden_scan.scan import scan_listed_addresses
from spellwarden_scan.testfiles import in_tests_or_fixtures
from spellwarden_scan.text import comment_safe, valid_block, valid_line
from spellwarden_scan.version import RULES_VERSION, __version__

__all__ = [
    "RULES_VERSION", "SEVERITY_RANK", "Area", "ArchiveError", "ArchiveLimits", "AuthServerMetadata", "ChecklistItem",
    "ConfigDocument", "ConfigScanResult", "CurationInputs", "Finding", "FrontmatterError", "HookCommand", "Location",
    "MarketplacePlugin", "McpScanResult", "McpServerEntry", "Metadata", "PluginSource", "ProbeResult", "Rule", "RuleSet",
    "SettingFlag", "Severity", "SkillScanResult", "ToolInfo", "__version__", "canonical_sha256", "curation_score",
    "evaluate_probe", "is_curated", "is_quarantined", "logical_commands", "mask_credentials", "migration_checklist",
    "parse_document", "parse_frontmatter", "parse_hooks", "parse_marketplace", "parse_mcp_config",
    "parse_plugin_manifest", "parse_settings", "reference_kind", "scan_agent_config", "scan_listed_addresses",
           "scan_skill_package", "unpack_zip",
    # Phase C spec 5.8: added in 1.1.0
    "OrgRuleError", "OrgRuleBudget", "validate_org_rule", "compile_org_rule", "PATTERN_LIMITS",
    "EnforcementRule", "ENFORCEMENT_RULES", "PackDocument", "PackError", "baseline_pack", "validate_pack",
    "canonical_json", "pack_sha256", "EXPORT_TARGETS", "PLANNED_TARGETS", "EXPORT_MODES", "build_export",
    "valid_line", "valid_block", "comment_safe",
    # 1.41.0: the AWS AgentCore Policy and Cloudflare sandbox egress exports
    "Coverage", "EgressSnapshot", "coverage_items", "egress_origin",
    # O3 spec 5.4: added in 1.2.0 (the rest of 5.4 lives in `identity`, `gate` and `packs`)
    "MarketplaceDecl", "EnabledPlugin",
    # O4 spec 5.9: added in 1.3.0
    "parse_agent_card", "evaluate_agent_card", "AgentCardDocument", "CardOrigin", "SignatureOutcome", "SignatureInput",
    "A2aScanResult", "signature_inputs", "a2a_checklist", "jcs_canonicalize", "JcsError", "A2A_CARD_FORMATS",
    "A2A_MIGRATION_STATUSES", "A2A_SIGNATURE_STATUSES",
    # Phase 3 batch 1 spec 11.2: added in 1.13.0
    "PromptArgument", "PromptInfo", "ResourceInfo", "ResourceTemplateInfo",
    # P6-10 spec 7.4.2 and 7.5: added in 1.23.0
    "REPOSITORY_LIMITS", "list_zip",
    # speed and deadline spec 7.1: added in 1.24.0
    "Deadline", "TimeLimit", "ParserUnavailable",
    # scan feedback fixes spec 4: added in 1.27.0
    "in_tests_or_fixtures",
    # engine 1.31.0 spec 6.2: added in 1.31.0
    "codeservers",
    # engine 1.31.0 spec 5.9: added in 1.31.0
    "evaluate_packages",  # 2.0.0
    "evaluate_dependencies", "Dependency", "Advisory", "DependencyScanResult", "read_manifest", "launched_packages", "osv",
    # engine 1.31.0 spec 5.1: added in 1.31.0
    "ToolPin", "PinError", "read_pins",
    # reviewed lines spec 2026-12-07 section 5.2: added in 1.32.0
    "Reviewed", "REVIEW_ACCEPTOR",
    # signed attestations: added in 1.43.0
    "AdmissionFacts", "ItemFacts", "ScanFacts", "TooManySubjects", "admission_statement", "canonical_chunks", "check_statement",
    "new_statement_id", "pae", "scan_predicate_type", "scan_statement", "statement_bytes",
    "BundleError", "SigBundle", "dsse_envelope", "key_bundle", "parse_bundle",
    # the marker of a probe whose judging a deadline stopped
    "NotJudged",
    # what a skill can do: added in 2.0.0
    "SkillCapabilities", "SkillCapability", "SkillUnread", "SkillUnresolved", "skill_capabilities",
]
