"""The report of one scan (spec 6.12) and the closed enumerations every
output and schema shares (spec 6.14). Every output module is a pure function
of a `Report`; `exit_code()` implements the precedence of spec 6.2."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from spellwarden_scan import (SEVERITY_RANK, A2aScanResult, Finding, McpScanResult, Rule, RuleSet, in_tests_or_fixtures,
                              toolhash)
from spellwarden_scan.agentconfig import DOCUMENT_ERRORS
from spellwarden_scan.gate import GATE_RULE_IDS
from spellwarden_scan.model import LintNote, Location
from spellwarden_scan.orgrules import ORG_RULE_ID_RE
from spellwarden_scan.testfiles import under_test_directory

from spellwarden_cli.lockread import LOCK_ITEM_KINDS  # noqa: F401 (moved to lockread in 1.31.0, spec 4.5; re-exported)

if TYPE_CHECKING:
    from spellwarden_scan import AgentCardDocument, CardOrigin

    from spellwarden_cli.discover import Item

ITEM_KINDS = ("skill", "marketplace", "plugin", "mcp-config", "mcp-server", "settings", "hooks", "plugin-manifest",
              "instructions")
ERROR_CODES = (*DOCUMENT_ERRORS, "unsafe_path", "case_collision", "unreadable", "package_too_large", "path_not_directory",
               "settings_invalid", "baseline_invalid", "lock_unreadable", "invalid_input", "crash",
               # O3 spec 6.9: connected mode
               "connected_config", "connected_key_invalid", "connected_no_credential", "connected_auth",
               "connected_subscription", "connected_ci_key_required", "connected_forbidden", "connected_rate_limited",
               "connected_unavailable", "connected_required", "policy_not_found", "policy_invalid", "org_rules_incomplete",
               "registry_check_failed", "registry_check_too_large",
               # Repository content left unread by a limit is an incomplete scan, never a pass (README "Limits"): the
               # agent-card limit (a notice from 1.3.0 to 1.12.0) and the instruction-file limit, both 300 since 1.13.0
               "a2a_cards_limit", "instructions_limit",
               # Phase 3 batch 2a spec 11.6: `scan --user` and the workstation upload
               "user_instructions_limit", "user_skills_limit", "workstation_no_credential", "workstation_label_missing",
               "workstation_upload_too_large", "workstation_upload_failed",
               # 1.17.0 (Phase 4 batch B spec:Q4, D23): written only when `analysis.incomplete_analysis_is_scan_error` says so
               "analysis_incomplete",
               # 1.19.0: `scan --staged` outside a git repository, or the index could not be read
               "staged_unavailable",
               # 1.24.0: a scan that reached `--time-limit`; the package was not judged
               "time_limit",
               # 1.31.0 (spec 8.3): the framework source files of a scan over the cap of spec section 7
               "framework_code_limit",
               # 1.31.0 (spec 8.3): more dependency manifests, entries or packages than a lookup reads; an --osv-db directory
               # that holds no database of format 1
               "dependencies_limit", "osv_db_unusable",
               # 1.34.0 (spec 11): a signature that could not be checked (`cryptography` missing), and a source file whose parser
               # could not be loaded (run 2 of the text reading model)
               "signature_check_unavailable", "parser_unavailable",
               # 1.45.0: `scan --save-attestations` named a directory inside a skill or plugin folder of the scan, where the
               # saved files would change that item's digest
               "attestations_inside_content",
               # 1.46.0: a submodule or a nested repository that holds agent content the scan did not read
               "nested_repository_unread")
# The error codes whose message says what to fix (O3 spec 6.9); the Markdown report prints them whole.
CONNECTED_ERRORS = ERROR_CODES[ERROR_CODES.index("connected_config"):ERROR_CODES.index("registry_check_too_large") + 1]
NOTICE_CODES = ("no_agent_content", "git_unavailable", "exec_bits_unknown", "symlink_skipped", "file_too_large",
                "non_utf8_path", "upload_paths_scan_root", "findings_truncated", "baseline_mismatch", "baseline_expired",
                "probe_private_untrusted", "probe_fork_disabled", "probe_skipped", "comment_permission", "comment_failed",
                "comment_token_missing", "comment_no_request", "ping_url_ignored", "file_missing", "reference_not_config",
                "settings_from_base", "base_unavailable", "skill_name_case",
                # O3 spec 6.9: connected mode
                "connected", "connected_fallback", "dependabot_free_mode", "fork_free_mode", "api_url_override",
                "reg_baseline_from_base", "gate_scope_all", "org_rules_skipped", "plugin_marketplace_unknown", "uploaded",
                "upload_failed", "upload_skipped", "upload_ci_only", "upload_disabled", "registry_gate_off",
                "mcp_rules_need_probe", "policy_newer_than_scanner",
                # O4 spec 6.9: A2A agent cards
                "a2a_not_card", "a2a_agents_need_probe", "a2a_fetch_failed", "a2a_signature_unverified",
                "a2a_keys_unavailable", "a2a_keys_missing", "a2a_key_without_kid", "a2a_private_key_in_jwks",
                # Phase 3 batch 1 spec 10.2, 10.3: instruction files
                "instructions_front_matter",
                # 1.13.0: a probed server answered a list with more than the probe reads (README "Limits")
                "probe_list_incomplete",
                # Phase 3 batch 2a spec 11.6: the upload succeeded; a client of the table has no file (verbose text only)
                "workstation_uploaded", "client_not_found",
                # 1.15.0: the probed tool hashes pinned in the lock file (`mcp-tools`) differ, or could not be compared
                "tools_changed", "tools_not_compared",
                # 1.17.0 (Phase 4 batch B spec 11.4): the description lint
                "description_lint",
                # 1.17.0 (spec 11.3): the model-assisted analyzer; `ci-run gitlab` on a fork without SPELLWARDEN_MODEL_KEY
                "model_assisted", "analysis_incomplete", "analyzer_no_key",
                # 1.18.0: a preset other than balanced applied (`presets.apply`)
                "preset",
                # 1.19.0: `scan --staged` ignored SPELLWARDEN_ORG or SPELLWARDEN_API_KEY, or, in CI, `connected.required`
                "staged_credentials_ignored", "staged_connected_required",
                # 1.31.0 (spec 6.4, 8.3): a framework declaration with a value computed at run time
                "framework_declaration_computed",
                # 1.31.0 (spec 5.10 to 5.12, 8.3): the dependency lookup of --osv and --osv-db, and the SW-DEP findings the
                # upload leaves out
                "osv_fork_disabled", "osv_lookup_incomplete", "osv_record_unread", "osv_not_looked_up", "osv_db_age",
                "dependency_findings_not_uploaded",
                # 1.31.0 (review m5): an entry that starts spellwarden guard in a form the scanner does not read through
                "guard_not_read",
                # 1.33.0 (skill recall spec 7.4, 8.3a, D41): the engine's notices (`model.ScanNotice`), shown, never a finding
                "bytecode_not_judged", "archive_members_not_read", "document_text_not_read",
                # 1.33.0 (verification r6 Z9): a text or script name whose bytes are an image, font, archive or other data file
                "binary_named_as_text",
                # 1.33.0 (verification r6, the security review of the patch round): a reading judged whose bytes do not decode
                "text_read_with_errors",
                # 1.34.0 (text reading model spec 5): the hosts the `package_sources` setting accepted for SW-SKL-040
                "package_sources_accepted",
                # 1.37.0: the advisory check: the live feed was read, was not read in full, no cache was used for it, its list and
                # a record disagree, content that could not be compared, an advisory withdrawn since this version was released,
                # matches past the limit, and the SW-ADV findings the upload leaves out
                "advisories_live", "advisories_not_looked_up", "advisories_cache_unused", "advisories_feed_disagrees",
                "advisories_not_compared", "advisory_withdrawn", "advisory_findings_truncated", "advisory_findings_not_uploaded",
                # 1.37.0: skills compared by two hashes of which neither is listed, since git ignores files in them
                "advisories_ignored_files",
                # 1.40.0: the private registry does not admit a server because Spellwarden's latest scan could not reach it
                "registry_server_unreachable",
                # 1.45.0: an archive of a format the scanner does not open (shown, not judged); Spellwarden has no current
                # attestation for an item; the attestations could not be fetched, which changes no result
                "archive_not_read", "attestation_not_available", "attestations_not_saved",
                # 1.46.0: a submodule, a nested repository or a linked worktree the scan did not enter
                "nested_repository",
                # 1.49.0: a skill's `node_modules`, `.venv` or `venv`, read for hidden payloads only
                "dependency_folder",
                # 2.3.0: the dependency folders a scan left out, in one notice (`dependency_folders.skipped_notice`)
                "dependency_dir_skipped",
                # 1.47.0: a probed server judged only in part, because the time for it was over (`probing.judging_notices`)
                "probe_not_judged",
                # 1.47.0: the delegation policy: the run does not know its repository, the file `a2a.policy` names is not there or
                # is not used, and the policy says this repository builds an agent of which it holds no card
                "a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing",
                # 1.47.0: a request scanned with `--config`, whose base revision has a settings file that cannot be read
                "a2a_base_settings_unread",
                # 1.47.0: a remote agent a policy or the registry gate judges, whose card `--probe` was to read and did not
                "a2a_card_not_checked",
                # 2.0.0: the files on other hosts of --follow-references
                "references_fork_disabled", "reference_not_judged", "reference_not_pinned", "reference_not_locked",
                "reference_changed",
                # 2.0.0: the packages of --inspect-packages
                "packages_fork_disabled", "package_not_inspected", "package_hash_mismatch",
                # 2.0.0: `--opinions`
                "second_opinion",
                # 2.0.0: the hosts the `model_hosts` setting accepted; the findings about packages themselves an upload leaves out
                "model_hosts_accepted", "package_findings_not_uploaded",
                # the files that are not clean UTF-8, each judged in repaired readings too: one notice for the scan
                "text_not_clean_utf8")
# 1.37.0: what the advisory check says of itself. Every output shows these, also one that has no list of notices, and none is
# uploaded to a service that does not take advisory findings
ADVISORY_NOTICES = ("advisories_live", "advisories_not_looked_up", "advisories_cache_unused", "advisories_feed_disagrees",
                    "advisories_not_compared", "advisory_withdrawn", "advisory_findings_truncated")
# 1.47.0: what a delegation policy did not judge, or that the repository's own is not the one in force: a report without findings
# that does not say so reads as a repository whose calls were all checked
DELEGATION_NOTICES = ("a2a_caller_unknown", "a2a_policy_missing", "a2a_policy_ignored", "a2a_policy_agent_card_missing")
# What every output shows, also one that has no list of notices: those of the advisory check, that a server was judged only in
# part, that the card of a judged agent was not checked, that dependency folders were left out (2.3.0), those of a delegation
# policy, and which files are not clean UTF-8 (2.3.0). All but the first kind are uploaded like any other notice.
EVERY_OUTPUT_NOTICES = (*ADVISORY_NOTICES, "probe_not_judged", "a2a_card_not_checked", "reference_not_judged",
                         "package_not_inspected", "package_hash_mismatch", "dependency_dir_skipped", *DELEGATION_NOTICES,
                         "text_not_clean_utf8")
SHIPPED_NOT_KEPT = " more findings of the shipped advisories were not kept"


def left_out(skipped: Iterable[dict]) -> tuple[list[dict], list[dict]]:
    """What the server left out for this scanner: organisation rules, then sections of the pack (`delegation`, or one that a
    later scanner knows), whose name has not the form of a rule id."""
    entries = list(skipped)
    rules = [entry for entry in entries if ORG_RULE_ID_RE.match(str(entry["id"]))]
    return rules, [entry for entry in entries if entry not in rules]


def of_advisory_check(code: str, message: str) -> bool:
    """Whether the advisory check wrote the notice: one of `ADVISORY_NOTICES`, the plain fact `advisories_ignored_files`, which
    only the outputs with a list of notices show, or its own `findings_truncated`, a code other rules write too."""
    return (code in ADVISORY_NOTICES or code == "advisories_ignored_files"
            or (code == "findings_truncated" and message.endswith(SHIPPED_NOT_KEPT)))


# The notices that say a run continued in free mode after connected mode could not start (O3 spec 6.4); the text and
# Markdown outputs derive their "unavailable" line from them.
FREE_MODE_NOTICES = ("connected_fallback", "fork_free_mode", "dependabot_free_mode")
PROBE_SKIP_REASONS = ("unresolved", "limit", "budget", "fork", "refused")
LOCK_STATUSES = ("ok", "stale", "absent", "not_checked")


@dataclass(frozen=True)
class Notice:
    """A notice (informational) or an error (exit 2): `code` from the lists above, `path` scan-root-relative
    ("" when the notice concerns the whole scan), `message` plain text, escaped by each output."""
    code: str
    path: str
    message: str
    detail: str | None = None  # O3 spec 6.9: the underlying code of a wrapper error such as `connected_required`

    def to_dict(self) -> dict:
        entry = {"code": self.code, "path": self.path, "message": self.message}
        if self.detail is not None:  # absent otherwise, so free-mode output is unchanged (invariant 1)
            entry["detail"] = self.detail
        return entry


@dataclass(frozen=True)
class LockState:
    status: str = "not_checked"
    added: tuple[dict, ...] = ()
    removed: tuple[dict, ...] = ()
    changed: tuple[dict, ...] = ()

    def to_dict(self) -> dict:
        return {"status": self.status, "added": list(self.added), "removed": list(self.removed),
                "changed": list(self.changed)}


@dataclass(frozen=True)
class ReportFinding:
    finding: Finding
    item: str
    suppressed: bool = False
    baseline: dict | None = None  # {"reason", "added", "expires"} when a baseline entry matched
    # 1.18.0: the finding's severity without the preset, when a preset (strict or low-noise) changed it; None otherwise, and then
    # not serialised, so a report without a preset is byte-identical to 1.17.0's
    preset_from: str | None = None
    # 1.28.0 (spec 5.1): the finding's file is in tests or fixtures (`mark_in_tests`). Presentation only: never part of
    # `exit_code()` or `finding_order`, and serialised only when true, so a report without a marked finding is byte-identical to
    # 1.27.0's
    in_tests: bool = False
    # 1.37.0: a match only the live advisory feed gives, not the advisories the scanner ships; serialised only when true
    from_feed: bool = False
    # 2.0.0: the second opinion of the user's model under `--opinions` (`spellwarden_scan.opinion.Opinion.to_dict`). Beside the
    # finding only: it orders the findings of one severity and is never part of `exit_code()`
    opinion: dict | None = None

    @property
    def accepted_by_review(self) -> bool:
        """Reviewed lines (spec 2026-12-07 section 5.5): accepted by Spellwarden's review (`run.apply_reviewed`), not by the
        baseline: suppressed, no baseline entry, and the finding carries the reviewed-line mark."""
        return self.suppressed and self.baseline is None and self.finding.reviewed is not None

    def to_dict(self) -> dict:
        entry = {**self.finding.to_dict(), "item": self.item, "suppressed": self.suppressed, "baseline": self.baseline}
        if self.preset_from is not None:
            entry["preset_from"] = self.preset_from
        if self.in_tests:
            entry["in_tests"] = True
        if self.from_feed:
            entry["from_feed"] = True
        if self.opinion is not None:
            entry["opinion"] = self.opinion
        return entry


def member_text(location: Location) -> str:
    """1.33.0 (skill recall spec 10.5): what a writer prints after a finding's path for a finding inside a container: " (member
    NAME)" or " (member NAME, line N)"; "" for every other finding, so every other row is written as in 1.32.0. Each writer
    escapes it as it escapes the path."""
    if location.member is None:
        return ""
    line = f", line {location.member_line}" if location.member_line is not None else ""
    if location.line is not None:  # 2.0.0: a file on another host, which this line refers to (--follow-references)
        return f" (then {location.member}{line})"
    return f" (member {location.member}{line})"


def _in_tests(row: ReportFinding) -> bool:
    """A location that is not a file of the scan root (a URL, a probed tool) is never marked: a remote party must not move its
    findings into a collapsed group (spec 5.1, D6). An item's own directory name is never the reason (review r0:F1, spec D4): for
    a file under its item's directory, the folders above the item and the path below it are judged, so a live skill named `test`
    (`.claude/skills/test/`) stays in the main table, while a fixture skill under `tests/` and a skill's own `tests/` are
    marked."""
    path = row.finding.location.path
    if "://" in path or path.startswith(("tool:", "tool_schema:")):
        return False
    item = row.item.strip("/")
    if item and item != "." and path.startswith(item + "/"):
        parent = item.rpartition("/")[0]
        return (bool(parent) and under_test_directory(parent + "/")) or in_tests_or_fixtures(path, item)
    return in_tests_or_fixtures(path)


def mark_in_tests(findings: Iterable[ReportFinding]) -> tuple[ReportFinding, ...]:
    """1.28.0 (spec 5.1): each finding marked by the engine's `in_tests_or_fixtures` on its location path, which is relative
    to the scan root; a location that is not a file of the scan root (it holds `://` or starts with `tool:` or, since 1.46.0, with
    `tool_schema:`) is never marked, and an item's own directory name is never the reason (`_in_tests`)."""
    return tuple(replace(row, in_tests=True) if _in_tests(row) else row for row in findings)


def split_in_tests(rows: Iterable[ReportFinding]) -> tuple[tuple[ReportFinding, ...], tuple[ReportFinding, ...]]:
    """1.28.0 (spec 5.2 to 5.4): `(unmarked, marked)`, each in the order given; what the text, Markdown and HTML reports group."""
    unmarked: list[ReportFinding] = []
    marked: list[ReportFinding] = []
    for row in rows:
        (marked if row.in_tests else unmarked).append(row)
    return tuple(unmarked), tuple(marked)


@dataclass(frozen=True)
class ProbeReport:
    item: str
    status: str  # "probed" | "skipped"
    skip_reason: str | None
    result: McpScanResult | None
    # 1.13.0: the lists the server answered with more than the probe reads (`prompts`, `resources`, `resource_templates`),
    # each the notice `probe_list_incomplete`; not part of the report's probe entry
    incomplete_lists: tuple[str, ...] = field(default=(), compare=False)
    # 1.14.0: the names of the tools the server listed (at most 200), the CycloneDX `spellwarden:tool` properties (spec 11.5);
    # not part of the report's probe entry
    tools: tuple[str, ...] = field(default=(), compare=False)
    # 1.15.0: the canonical listing of what the server advertised (`toolhash.listing_of`), which `--locked` compares with the
    # lock file's `mcp-tools` pins and `lock --probe` pins; not part of the report's probe entry
    listing: toolhash.ToolListing | None = field(default=None, compare=False)
    # 1.37.0 (P6-7): the lists the server has and the probe could not read, and the members of entries it does not keep
    # (`ProbeResult.members_not_read`): what the model-assisted analyzer says its model did not see; not part of the probe entry
    not_read: tuple[str, ...] = field(default=(), compare=False)
    # 1.40.0: why the server's tool list, or its capabilities, were not read whole although it answered
    # (`ProbeResult.tools_partial` and `capabilities_unread`): each a notice `probe_list_incomplete`; not part of the probe entry
    tools_partial: str | None = field(default=None, compare=False)
    capabilities_unread: str | None = field(default=None, compare=False)
    # 1.40.0: the lists compared with a pin as they were read, though a client may be shown others (`ProbeResult.lists_doubtful`),
    # and the lists with a text cut (`lists_cut`); not part of the probe entry
    lists_doubtful: tuple[str, ...] = field(default=(), compare=False)
    lists_cut: tuple[str, ...] = field(default=(), compare=False)
    # 1.46.0: the names of the tools with an input schema the probe did not keep, for its size or because it could not be read
    # (`ProbeResult.schemas_dropped` and `schemas_unreadable`): each a notice `probe_list_incomplete`; not part of the probe entry
    schemas_dropped: tuple[str, ...] = field(default=(), compare=False)
    schemas_unreadable: tuple[str, ...] = field(default=(), compare=False)
    # which limit ended the judging of a server that was judged only in part (`result.not_judged`): `server`, the time for one
    # server, or `scan`, what `--time-limit` left; None for one judged in full; not part of the probe entry
    judge_limit: str | None = field(default=None, compare=False)

    def to_dict(self) -> dict:
        extra = self.result.to_dict() if self.result is not None else {}
        return {**extra, "item": self.item, "status": self.status, "skip_reason": self.skip_reason}


@dataclass(frozen=True)
class AgentReport:
    """One A2A agent (O4 spec 6.9): a card of the repository (`item` `a2a-card:<path>`) or a remote agent (`a2a-agent:<URL>`).
    `status` is `checked` (a card was read and judged, `result` set), `skipped` (`skip_reason`) or `failed` (`fail_reason`);
    `fetch` is `{"requested_url", "final_url", "http_status"}` for a remote agent. `counts_toward_exit` is false only for a
    remote agent on a pull or merge request: its findings are reported and uploaded but do not fail the check (P16), save those of
    the registry gate (1.47.0), which fail it for any agent."""
    item: str
    source: str
    path_form: str
    status: str
    skip_reason: str | None = None
    fail_reason: str | None = None
    fetch: dict | None = None
    result: A2aScanResult | None = None
    counts_toward_exit: bool = True
    # 1.43.0: for a remote agent whose card was read, the SHA-256 of the card as parsed with its `signatures` kept (RFC 8785): the
    # digest of the attestation form `spellwarden-card-v1`. Not part of the report's agent entry.
    card_sha256: str | None = field(default=None, compare=False, repr=False)
    # 1.47.0: what the delegation policy in force says of the agent (`rules.a2a.DELEGATION_VALUES`); None without a policy, and
    # then not serialised, so such a report is byte-identical to 1.46.0's
    delegation: str | None = None
    # 1.47.0: what the pass over a delegation policy reads, set only in a run that has one: the address as `a2a.agents` lists it,
    # the parsed card (emptied again after the pass, since it is large) and where the card came from. Not part of the agent entry.
    url: str | None = field(default=None, compare=False, repr=False)
    document: AgentCardDocument | None = field(default=None, compare=False, repr=False)
    origin: CardOrigin | None = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict:
        result = self.result
        entry = {
            "item": self.item, "source": self.source, "path_form": self.path_form, "status": self.status,
            "skip_reason": self.skip_reason, "fail_reason": self.fail_reason, "fetch": self.fetch,
            "card_format": result.card_format if result else None,
            "protocol_versions": list(result.protocol_versions) if result else [],
            "migration_status": result.migration_status if result else None,
            "signature_status": result.signature_status if result else None,
            "signatures": [signature.to_dict() for signature in result.signatures] if result else [],
            "truncated": result.truncated if result else 0, "counts_toward_exit": self.counts_toward_exit,
            "checklist": [item.to_dict() for item in result.checklist] if result else [],
        }
        if self.delegation is not None:
            entry["delegation"] = self.delegation
            for signature, outcome in zip(entry["signatures"], result.signatures if result else (), strict=True):
                if outcome.key_thumbprint is not None:
                    signature["key_thumbprint"] = outcome.key_thumbprint
        return entry


@dataclass(frozen=True)
class SkillLint:
    """The description lint of one skill (Phase 4 batch B spec 11.4): `skill` is the skill's directory, `notes` at most
    `lint.MAX_NOTES_PER_SKILL` notes sorted by id, `left_out` the count of notes the cap left out. Informational: never a
    finding, never part of the exit code. `skill_file` is the skill file's scan-root path as the repository writes it (a case
    variant such as `skills/x/skill.md` included, r0:F2), where SARIF puts the notes; not serialised."""
    skill: str
    notes: tuple[LintNote, ...]
    left_out: int = 0
    skill_file: str | None = field(default=None, compare=False)

    def skill_file_path(self) -> str:
        return self.skill_file or ("SKILL.md" if self.skill == "." else f"{self.skill}/SKILL.md")

    def to_dict(self) -> dict:
        return {"skill": self.skill, "left_out": self.left_out,
                "notes": [{"id": note.id, "severity": "info", "message": note.message, "other_path": note.other_path}
                          for note in self.notes]}


def fail_severity(finding: Finding) -> str:
    """1.29.1 (review of 1.29.0, item a; owner decision 1): the severity a `--fail-on` threshold is compared with, and the one
    the order of the report, the Markdown table and the upload body ranks by. A finding that `rules.context` lowered to low
    fails at the more severe of the severity it had (`lowered_from`) and the one it shows, whatever its rule: lowering says how a
    reader may weigh the line, and never changes what CI does. A preset that raised it above `lowered_from` is judged at what it
    shows. Every other finding fails at its own `severity`. Counts and presets keep using `severity`."""
    return finding.fail_severity()  # the engine's own answer (review N2 of round 2)


RECOMMENDED = "recommended"  # the level of `--fail-on` that is the default since 2.0.0


def fails(row: ReportFinding, fail_on: str) -> bool:
    """Whether an open finding fails a scan at `fail_on`. A severity: one judged at it or worse (`fail_severity`). 2.0.0,
    `recommended`: one judged high or worse, and one of a skill rule that is shown at medium or worse, whatever a preset raised it
    to. That is the level with the largest distance between malicious skills stopped and harmless ones; it was measured on skills
    only, so nothing else fails at medium."""
    if fail_on == "never":
        return False
    judged = SEVERITY_RANK[fail_severity(row.finding)]
    if fail_on != RECOMMENDED:
        return judged <= SEVERITY_RANK[fail_on]
    shown = max(SEVERITY_RANK[row.finding.severity], SEVERITY_RANK[row.preset_from or row.finding.severity])
    return judged <= SEVERITY_RANK["high"] or row.finding.rule_id.startswith("SW-SKL-") and shown <= SEVERITY_RANK["medium"]


def level_words(fail_on: str) -> str:
    return "the recommended level" if fail_on == RECOMMENDED else fail_on


def lowered_note(finding: Finding, suppressed: bool = False) -> str | None:
    """1.29.1 (review of 1.29.0, item a; owner decision 1): the sentence the text, Markdown and HTML reports write under a finding
    that `rules.context` lowered, None for every other finding (so a report without one is unchanged). Engine words only; a
    lowered finding adds that it still fails `--fail-on` at the severity it had, unless a baseline accepted it (`suppressed`):
    an accepted finding never fails (review r1:F1 of 1.29.1)."""
    if finding.lowered_from is None:
        return None
    note = f"lowered from {finding.lowered_from} (milder in its context)"
    if not suppressed and fail_severity(finding) != finding.severity:
        note += f"; still fails --fail-on at {fail_severity(finding)}"
    return note


OPINION_WORDS = {"real": "likely real", "harmless": "likely harmless", "unsure": "cannot tell"}
OPINION_ORDER = {"real": 0, "unsure": 1, "harmless": 2}


def opinion_line(rf: ReportFinding) -> str | None:
    """What every report says of a finding's second opinion; each writer escapes it."""
    if rf.opinion is None:
        return None
    quote = rf.opinion["quote"]
    return (f"Second opinion, {OPINION_WORDS[rf.opinion['opinion']]}: {rf.opinion['reason']} "
            f"({quote['path']}:{quote['line']} \"{quote['text']}\")")


def by_opinion(rows: Iterable[ReportFinding]) -> list[ReportFinding]:
    """The rows as a report shows them: within one severity likely real first and likely harmless last. Only for rows that are all
    shown, after any cut: what a model says never decides which finding is left out."""
    return sorted(rows, key=lambda rf: (SEVERITY_RANK[fail_severity(rf.finding)],
                                        OPINION_ORDER[rf.opinion["opinion"]] if rf.opinion is not None else 1))


def finding_order(rf: ReportFinding) -> tuple:
    f = rf.finding
    return (SEVERITY_RANK[fail_severity(f)], f.rule_id, f.location.path, f.location.line or 0, f.fingerprint, rf.item)


def _notice_order(notice: Notice) -> tuple:
    return (notice.code, notice.path, notice.message)


def _change_order(change: dict) -> tuple:
    return (change["kind"], change["path"])


@dataclass(frozen=True)
class Report:
    scanner_version: str
    rules_version: str
    as_of: str
    fail_on: str
    items: tuple[Item, ...]
    findings: tuple[ReportFinding, ...]
    probes: tuple[ProbeReport, ...]
    lock: LockState
    notices: tuple[Notice, ...]
    errors: tuple[Notice, ...]
    repo_prefix: str | None
    rules: RuleSet
    # O3 spec 6.9: the connected block, present only when the session was established; serialised only when not None.
    connected: dict | None = None
    # O4 spec 6.9: the A2A agents, serialised only when there is one (a repository without cards reports as in 1.2.1).
    agents: tuple[AgentReport, ...] = ()
    # Phase 3 batch 2a spec 11.3: `scan --user` only, `[{"client", "found", "roots"}]` in the order of `clients.CLIENTS`;
    # serialised only when not None, so a repository report is byte-identical to 1.13.0's.
    clients: tuple[dict, ...] | None = None
    # `scan --user` only: "scan" or "inventory" (`--inventory`); None for a repository scan. Not serialised.
    user: str | None = field(default=None, compare=False)
    # The scan root's directory name, the subject of a CycloneDX document (spec 7.3); None for `--user`. Not serialised.
    root_name: str | None = field(default=None, compare=False)
    # 1.17.0 (Phase 4 batch B spec 11.4): the description lint, one entry per skill in path order; None when the scan found no
    # skill (not serialised, so a report without skills is unchanged).
    lint: tuple[SkillLint, ...] | None = None
    # 1.17.0 (spec 11.3): the analysis of each skill under `--analyze` (the fields of spec 6.4, `analysis.analyse`); None
    # without it (not serialised). Advisory: its verdicts never change the exit code (for a skill the analyzer could not
    # read, spec:Q4: `analysis.incomplete_analysis_is_scan_error`).
    analysis: tuple[dict, ...] | None = None
    opinions: dict | None = None  # 2.0.0: what `--opinions` asked and got (`opinions.give`); None without it
    # 2.0.0: the verdict on each skill (`skill_verdicts.for_report`), None without a skill. It never changes the exit code
    verdicts: tuple[dict, ...] | None = None
    # 2.0.0: what each skill can do (`can_do.for_report`), one entry per skill, None unless asked for; and what changed in it
    # since the lock file, empty when nothing did or the lock holds no such block. Facts: neither changes the exit code
    capabilities: tuple[dict, ...] | None = None
    capability_changes: tuple[dict, ...] = ()
    # 2.0.0: the files on other hosts the content refers to (`references.run_phase`), None without --follow-references
    references: tuple[dict, ...] | None = None
    # 2.0.0: what --inspect-packages read (`packages.inspect`), None without it
    inspected_packages: dict | None = None
    # 1.18.0: the preset applied, `{"name", "source", "changed", "off"}` (`presets.apply`), for strict or low-noise only; None
    # without a preset or with balanced, and then not serialised, so such a report is byte-identical to 1.17.0's.
    preset: dict | None = None
    # 1.31.0 (engine 1.31.0 spec 8.2): the dependency lookup, `{"lookup", "database", "files", "packages", "checked",
    # "not_checked", "complete"}` (`database` offline only); None without `--osv` or `--osv-db`, and then not serialised
    dependencies: dict | None = None
    # 1.31.0 (review r1:F1): the files whose packages were all looked up, with no entry left out and no included file unread
    # (`dependencies.Phase`); the baseline commands judge an SW-DEP entry only when it names one of them. Not serialised.
    dependency_files_checked: frozenset[str] = field(default=frozenset(), compare=False, repr=False)
    # Per item path, the facts a CycloneDX document and the workstation upload may carry, already free of secrets
    # (`details.item_details`): hashes, transports, reduced endpoints and sources, command identities. Not serialised.
    details: dict = field(default_factory=dict, compare=False, repr=False)
    # 1.43.0: what `--format attestation` needs beyond the report (`identities.AttestationInput`): the identities of the run's
    # items and the findings as they were before `presets.apply`. Set by `run.scan` only when the format was asked for; no other
    # output reads it, and it is never serialised.
    attestation: object | None = field(default=None, compare=False, repr=False)

    def unsuppressed(self) -> tuple[ReportFinding, ...]:
        return tuple(rf for rf in self.findings if not rf.suppressed)

    def exempt_items(self) -> frozenset[str]:
        """The items whose findings do not count for the exit code: those of a remote agent on a request (P16). 1.47.0: only when
        no agent of the item counts, since two addresses that differ in the query are one item."""
        counting = {agent.item for agent in self.agents if agent.counts_toward_exit}
        return frozenset(agent.item for agent in self.agents if not agent.counts_toward_exit) - counting

    def exit_code(self) -> int:
        """Spec 6.2: 2 (incomplete) outranks 1 (failing findings), which outranks 3 (lock absent or stale)."""
        if self.errors:
            return 2
        if self.fail_on != "never":
            exempt = self.exempt_items()
            # 1.47.0: a finding of the registry gate counts for every item: the organisation's own registry gave the answer
            if any(fails(rf, self.fail_on) for rf in self.unsuppressed()
                   if rf.item not in exempt or rf.finding.rule_id in GATE_RULE_IDS):
                return 1
        if self.lock.status in ("stale", "absent"):
            return 3
        return 0

    def sorted(self) -> Report:
        """Every collection in the total order of spec 6.9, whatever order discovery or probes produced."""
        lock = replace(self.lock, added=tuple(sorted(self.lock.added, key=_change_order)),
                       removed=tuple(sorted(self.lock.removed, key=_change_order)),
                       changed=tuple(sorted(self.lock.changed, key=_change_order)))
        return replace(
            self, items=tuple(sorted(self.items, key=lambda item: (item.kind, item.path))),
            findings=tuple(sorted(self.findings, key=finding_order)),
            probes=tuple(sorted(self.probes, key=lambda probe: probe.item)),
            agents=tuple(sorted(self.agents, key=lambda agent: agent.item)), lock=lock,
            notices=tuple(sorted(self.notices, key=_notice_order)), errors=tuple(sorted(self.errors, key=_notice_order)))


TAG_KEYS = ("owasp_agentic", "owasp_mcp", "nist", "atlas", "owasp_ast")


def rule_tags(rule: Rule | None) -> dict[str, list[str]]:
    """The tags of `rule` as the JSON report lists them on each of its findings (Phase 3 batch 1 spec 11.3): one list per
    framework, empty for a rule that has none (an organisation rule has no ATLAS or AST id) and for a rule the set lacks."""
    return {key: [] if rule is None else list(getattr(rule, key)) for key in TAG_KEYS}


# 1.21.0 (P6-15 spec 4.3, D6): the campaign tags of every rule page link the fix guidance writes (the JSON `rule_url`, the text
# and Markdown "How to fix" sections, SARIF `helpUri` and `help.markdown`)
FIX_TAGS = "utm_source=scanner&utm_medium=cli&utm_campaign=rule-fix"


def rule_fix(rule: Rule | None) -> str | None:
    """The fix sentence of `rule` (P6-15 spec 6.2); None for an organisation rule, a rule without one and a rule the set
    lacks."""
    return rule.fix if rule is not None and rule.fix else None


def rule_url(rule: Rule | None) -> str | None:
    """The page of `rule` with the tags of `FIX_TAGS` (P6-15 spec 4.3), None for an organisation rule and a rule the set lacks."""
    page = rule.page if rule is not None else None
    return f"{page}?{FIX_TAGS}" if page is not None else None


def to_json_dict(report: Report) -> dict:
    """The JSON format of spec 6.9 (`schemas/report.schema.json`). Since 1.13.0 each finding also carries `tags`, and since 1.21.0
    `fix` and `rule_url`, looked up through the report's rule set."""
    by_id = {rule.id: rule for rule in report.rules}
    document = {
        "schema": 1, "scanner_version": report.scanner_version, "rules_version": report.rules_version,
        "as_of": report.as_of, "items": [item.to_dict() for item in report.items],
        "findings": [_finding_entry(rf, by_id.get(rf.finding.rule_id)) for rf in report.findings],
        "probes": [probe.to_dict() for probe in report.probes],
        "lock": report.lock.to_dict(), "notices": [n.to_dict() for n in report.notices],
        "errors": [e.to_dict() for e in report.errors], "fail_on": report.fail_on, "exit_code": report.exit_code(),
    }
    if report.agents:
        document["agents"] = [agent.to_dict() for agent in report.agents]
    if report.connected is not None:
        document["connected"] = report.connected
    if report.clients is not None:
        document["clients"] = [dict(entry) for entry in report.clients]
    if report.lint is not None:
        document["lint"] = [entry.to_dict() for entry in report.lint]
    if report.analysis is not None:
        document["analysis"] = [dict(entry) for entry in report.analysis]
    if report.opinions is not None:
        document["opinions"] = dict(report.opinions)
    if report.verdicts is not None:
        document["verdicts"] = [dict(entry) for entry in report.verdicts]
    if report.capabilities is not None:
        document["capabilities"] = [dict(entry) for entry in report.capabilities]
    if report.capability_changes:
        document["capability_changes"] = [dict(entry) for entry in report.capability_changes]
    if report.inspected_packages is not None:
        document["inspected_packages"] = dict(report.inspected_packages)
    if report.references is not None:
        document["references"] = [dict(entry) for entry in report.references]
    if report.preset is not None:
        document["preset"] = dict(report.preset)
    if report.dependencies is not None:
        document["dependencies"] = dict(report.dependencies)
    return document


def _finding_entry(rf: ReportFinding, rule: Rule | None) -> dict:
    return {**rf.to_dict(), "tags": rule_tags(rule), "fix": rule_fix(rule), "rule_url": rule_url(rule)}
