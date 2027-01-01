"""The data classes of the public interface (spec 5.2). Every class is a
frozen dataclass with `to_dict()` (JSON types only) and `from_dict()`; the
hosted product stores exactly these dicts, a CLI prints them."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low"]
Area = Literal["skill", "mcp", "config", "registry", "a2a", "dependency"]
SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _plain(value: Any) -> Any:
    """A JSON value for `value`: data classes become dicts, tuples lists, frozensets sorted lists."""
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(item) for item in value)
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    return value


class _Model:
    """Mixin: `to_dict` and `from_dict` driven by the dataclass fields."""

    def to_dict(self) -> dict:
        return {f.name: _plain(getattr(self, f.name)) for f in fields(self)}  # type: ignore[arg-type]

    @classmethod
    def from_dict(cls, data: dict):
        known = {f.name: f for f in fields(cls)}  # type: ignore[arg-type]
        values: dict[str, Any] = {}
        for name in known:
            if name not in data:
                continue
            values[name] = _convert(cls, name, data[name])
        return cls(**values)


_PLAIN_WORD = re.compile(r"[A-Za-z0-9_@%+=:,./-]+")


def shell_quoted(word: str) -> str:
    """`word` as one word of a POSIX shell command: as it is when no character of it means anything to a shell, else in single
    quotes."""
    return word if _PLAIN_WORD.fullmatch(word) else "'" + word.replace("'", "'\"'\"'") + "'"


def _without_empty_incomplete(data: dict) -> dict:
    if not data.get("org_rules_incomplete"):
        data.pop("org_rules_incomplete", None)
    return data


def _convert(cls, name: str, value: Any) -> Any:
    """Rebuilds nested classes and tuples from JSON by field name."""
    nested = _NESTED.get((cls.__name__, name))
    if nested is not None and value is not None:
        kind, inner = nested
        if kind == "one":
            return inner.from_dict(value)
        # A string item stays a string (severity-only `CurationInputs`).
        return tuple(inner.from_dict(item) if isinstance(item, dict) else item for item in value)
    if name in _TUPLE_FIELDS and value is not None:
        return tuple(value)
    if name == "present" and value is not None:
        return frozenset(value)
    return value


@dataclass(frozen=True, slots=True)
class Location(_Model):
    path: str
    line: int | None = None
    # 1.33.0 (skill recall spec 10.5): a finding inside a container: `path` is the container, `line` None, `member` the member
    # as stored (or a document's part), `member_line` the line in the member (paragraphs of a document's text). Both are None
    # on every other finding, and then left out of `to_dict`, so every other location serialises as in 1.32.0
    member: str | None = None
    member_line: int | None = None

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        if self.member is None:
            del data["member"]
        if self.member_line is None:
            del data["member_line"]
        return data


@dataclass(frozen=True, slots=True)
class FixLines(_Model):
    """1.21.0 (P6-15 spec 4.4, 6.3): the lines to write where a finding's fix is a setting the engine can state exactly. `where`
    says where they go, `text` is the lines; both are fixed engine words (`rules.fix_lines`), never the scanned content. Text to
    copy: nothing applies it."""
    where: str
    text: str


@dataclass(frozen=True, slots=True)
class Dependency(_Model):
    """One package a manifest, a lock file or a server launch names (engine 1.31.0 spec 5.3). `ecosystem` is `npm` or `PyPI`;
    `name` as written; `version` the exact version, or None when none is known (an unpinned requirement or launch, matched only
    by records that affect every version); `path` the scan-root path of the file and `line` the line of the entry; `origin`
    is `lockfile`, `manifest`, `launch` or `code`. `server` (review osv m4) is the name of the MCP server whose launch names the
    package, None for a manifest: each server launching a package is a finding of its own."""
    ecosystem: str
    name: str
    version: str | None
    path: str
    line: int | None
    origin: str
    server: str | None = None


@dataclass(frozen=True, slots=True)
class Advisory(_Model):
    """What a SW-DEP finding says about its record (engine 1.31.0 spec 5.3). Text from the record (the summary) is a remote
    party's, cut, and every output escapes it. Never read by the fingerprint or the baseline. `severity_source` is `database`,
    `cvss_v3`, `unrated` or `unread`; `lookup` is `osv.dev`, `offline` or `spellwarden`."""
    id: str
    aliases: tuple[str, ...]
    url: str
    summary: str | None
    ecosystem: str
    package: str
    version: str | None
    fixed: str | None
    severity_source: str
    cvss_vector: str | None
    modified: str | None
    lookup: str


@dataclass(frozen=True, slots=True)
class Reviewed(_Model):
    """The mark of a reviewed line (spec 2026-12-07 section 5.4): the list entry's id (`RL-NNNN`) and its note, in Spellwarden's
    words. Set by `scan_skill_package` only; the fingerprint, the baseline matching, `severity` and `fail_severity()` never read
    it."""
    id: str
    note: str


_FAIL_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True, slots=True)
class Finding(_Model):
    rule_id: str
    severity: str
    title: str
    location: Location
    evidence: str
    fingerprint: str
    malicious_indicator: bool = False
    # 1.21.0 (P6-15 spec 6.3): set by SW-CFG-013, SW-A2A-006 and SW-MCP-003 only; the fingerprint and baseline matching never
    # read it, and `to_dict` leaves the key out when it is None, so every other finding serialises as in 1.20.0
    fix_lines: FixLines | None = None
    # 1.29.1 (review of 1.29.0, item a): the severity the finding had before `rules.context.lowered` brought it to low (critical,
    # high or medium), None for every finding that was not lowered. The command fails `--fail-on` at it for a malicious indicator
    # (`report.fail_severity`); the fingerprint and baseline matching never read it, and `to_dict` leaves the key out when it is
    # None, so every other finding serialises as in 1.29.0
    lowered_from: str | None = None
    # 1.31.0 (spec 5.3): the record a SW-DEP finding reports; None on every other finding, and then left out of `to_dict`, so
    # every other finding serialises as in 1.30.0. The fingerprint and baseline matching never read it
    advisory: Advisory | None = None
    # spec 2026-12-07 section 5.4: the reviewed-line mark, set by `scan_skill_package` only; None on every other finding, and then
    # left out of `to_dict`, so every other finding serialises as before. The fingerprint and baseline matching never read it
    reviewed: Reviewed | None = None

    def fail_severity(self) -> str:
        """1.29.1 (owner decision 1, review N2 of round 2): the severity every threshold judges: the more severe of the severity
        `rules.context` lowered the finding from (`lowered_from`) and the one it shows; `severity` for every other finding.
        A marker an author writes for free changes how a finding is shown, never a gate: `--fail-on`, the curated flag and
        the score, a hosted policy."""
        if self.lowered_from is not None and _FAIL_RANK[self.lowered_from] < _FAIL_RANK[self.severity]:
            return self.lowered_from
        return self.severity

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        if self.fix_lines is None:
            del data["fix_lines"]
        if self.lowered_from is None:
            del data["lowered_from"]
        if self.advisory is None:
            del data["advisory"]
        if self.reviewed is None:
            del data["reviewed"]
        return data


@dataclass(frozen=True, slots=True)
class Metadata(_Model):
    name: str | None
    description: str | None
    version: str | None
    license: str | None
    publisher: str | None
    present: frozenset[str]
    frontmatter_ok: bool
    problems: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SkillMeta(_Model):
    """One skill as the description lint reads it (Phase 4 batch B spec 11.4): `path` is the skill's directory as the caller
    names it ("" or "." for a skill at the root), `name` and `description` the frontmatter's, None when missing."""
    path: str
    name: str | None
    description: str | None
    # 1.30.0 (engine 1.30.0 spec 5.20, D1): the SHA-256 hex of the skill's `SKILL.md` bytes as the scan read them, or None.
    # Skills with the same digest are one group for SW-LINT-004 (`lint.counted`); `to_dict` leaves the key out when it is None
    digest: str | None = None

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        if self.digest is None:
            del data["digest"]
        return data


@dataclass(frozen=True, slots=True)
class LintNote(_Model):
    """One note of the description lint (spec 11.4): informational, never a finding. `id` is SW-LINT-001 to SW-LINT-004,
    `path` the skill's directory, `message` plain text that never quotes the description, `other_path` the other skill of
    an SW-LINT-004 overlap and None for every other note."""
    id: str
    path: str
    message: str
    other_path: str | None = None


@dataclass(frozen=True, slots=True)
class ScanNotice(_Model):
    """1.33.0 (skill recall spec 7.4, 8.3a, D41): a notice the engine gives about a package it judged, never a finding:
    `code` is `bytecode_not_judged`, `archive_members_not_read`, `document_text_not_read` (D41), `binary_named_as_text`
    (verification r6 Z9), `text_read_with_errors` (the security review of the patch round of verification r6),
    `archive_not_read` (1.45.0: archives of a format the scanner does not open, so what they hold was not judged) or
    `text_not_clean_utf8` (the files that are not clean UTF-8, judged in repaired readings too);
    `path` the file it concerns (a package path, never an internal path) or ""; `message` plain text."""
    code: str
    path: str
    message: str


@dataclass(frozen=True, slots=True)
class SkillCapability(_Model):
    """2.0.0: one thing a skill can do (`capabilities.KINDS`) and the first line that says so."""
    kind: str
    name: str
    path: str
    line: int


@dataclass(frozen=True, slots=True)
class SkillUnresolved(_Model):
    """2.0.0: a program, a host or a file the skill's text does not name (a variable holds it): the first line of that kind in the
    file."""
    kind: str
    path: str
    line: int
    text: str


@dataclass(frozen=True, slots=True)
class SkillUnread(_Model):
    """2.0.0: a program the summary does not cover, and why."""
    path: str
    reason: str


@dataclass(frozen=True, slots=True)
class SkillCapabilities(_Model):
    """2.0.0: what a skill can do, as facts (`capabilities.of_package`): never a finding, never part of the exit code. `left_out`
    counts what is past the limits; `notes` say where `allowed-tools` and the summary disagree."""
    items: tuple[SkillCapability, ...] = ()
    unresolved: tuple[SkillUnresolved, ...] = ()
    unread: tuple[SkillUnread, ...] = ()
    left_out: int = 0
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SkillScanResult(_Model):
    findings: tuple[Finding, ...]
    truncated: int
    sha256: str
    metadata: Metadata
    files_scanned: int
    rules_version: str
    scanner_version: str
    # O3 spec 5.1: `identity.package_sha256` of the package as a forge archive of its directory holds it, None when the
    # package is unhashable (a `node_modules`-like directory). Written by `to_dict` always.
    package_sha256: str | None = None
    # Phase C spec 5.2.2: the org rules the time budget stopped; written by `to_dict` only when non-empty, so every
    # 1.0.0 output stays byte-identical (plan decision P-ORG-3).
    org_rules_incomplete: tuple[str, ...] = ()
    # Phase 4 batch B spec 11.4 (1.17.0): the single-skill notes of the description lint (SW-LINT-001 to SW-LINT-003), what the
    # hosted scan stores; written by `to_dict` always, as a list. A dict written before 1.17.0 loads with ().
    lint: tuple[LintNote, ...] = ()
    # 1.33.0 (skill recall spec 10.6): the engine's notices, how many files of the package were on disk and how many the
    # listing of 1.32.0 would not have listed; each written by `to_dict` only when set, so a 1.32.0 result serialises unchanged
    notices: tuple[ScanNotice, ...] = ()
    on_disk: int = 0
    unlisted: int = 0
    # 1.49.0: the programs that were too large or too dense to be searched for a decoded and run payload. The findings of the rest
    # are kept, and the scan is incomplete; written by `to_dict` only when set
    programs_unread: tuple[str, ...] = ()
    # 2.0.0: what the skill can do, when the caller asked for it; written by `to_dict` only when set
    capabilities: SkillCapabilities | None = None
    # the files that are not clean UTF-8 and were judged in repaired readings too, as the notice `text_not_clean_utf8` names them,
    # so that a caller with many packages can name them in one notice; written by `to_dict` only when set
    not_clean_utf8: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        data = _without_empty_incomplete(_Model.to_dict(self))
        for key in ("notices", "on_disk", "unlisted", "programs_unread", "capabilities", "not_clean_utf8"):
            if not data.get(key):
                data.pop(key, None)
        return data


@dataclass(frozen=True, slots=True)
class ToolInfo(_Model):
    name: str
    description: str = ""
    annotations: dict = field(default_factory=dict)
    # Phase C spec 5.6: the tool's `inputSchema` as the prober recorded it (a JSON object of at most 16 KiB of
    # canonical JSON), else None. Additive: a 1.0.0 dict without it loads. SW-MCP-013 reads it.
    input_schema: dict | None = None


@dataclass(frozen=True, slots=True)
class PromptArgument(_Model):
    name: str
    description: str = ""


@dataclass(frozen=True, slots=True)
class PromptInfo(_Model):
    """One entry of a server's `prompts/list` as the prober recorded it (Phase 3 batch 1 spec 8.2): names, titles and
    descriptions, cut; no prompt text, which `prompts/get` would return and the probe never asks for."""
    name: str
    title: str | None = None
    description: str = ""
    arguments: tuple[PromptArgument, ...] = ()


@dataclass(frozen=True, slots=True)
class ResourceInfo(_Model):
    """One entry of `resources/list`: the address and the words about it, never the contents (`resources/read`)."""
    uri: str
    name: str = ""
    title: str | None = None
    description: str = ""


@dataclass(frozen=True, slots=True)
class ResourceTemplateInfo(_Model):
    """One entry of `resources/templates/list`."""
    uri_template: str
    name: str = ""
    title: str | None = None
    description: str = ""


@dataclass(frozen=True, slots=True)
class AuthServerMetadata(_Model):
    issuer: str | None = None
    metadata_url: str | None = None
    registration_endpoint: str | None = None
    client_id_metadata_document_supported: bool = False
    grant_types_supported: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ProbeResult(_Model):
    """What a prober records (spec 5.2); every field has a default so a partial probe is valid."""

    endpoint: str | None = None
    repository: str | None = None
    reachable: bool = False
    error: str | None = None
    discover: dict | None = None
    initialize: dict | None = None
    negotiated_version: str | None = None
    session_id_seen: bool = False
    post_status: int | None = None
    post_content_type: str | None = None
    get_content_type: str | None = None
    sse_endpoint_event: bool = False
    unauthenticated_status: int | None = None
    www_authenticate: str | None = None
    resource_metadata: dict | None = None
    auth_server_metadata: AuthServerMetadata | None = None
    tools: tuple[ToolInfo, ...] = ()
    tools_source: str | None = None
    # 1.9.0: true only when the prober read the whole unauthenticated list: `tools` was a list, no `nextCursor`, at most
    # MAX_TOOLS entries and none dropped. SW-MCP-001 grades below high only then; a pasted or stored list stays high.
    tools_complete: bool = False
    # 1.40.0: why the probe holds no (or only part of the) tool list although the server answered with status 200:
    # `too_large` (a plain JSON answer over the size limit), `not_received` (the answer did not arrive whole: a stream that
    # ended, reached the limit or the deadline before the answering event, or a body cut by the deadline or a lost
    # connection), `unreadable` (a form the probe does not read: no valid JSON, JSON nested too deep, a number too long, a batch,
    # a compression), `ambiguous` (an answer clients may read in more than one way, or a stream that did not end: `tools` holds
    # what every reading gave), `other_status` (a 2xx other than 200) or `redirected` (a redirect, which the probe does not
    # follow). Left out of `to_dict` when None, so a probe of a server that answered whole serialises as before.
    tools_partial: str | None = None
    list_result_meta: dict | None = None
    capabilities: dict = field(default_factory=dict)
    probed_at: str | None = None
    # 1.13.0 (Phase 3 batch 1 spec 8.2, 11.2): what the prober read besides `tools/list`. `instructions` is the server's own text
    # from `server/discover` or `initialize`; each list is one page, at most 200 entries, and its `*_complete` flag is true only
    # when the answer was a list with no `nextCursor` and nothing was dropped. `lists_read` names the lists that were answered
    # with a list (`prompts`, `resources`, `resource_templates`): an empty tuple in a list field alone cannot say "not read".
    # `to_dict` leaves out every field at its default, so a server that declares neither capability and sends no `instructions`
    # serialises as on 1.12.0 (the instructions are read whatever the capabilities, spec 8.1).
    instructions: str | None = None
    instructions_truncated: bool = False
    # 1.40.0: the other texts the server gave as its instructions, when its two answers differ or one can be read in more than one
    # way; judged as `instructions` is. Left out of `to_dict` when empty.
    other_instructions: tuple[str, ...] = ()
    prompts: tuple[PromptInfo, ...] = ()
    prompts_complete: bool = False
    resources: tuple[ResourceInfo, ...] = ()
    resources_complete: bool = False
    resource_templates: tuple[ResourceTemplateInfo, ...] = ()
    resource_templates_complete: bool = False
    lists_read: tuple[str, ...] = ()
    # 1.15.0: the lists (`tools`, `prompts`, `resources`, `resource_templates`) in which the prober cut a text at its cap or
    # dropped an input schema over MAX_SCHEMA_BYTES. Their `*_complete` flags keep their 1.9.0 and 1.13.0 meaning (entries,
    # not texts), so no rule changes; `spellwarden_scan.toolhash` treats such a list as read in part, because a change past
    # a cut is invisible to its hash. Left out of `to_dict` when empty.
    lists_cut: tuple[str, ...] = ()
    # 1.40.0: the lists not read whole only because the form of an answer leaves a choice (it can be read in more than one way, or
    # its stream did not end): the entries are all of every reading. `spellwarden_scan.toolhash` compares such a list as 1.39.0
    # compared the reading it took, so its form never takes a list out of the comparison. Left out of `to_dict` when empty.
    lists_doubtful: tuple[str, ...] = ()
    # 1.40.0: the keys (`tool:search`, as `spellwarden_scan.toolhash` writes them) of the entries that are not the same in every
    # reading of one answer. The lists above hold the entries of all readings, so without this an entry one reading leaves out
    # would look unchanged. At most 400 of a list; left out of `to_dict` when empty.
    entries_unsettled: tuple[str, ...] = ()
    # 1.40.0: `tools:<SHA-256>`, for each list of `lists_doubtful` whose readings differ, or of which an entry or a page was not
    # read: a digest of the difference. `toolhash.listing_of` adds it to the list as one entry, so the list never equals another.
    lists_apart: tuple[str, ...] = ()
    # 1.40.0: why `capabilities` and the instructions may not be all a client is given: the answer to `server/discover` or to
    # `initialize` was not read whole, with the values of `tools_partial`. None otherwise, and then left out of `to_dict`.
    capabilities_unread: str | None = None
    # Since 1.46.0: the names of the tools whose input schema the prober did not keep, in the order of the list, one entry for
    # each tool: `schemas_dropped` when it is larger than MAX_SCHEMA_BYTES, `schemas_unreadable` when it is no JSON object or
    # cannot be written as JSON. No rule judged such a schema; the tool's description is judged. Each is left out of `to_dict`
    # when empty.
    schemas_dropped: tuple[str, ...] = ()
    schemas_unreadable: tuple[str, ...] = ()
    # 1.37.0 (P6-7): what an entry of a list, or the server's instructions, held that no field above keeps, as
    # `mcp_entries.unread_members` names it (`tools.title`). Read by the model-assisted analyzer, which says what its model did
    # not see; never serialised and never compared, so every stored probe stays as it was.
    members_not_read: tuple[str, ...] = field(default=(), compare=False, repr=False)

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        del data["members_not_read"]
        for name, empty in _LISTING_DEFAULTS.items():
            if data[name] == empty:
                del data[name]
        return data


# The 1.13.0 fields of `ProbeResult` and the value at which `to_dict` leaves each one out (as JSON, so a tuple is `[]`).
_LISTING_DEFAULTS: dict[str, Any] = {
    "instructions": None, "instructions_truncated": False, "other_instructions": [], "prompts": [], "prompts_complete": False,
    "resources": [],
    "resources_complete": False, "resource_templates": [], "resource_templates_complete": False, "lists_read": [],
    "lists_cut": [], "lists_doubtful": [], "entries_unsettled": [], "lists_apart": [], "tools_partial": None,
    "capabilities_unread": None, "schemas_dropped": [], "schemas_unreadable": [],
}


@dataclass(frozen=True, slots=True)
class ChecklistItem(_Model):
    order: int
    key: str
    text: str


@dataclass(frozen=True, slots=True)
class NotJudged(_Model):
    """What `evaluate_probe` had not judged when its deadline passed. `rules` are the ids of the rules that did not run to their
    end, sorted and never empty. The counts are the texts SW-MCP-011 had not read to the end, by the list they came in; they are 0
    when that rule had finished. Nothing in it is text the server wrote."""
    rules: tuple[str, ...]
    tools: int = 0
    prompts: int = 0
    resources: int = 0
    resource_templates: int = 0
    instructions: int = 0


@dataclass(frozen=True, slots=True)
class McpScanResult(_Model):
    findings: tuple[Finding, ...]
    truncated: int
    spec_version: str | None
    transport: str
    auth_mode: str
    deprecated_features: tuple[str, ...]
    migration_status: str
    checklist: tuple[ChecklistItem, ...]
    rules_version: str
    scanner_version: str
    # What the checklist generator reads (computed by `evaluate_probe`; defaults keep older dicts loadable).
    list_meta_missing: bool = False
    long_running_tools: tuple[str, ...] = ()
    tasks_supported: bool = False
    issuer_problem: bool = False
    org_rules_incomplete: tuple[str, ...] = ()  # as on `SkillScanResult`
    not_judged: NotJudged | None = None  # None: every rule ran to its end, and `to_dict` leaves the member out

    def to_dict(self) -> dict:
        data = _without_empty_incomplete(_Model.to_dict(self))
        if self.not_judged is None:
            del data["not_judged"]
        return data


@dataclass(frozen=True, slots=True)
class CurationInputs(_Model):
    """`open_findings` and `accepted_findings` hold `Finding`s or severity strings (spec 5.2);
    `curation.severities_of` normalises either."""
    open_findings: tuple[Finding | str, ...]
    accepted_findings: tuple[Finding | str, ...]
    metadata_present: int
    eval_component: float = 0.5
    sha256_matches: bool = True
    quarantined: bool = False


@dataclass(frozen=True, slots=True)
class McpServerEntry(_Model):
    """One server of an MCP client configuration (spec 5.2). `transport` is `stdio`, `http`, `sse` or `unknown`
    (neither `command` nor `url`: listed and locked, judged by no rule; plan decision P4). `args`, `env` and
    `headers` keep string values only; `raw_sha256` hashes the entry's canonical JSON."""
    name: str
    line: int
    transport: str
    url: str | None
    command: str | None
    args: tuple[str, ...]
    env: dict
    headers: dict
    raw_sha256: str
    # 1.8.0: the server object's approval and access keys, read in-process by rules and never serialised. Flat,
    # `{key: {"value": <JSON scalar or short list>, "line": n}}` with the keys `autoApprove`, `alwaysAllow`, `trust`,
    # `default_tools_approval_mode`, `disabled`, `enabled`, `read_only`, `readOnly` and `tools.<tool>.approval_mode`.
    # `to_dict` leaves it out for every server, so an existing input's output stays byte-identical (a `disabled` flag
    # alone would otherwise change it); it is not part of `raw_sha256`.
    options: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        data.pop("options", None)
        return data


@dataclass(frozen=True, slots=True)
class HookCommand(_Model):
    """One `{"type": "command", "command": ...}` hook; `index` is its position in the document's flattened hook
    list and serves ordering only (its identity is event, matcher and command; spec 5.3). `args` (1.37.0) are the arguments a
    client gives the command without a shell (Claude Code's exec form), and `args_not_read` the ones that are no string; both
    are serialised only as far as there are any, so a hook without `args` keeps its stored form."""
    event: str
    matcher: str | None
    index: int
    command: str
    line: int
    args: tuple[str, ...] = ()
    args_not_read: int = field(default=0, compare=False, repr=False)

    @property
    def readings(self) -> tuple[str, ...]:
        """The shell texts a rule reads the hook as: the command as written, then, with `args`, the command followed by each
        argument quoted as a shell would need it, and the same with the command quoted too (a program path with a blank)."""
        if not self.args:
            return (self.command,)
        words = " ".join(shell_quoted(arg) for arg in self.args)
        return tuple(dict.fromkeys((self.command, f"{self.command} {words}", f"{shell_quoted(self.command)} {words}")))

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        del data["args_not_read"]
        if not data["args"]:
            del data["args"]
        return data


@dataclass(frozen=True, slots=True)
class SettingFlag(_Model):
    """A setting the rules read: for SW-CFG-008 (plan decision P5) `permissions.defaultMode`, one `permissions.allow` item,
    `enableAllProjectMcpServers` and, since 2.0.0, Codex's `approval_policy`; for SW-CFG-016 and SW-CFG-017 (2.0.0) a variable of
    `env` (`env.NAME`), a `sandbox` key or `disableAllHooks` of Claude Code, or Codex's `sandbox_mode` and
    `default_permissions`."""
    key: str
    value: str | bool
    line: int


@dataclass(frozen=True, slots=True)
class PluginSource(_Model):
    """A marketplace plugin's source (spec 5.6). `kind` is `local`, `github`, `url`, `git-subdir` (1.29.0: `url`, `ref` and `sha`
    read, `canonical` the `other:` string of 1.28.0) or `other`; `canonical` is its one deterministic string; `error` is
    `unsafe_path` for a local source that leaves the marketplace root."""
    kind: str
    local_path: str | None
    repo: str | None
    url: str | None
    ref: str | None
    sha: str | None
    canonical: str
    error: str | None = None


@dataclass(frozen=True, slots=True)
class MarketplacePlugin(_Model):
    name: str
    line: int
    source: PluginSource
    # O3 spec 5.1: sha256 of the canonical JSON of the entry as parsed; the binding of an SW-REG-003 acceptance (P48).
    # Not a lock input. Defaults to "" so a dict written by 1.1.x still loads through `from_dict` (minor release).
    raw_sha256: str = ""


@dataclass(frozen=True, slots=True)
class MarketplaceDecl(_Model):
    """One `extraKnownMarketplaces` entry of a Claude Code settings file (O3 spec 5.1): the marketplace's name, its
    source and the hash of the entry as parsed."""
    name: str
    source: PluginSource
    line: int
    raw_sha256: str


@dataclass(frozen=True, slots=True)
class EnabledPlugin(_Model):
    """One `enabledPlugins` entry, `"<plugin>@<marketplace>": bool` (O3 spec 5.1)."""
    plugin: str
    marketplace: str
    enabled: bool
    line: int


@dataclass(frozen=True, slots=True)
class ConfigDocument(_Model):
    """One parsed agent-configuration file (spec 5.2). `kind` is `mcp`, `hooks`, `settings`, `marketplace` or
    `plugin`; `error` is None or one of `agentconfig.DOCUMENT_ERRORS`, and only `truncated` keeps entries.
    `sha256` hashes the canonical JSON of the whole document when it parsed, else its raw bytes."""
    path: str
    kind: str
    error: str | None
    servers: tuple[McpServerEntry, ...]
    hooks: tuple[HookCommand, ...]
    settings: tuple[SettingFlag, ...]
    plugins: tuple[MarketplacePlugin, ...]
    references: tuple[str, ...]
    truncated: bool
    sha256: str
    # O3 spec 5.1: settings documents only; written by `to_dict` only when non-empty, so every 1.0.0 output stays
    # byte-identical.
    marketplaces: tuple[MarketplaceDecl, ...] = ()
    enabled_plugins: tuple[EnabledPlugin, ...] = ()
    # 1.37.0 (P6-7): how many hooks of the document are no shell command, so not in `hooks` (a `prompt` hook, say). Read by the
    # model-assisted analyzer, which says so; never serialised and never compared, as `sha256` covers those hooks already.
    hooks_not_read: int = field(default=0, compare=False, repr=False)

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        del data["hooks_not_read"]
        for name in ("marketplaces", "enabled_plugins"):
            if not data.get(name):
                data.pop(name, None)
        return data


@dataclass(frozen=True, slots=True)
class ConfigScanResult(_Model):
    """`scan_agent_config`'s result (spec 5.5); `documents` are the judged documents' paths, sorted (plan P6)."""
    findings: tuple[Finding, ...]
    truncated: int
    documents: tuple[str, ...]
    rules_version: str
    scanner_version: str


@dataclass(frozen=True, slots=True)
class PinnedArchive(_Model):
    """2.0.0: the hashes a lock file holds for the archives of one package and version, each `<algorithm>-<lower case hex>`.
    `public` is false when the file names a registry other than the public one, None when it names none: a package of
    another registry is not asked for at the public one, because the question alone would tell it the name of a private
    package. `runs_on_install` when an npm lock says so."""
    name: str
    version: str
    hashes: tuple[str, ...]
    public: bool | None = None
    runs_on_install: bool = False


@dataclass(frozen=True, slots=True)
class ManifestRead(_Model):
    """`read_manifest`'s answer for one file (engine 1.31.0 spec 5.3): the dependencies it names (an unpinned requirement with
    `version` None), the count of unpinned entries among them, the count of entries that name no registry version (a path, a
    VCS source, a link: not looked up), `error` (`not_json`, `not_toml`, `not_yaml`, `not_utf8`, `too_deep`,
    `unknown_format_version`, `too_many_entries` or `reader_failed`; when set, `dependencies` is empty) and `includes`, the
    files a requirements file names with `-r` or `--requirement`, as written, for the caller to resolve and read.
    `not_read` (1.31.0 review r0:F2): the tables of a `pyproject.toml` that name dependencies the reader does not read,
    `[tool.poetry.dependencies]` (beyond `python`), `[tool.poetry.dev-dependencies]`, `[tool.poetry.group.<name>.dependencies]`
    and `[tool.pdm.dev-dependencies]`, non-empty ones only, in that order: their packages are not looked up, so the caller
    counts the file as a source not read. Since review osv M3 it also names, in words, any other part of a file the reader
    does not read: an option line of a requirements file that pip would refuse (`line 3, an option line ...`)."""
    dependencies: tuple[Dependency, ...]
    unpinned: int
    not_registry: int
    error: str | None
    includes: tuple[str, ...] = ()
    not_read: tuple[str, ...] = ()
    # review osv M5: every package name the file holds an entry for, as written, looked up or not (a lock file's workspace
    # members, links and git sources too; a pyproject.toml's Poetry and `[tool.uv].dev-dependencies` names): the command
    # compares the direct requirements of a manifest with the names of the lock beside it
    names: tuple[str, ...] = ()
    # 2.0.0: what the file pins of the archives themselves, for `--inspect-packages`
    archives: tuple[PinnedArchive, ...] = field(default=(), compare=False)


@dataclass(frozen=True, slots=True)
class DependencyScanResult(_Model):
    """`evaluate_dependencies`'s result (engine 1.31.0 spec 5.9): the SW-DEP findings it kept and the count the cap left out.
    `unread` (review osv m7): the ids of the records that could not be evaluated for a dependency (a range event whose version
    does not parse) and did not match it otherwise, sorted: the lookup is then not complete."""
    findings: tuple[Finding, ...]
    truncated: int
    rules_version: str
    scanner_version: str
    unread: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CardOrigin(_Model):
    """Where an agent card came from (O4 spec 5.2). `source` is `repository` or `remote`; `path_form` is `well_known`
    (`.../.well-known/agent-card.json`), `legacy_path` (`.../.well-known/agent.json`), `named` (another file named
    `agent-card.json`), `listed` (`a2a.cards`) or, for a remote card, `direct` (a card URL). `requested_url` and `final_url`
    are for a remote card only, without userinfo, query and fragment."""
    source: str
    path_form: str
    requested_url: str | None = None
    final_url: str | None = None
    cross_origin_redirect: bool = False


@dataclass(frozen=True, slots=True)
class SignatureOutcome(_Model):
    """What the command found out about one entry of a card's `signatures` (O4 spec 5.2). `key_source` is `keys_file` or
    `jku`; `outcome` is `verified`, `bad_signature`, `untrusted_key`, `no_key`, `key_unavailable`, `malformed`,
    `refused_alg`, `unverifiable_alg`, `embedded_key_only` or `unsigned_legacy`; `payload_form` is the form that verified
    (`as_served`, `spec`, `sdk`); `unsigned_members` are the pointers of non-empty members that form left out.
    `key_thumbprint` (1.47.0) is the RFC 7638 thumbprint of the key that verified; it stays out of the JSON form."""
    index: int
    alg: str | None
    kid: str | None
    jku: str | None
    key_source: str | None
    outcome: str
    payload_form: str | None = None
    unsigned_members: tuple[str, ...] = ()
    detail: str | None = None
    key_thumbprint: str | None = None  # set for a verified outcome only

    def to_dict(self) -> dict:
        data = _Model.to_dict(self)
        del data["key_thumbprint"]
        return data


@dataclass(frozen=True, slots=True)
class A2aScanResult(_Model):
    """`evaluate_agent_card`'s result (O4 spec 5.2). `migration_status` is `ready`, `to_migrate` or `invalid`;
    `signature_status` is `unsigned`, `verified`, `invalid`, `refused` or `unverified`; `truncated` counts the findings
    the caps left out; `document_truncated` says a collection cap of `a2a.CAPS` cut what was read."""
    findings: tuple[Finding, ...]
    truncated: int
    card_format: str
    protocol_versions: tuple[str, ...]
    migration_status: str
    signature_status: str
    signatures: tuple[SignatureOutcome, ...]
    checklist: tuple[ChecklistItem, ...]
    document_truncated: bool = False


# (class, field) -> ("one" | "many", nested class)
_NESTED: dict[tuple[str, str], tuple[str, type]] = {
    ("Finding", "location"): ("one", Location),
    ("Finding", "fix_lines"): ("one", FixLines),
    ("Finding", "advisory"): ("one", Advisory),
    ("Finding", "reviewed"): ("one", Reviewed),
    ("ManifestRead", "dependencies"): ("many", Dependency),
    ("DependencyScanResult", "findings"): ("many", Finding),
    ("SkillScanResult", "findings"): ("many", Finding),
    ("SkillScanResult", "metadata"): ("one", Metadata),
    ("SkillScanResult", "lint"): ("many", LintNote),
    ("SkillScanResult", "notices"): ("many", ScanNotice),
    ("SkillScanResult", "capabilities"): ("one", SkillCapabilities),
    ("SkillCapabilities", "items"): ("many", SkillCapability),
    ("SkillCapabilities", "unresolved"): ("many", SkillUnresolved),
    ("SkillCapabilities", "unread"): ("many", SkillUnread),
    ("ProbeResult", "auth_server_metadata"): ("one", AuthServerMetadata),
    ("ProbeResult", "tools"): ("many", ToolInfo),
    ("ProbeResult", "prompts"): ("many", PromptInfo),
    ("ProbeResult", "resources"): ("many", ResourceInfo),
    ("ProbeResult", "resource_templates"): ("many", ResourceTemplateInfo),
    ("PromptInfo", "arguments"): ("many", PromptArgument),
    ("McpScanResult", "findings"): ("many", Finding),
    ("McpScanResult", "checklist"): ("many", ChecklistItem),
    ("McpScanResult", "not_judged"): ("one", NotJudged),
    ("CurationInputs", "open_findings"): ("many", Finding),
    ("CurationInputs", "accepted_findings"): ("many", Finding),
    ("MarketplacePlugin", "source"): ("one", PluginSource),
    ("MarketplaceDecl", "source"): ("one", PluginSource),
    ("ConfigDocument", "marketplaces"): ("many", MarketplaceDecl),
    ("ConfigDocument", "enabled_plugins"): ("many", EnabledPlugin),
    ("ConfigDocument", "servers"): ("many", McpServerEntry),
    ("ConfigDocument", "hooks"): ("many", HookCommand),
    ("ConfigDocument", "settings"): ("many", SettingFlag),
    ("ConfigDocument", "plugins"): ("many", MarketplacePlugin),
    ("ConfigScanResult", "findings"): ("many", Finding),
    ("A2aScanResult", "findings"): ("many", Finding),
    ("A2aScanResult", "signatures"): ("many", SignatureOutcome),
    ("A2aScanResult", "checklist"): ("many", ChecklistItem),
}
_TUPLE_FIELDS = frozenset({"problems", "grant_types_supported", "deprecated_features", "long_running_tools", "args",
                           "references", "documents", "org_rules_incomplete", "protocol_versions",
                           "unsigned_members", "lists_read", "lists_cut", "lists_doubtful", "entries_unsettled", "lists_apart",
                           "other_instructions", "schemas_dropped", "schemas_unreadable", "aliases",
                           "includes", "not_read", "rules",
                           "names", "unread", "notes", "not_clean_utf8"})  # review osv M5, m7
