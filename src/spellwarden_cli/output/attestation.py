"""The output format `attestation` (1.43.0): the in-toto statement of a scan, the bytes a CI job signs. A pure function of a
`Report` and of what `run.scan` kept on it for this format (`Report.attestation`: the identities of the run's items and the
findings as they were before `presets.apply`). The one output that holds a time of day, because a signed statement says when.

What a statement holds: per identified item, counts and rule ids, never evidence, a finding's path, its line or its fingerprint.
Findings that belong to no item are only counted (`outside_items`). An item is `incomplete` when an error of the run names a path
inside it. The bytes are the RFC 8785 form of the statement, with no line end, because that is the payload a signature covers.

1.45.0: three more formats hold the parts of that statement a CI signer asks for by themselves: the predicate, the predicate type
and the subjects. `text_of` makes all four from one `Built`, so the files of one run always agree. Nothing here signs anything."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from spellwarden_scan import attestation as att
from spellwarden_scan.attestation import ItemFacts, ScanFacts, no_counts
from spellwarden_scan.jcs import jcs_canonicalize

from spellwarden_cli.identities import AttestationInput, Identified, Identities, clean
from spellwarden_cli.output.agents import AGENT_NOT_ADMITTED
from spellwarden_cli.report import Notice, Report, ReportFinding

# every format that is a statement or a part of one: the list a caller asks, so that all four are treated alike
STATEMENT_FORMATS = ("attestation", "attestation-predicate", "attestation-type", "attestation-subjects")
ORGANISATION_RULE = "organisation-policy"  # every SW-ORG and SW-REG finding of a statement that may be public
ORGANISATION_PREFIXES = ("SW-ORG-", "SW-REG-")
# 1.47.0: the rules that refuse the call of an agent: the private registry's, and the delegation policy's
CALL_REFUSED_RULES = frozenset({AGENT_NOT_ADMITTED, "SW-A2A-020"})
PATH_MAX = 200
# the notices that are a remote party's limit, and the ones that are a cap of the scanner's own output; every other notice that
# names a path inside an item is a part of the item the scan says it did not judge (`content`)
REMOTE_NOTICES = frozenset({"probe_list_incomplete", "probe_not_judged", "probe_skipped", "probe_fork_disabled",
                            "a2a_fetch_failed", "a2a_card_not_checked", "a2a_keys_unavailable", "osv_lookup_incomplete",
                            "osv_record_unread", "reference_not_judged", "references_fork_disabled",
                            "package_not_inspected", "package_hash_mismatch", "packages_fork_disabled",
                            "osv_not_looked_up", "osv_fork_disabled", "advisories_not_looked_up"})
OUTPUT_NOTICES = frozenset({"findings_truncated"})
# the words of the limit that stopped an item from being read in full, by the error's code
LIMIT_WORDS = {
    "package_too_large": "the package is larger than the scanner reads",
    "time_limit": "the scan's time limit passed before the item was read",
    "unreadable": "a file of the item could not be read",
    "unsafe_path": "a path of the item leaves the scan root",
    "case_collision": "two files of the item differ only in letter case",
    "a2a_cards_limit": "more agent cards than the scanner reads",
    "instructions_limit": "more instruction files than the scanner reads",
    "nested_repository_unread": "a git submodule or a repository of its own inside the item was not read",
}
UNREAD = "the item was not read in full"
REMOTE_ERRORS = ("probe", "a2a_fetch", "osv", "advisories")
RUN_ERRORS = ("connected", "policy", "org_rules", "registry", "crash", "settings", "baseline", "lock", "invalid_input")


class NoSubjects(ValueError):
    """The run found no item with a digest: a statement needs at least one subject, so there is nothing to write. `unidentified`
    is what the run found and could not name, `(kind, path, reason)`."""

    def __init__(self, unidentified: tuple[tuple[str, str, str], ...] = ()) -> None:
        super().__init__("no item of the scan has a digest")
        self.unidentified = unidentified


@dataclass(frozen=True)
class Built:
    """A statement and what a caller says about it: its bytes as text, and the numbers the notices of `notices` use."""
    statement: dict
    text: str
    items: int
    unidentified: tuple[tuple[str, str, str], ...]
    incomplete: bool


@dataclass
class _Tally:
    counts: dict[str, int]
    rules: Counter

    @classmethod
    def new(cls) -> _Tally:
        return cls(no_counts(), Counter())

    def add(self, key: tuple, severity: str) -> None:
        self.counts[severity] += 1
        self.rules[(*key, severity)] += 1


class _Item:
    def __init__(self, row: Identified) -> None:
        self.row = row
        self.open = _Tally.new()
        self.accepted = _Tally.new()
        self.reviewed = _Tally.new()
        self.errors: list[Notice] = []
        self.notices: list[tuple[str, str]] = []

    def holds(self, path: str) -> bool:
        return any(inside(path, scope) for scope in self.row.scope)


def inside(path: str, scope: str) -> bool:
    """Whether `path` is `scope` or lies below it; the scope `.` (a skill at the scan root) holds every path."""
    return scope == "." or path == scope or path.startswith(scope + "/") or path.startswith(scope + "#")


def _rule_id(rule_id: str) -> str:
    return ORGANISATION_RULE if rule_id.startswith(ORGANISATION_PREFIXES) else rule_id


def _state(row: ReportFinding) -> str:
    if not row.suppressed:
        return "open"
    return "reviewed" if row.accepted_by_review else "accepted"


def _targets(items: list[_Item], row: ReportFinding) -> list[_Item]:
    """The items a finding belongs to: the one whose report item key it carries; else those whose configuration entry sits at the
    finding's file and line (every one of them, when two entries share the line); else none. 1.47.0: a refusal of an A2A agent
    by the private registry or by a delegation policy belongs to none: it judges the agent's address and who calls it, and the
    item is the card that was read there."""
    if row.finding.rule_id in CALL_REFUSED_RULES:
        return []
    keyed = [item for item in items if row.item in item.row.keys]
    if keyed:
        return keyed
    where = (row.finding.location.path, row.finding.location.line)
    return [item for item in items if where in item.row.entries]


def outside_items(report: Report, data: AttestationInput, *,
                  trust_accepted: bool = False) -> list[tuple[ReportFinding, bool]]:
    """1.46.0: the findings of `report` that belong to no item of the statement, each with whether it counts for the exit code
    of a scan: one of a remote agent may not (`Report.exempt_items`). The open ones, and without `trust_accepted` those a baseline
    accepts: it came with the folder. What Spellwarden reviewed (`reviewed`) is accepted by the scanner itself."""
    items = [_Item(row) for row in data.identities.items]
    exempt = report.exempt_items()
    states = ("open",) if trust_accepted else ("open", "accepted")
    return [(row, row.item not in exempt) for row in data.findings if _state(row) in states and not _targets(items, row)]


def _error_class(code: str) -> str:
    if code.startswith(REMOTE_ERRORS):
        return "remote"
    return "run" if code.startswith(RUN_ERRORS) else "customer"


def _notice_class(notice: Notice) -> str:
    if notice.path.startswith("a2a-card:"):  # 1.48.0: a card of the repository is no remote party's
        return "output" if notice.code in OUTPUT_NOTICES else "content"
    return "remote" if notice.code in REMOTE_NOTICES else "output" if notice.code in OUTPUT_NOTICES else "content"


def _rows(tally: _Tally) -> list[tuple[str, str, int]]:
    return [(rule, severity, count) for (rule, severity), count in tally.rules.items()]


def facts_of(report: Report, data: AttestationInput, *, scanned_at: str) -> ScanFacts:
    """The `ScanFacts` of `report`: every identified item with its counts, the findings that belong to none, the errors and
    the notices, as the module's header says."""
    identities: Identities = data.identities
    items = [_Item(row) for row in identities.items]
    outside = {"open": no_counts(), "accepted": no_counts()}
    for row in data.findings:
        state = _state(row)
        targets = _targets(items, row)
        if not targets:
            # a reviewed line outside every item is counted as accepted: the statement never looks better than the run
            outside["open" if state == "open" else "accepted"][row.finding.fail_severity()] += 1
            continue
        severity, rule = row.finding.fail_severity(), _rule_id(row.finding.rule_id)
        for item in targets:
            if state == "reviewed":
                item.reviewed.add((row.finding.reviewed.id, rule), severity)
            else:
                (item.open if state == "open" else item.accepted).add((rule,), severity)
    run_errors: list[tuple[str, str, str]] = []
    for error in report.errors:
        owners = [item for item in items if item.holds(error.path)]
        if owners:
            for item in owners:
                item.errors.append(error)
        else:
            run_errors.append((error.code, clean(error.path)[:PATH_MAX], _error_class(error.code)))
    for notice in report.notices:
        for item in items:
            about_all = not notice.path and notice.code in REMOTE_NOTICES | OUTPUT_NOTICES
            if about_all or (notice.path and item.holds(notice.path)):
                item.notices.append((notice.code, _notice_class(notice)))
    return ScanFacts(
        scanner_version=report.scanner_version, rules_version=report.rules_version, signer="ci", scanned_at=scanned_at,
        run=data.run, settings=data.settings, exit_code=report.exit_code(), items=[_item_facts(item) for item in items],
        unidentified=identities.unidentified, outside_open=outside["open"], outside_accepted=outside["accepted"],
        errors=run_errors, notices_total=len(report.notices))


def _item_facts(item: _Item) -> ItemFacts:
    row = item.row
    incomplete = None
    if item.errors:
        first = sorted(item.errors, key=lambda error: (error.path, error.code))[0]
        incomplete = {"code": first.code, "path": clean(first.path)[:PATH_MAX], "limit": LIMIT_WORDS.get(first.code, UNREAD),
                      "class": "customer"}
    counts = (item.open.counts, item.accepted.counts, item.reviewed.counts)
    result = "incomplete" if incomplete else "findings" if any(sum(c.values()) for c in counts) else "clean"
    return ItemFacts(
        subject=row.subject, digest=row.digest, kind=row.kind, name=row.name, digest_form=row.digest_form, result=result,
        identity=row.identity, commit=row.commit, open_counts=None if incomplete else item.open.counts,
        accepted_counts=item.accepted.counts, rules=_rows(item.open),
        accepted_rules=_rows(item.accepted), reviewed_counts=item.reviewed.counts,
        reviewed=[(ident, rule, severity, count) for (ident, rule, severity), count in item.reviewed.rules.items()],
        incomplete=incomplete, notices=item.notices, tools=row.tools)


def build(report: Report, *, scanned_at: str | None = None) -> Built:
    """The statement of `report`. `scanned_at` is the time of the scan's end as `YYYY-MM-DDTHH:MM:SSZ`; without it, now. Raises
    `NoSubjects` when no item has a digest (also for a report `run.scan` did not prepare for this format, as a run that stopped
    before reading anything) and `spellwarden_scan.TooManySubjects` past 1,000 identified items."""
    data = report.attestation
    if not isinstance(data, AttestationInput) or not data.identities.items:
        raise NoSubjects(data.identities.unidentified if isinstance(data, AttestationInput) else ())
    when = scanned_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    facts = facts_of(report, data, scanned_at=when)
    statement = att.scan_statement(facts)
    text = att.statement_bytes(statement).decode("utf-8")
    return Built(statement, text, len(facts.items), tuple(facts.unidentified),
                 statement["predicateType"] == att.SCAN_INCOMPLETE_PREDICATE_TYPE)


def render(report: Report, *, scanned_at: str | None = None) -> str:
    """The statement of `report` as the text to write (no line end: the signed payload is exactly these bytes)."""
    return build(report, scanned_at=scanned_at).text


def _predicate_text(built: Built) -> str:
    """The predicate alone, in the RFC 8785 form it has inside the statement, with no line end."""
    return jcs_canonicalize(built.statement["predicate"]).decode("utf-8")


def _type_text(built: Built) -> str:
    """The predicate type the statement has, on one line: the type for incomplete scans whenever the statement carries it."""
    return built.statement["predicateType"] + "\n"


def _subjects_text(built: Built) -> str:
    """One line a subject, in the statement's order, as `sha256sum` prints them: the digest, two spaces, the name. Raises
    `ValueError` for a name with a line break, which would read as one more subject (`identities.clean` leaves none)."""
    lines = []
    for subject in built.statement["subject"]:
        if "\n" in subject["name"] or "\r" in subject["name"]:
            raise ValueError("a subject name of the attestation holds a line break")
        lines.append(f"{subject['digest']['sha256']}  {subject['name']}\n")
    return "".join(lines)


_TEXTS = {
    "attestation": lambda built: built.text,
    "attestation-predicate": _predicate_text,
    "attestation-type": _type_text,
    "attestation-subjects": _subjects_text,
}


def text_of(built: Built, fmt: str) -> str:
    """The text of one of the four `STATEMENT_FORMATS`, from a statement already built; `KeyError` for another name. A caller
    that writes more than one passes the same `built`, so the time and every count are the same in all of them."""
    return _TEXTS[fmt](built)


def render_predicate(report: Report, *, scanned_at: str | None = None) -> str:
    return text_of(build(report, scanned_at=scanned_at), "attestation-predicate")


def render_type(report: Report, *, scanned_at: str | None = None) -> str:
    return text_of(build(report, scanned_at=scanned_at), "attestation-type")


def render_subjects(report: Report, *, scanned_at: str | None = None) -> str:
    return text_of(build(report, scanned_at=scanned_at), "attestation-subjects")


# --- the words the command says about the file it wrote (stderr only; no other output changes) -----------------------------

WRITTEN = "Wrote the scan attestation to {file}: {n} items, {m} not identified."
INCOMPLETE_TYPE = ("The scan did not read everything, so the attestation uses the type for incomplete scans ({type}). A check "
                   "that only looks for a scan attestation will not accept it.")
UNIDENTIFIED = "{path} has no stable digest ({reason}), so the attestation does not cover it."
NO_SUBJECTS = "No item of this scan has a digest, so no attestation was written."
TOO_MANY = ("This scan found {n} items with a digest; one attestation covers at most 1,000. No attestation was written. Scan "
            "narrower paths, each with its own attestation.")


def written_notice(built: Built, file: str) -> tuple[str, str]:
    """Where the whole statement was written and how many items it covers."""
    return "attestation_written", WRITTEN.format(file=file, n=built.items, m=len(built.unidentified))


def notices(built: Built, file: str | None) -> list[tuple[str, str]]:
    """`(code, message)` of what to say after the statement was written: where (only for a file), that the type is the one for
    incomplete scans, and each item without a digest (at most the 200 the statement lists)."""
    said: list[tuple[str, str]] = []
    if file is not None:
        said.append(written_notice(built, file))
    if built.incomplete:
        said.append(("attestation_incomplete_type", INCOMPLETE_TYPE.format(type=att.SCAN_INCOMPLETE_PREDICATE_TYPE)))
    return said + unidentified_notices(built.unidentified)


def unidentified_notices(rows: tuple[tuple[str, str, str], ...]) -> list[tuple[str, str]]:
    """One notice for each item without a digest, at most the 200 the statement lists."""
    return [("attestation_unidentified", UNIDENTIFIED.format(path=path, reason=reason))
            for _kind, path, reason in sorted(rows)[:att.UNIDENTIFIED_MAX]]


def too_many(error: att.TooManySubjects) -> str:
    return TOO_MANY.format(n=error.count)
