"""`.spellwarden/baseline.yml` (spec 6.7): accepted findings, each with a reason, an addition date and an expiry
date. An entry suppresses its fingerprint while `added <= as_of <= expires`; an invalid entry suppresses nothing
and makes the scan exit 2. The commands `baseline add`, `review`, `prune` and `list` live here."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta

from spellwarden_scan.model import Finding, Location
from spellwarden_scan.rules.a2a import DELEGATION_RULE_IDS

from spellwarden_cli import commands, escape, paths, safe_yaml
from spellwarden_cli.report import Notice, ReportFinding

BASELINE_PATH = ".spellwarden/baseline.yml"
MALICIOUS_RULES = frozenset({"SW-SKL-004", "SW-SKL-008", "SW-SKL-032", "SW-SKL-043", "SW-SKL-044",
                             "SW-CFG-006", "SW-CFG-007", "SW-DEP-002"})
ADVISORY_PREFIX = "SW-ADV-"  # 1.37.0: content a published advisory lists, accepted for as long as a malicious indicator
MAX_SPAN_DAYS = 365
MALICIOUS_SPAN_DAYS = 30
REG_SPAN_DAYS = 90  # O3 spec 6.6: a third cap, for the registry gate's rules (SW-REG-001 to SW-REG-004)
REG_PREFIX = "SW-REG-"
# Rules whose findings only a connected run produces (the registry gate, the organisation's rules) or, 1.47.0, that need the
# CI identity (`DELEGATION_RULE_IDS`: a delegation policy may hang on which repository this is, or come from the organisation):
# an offline command cannot see them, so it cannot judge an entry that names one. `is_connected_rule` answers for both.
CONNECTED_PREFIXES = (REG_PREFIX, "SW-ORG-")
# 1.31.0 (engine 1.31.0 spec 5.12, D29): rules whose findings only a scan with a dependency lookup produces. A baseline command
# compared with a report that ran no lookup (no `--osv-db`) cannot judge such an entry: it keeps it and lists it as `lookup`.
# 1.37.0: so does an SW-ADV entry: its finding may come from the live feed, the CI job's address or a later version's advisories.
LOOKUP_PREFIXES = ("SW-DEP-", ADVISORY_PREFIX)
# 2.0.0: these commands fetch nothing, so what only the live feed or a fetched package gives is never called gone
NEVER_JUDGED = (ADVISORY_PREFIX, "SW-DEP-004")
DEFAULT_DAYS = 90
PRUNE_GRACE_DAYS = 30
REASON_MAX = 1000
REPORT_MAX = 200 * 2**20
_FINGERPRINT = re.compile(r"[0-9a-fA-F]{64}")
# The shape of a rule id, as `schemas/baseline.schema.json` states it (always used with `fullmatch`; ASCII digits only).
RULE_ID = re.compile(r"SW-(SKL|MCP|CFG|REG|A2A|DEP|ADV|ORG)-[0-9]{3}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_TOP_KEYS = frozenset({"version", "accepted"})
_ENTRY_KEYS = frozenset({"fingerprint", "rule", "path", "reason", "added", "expires"})
_TEXT_KEYS = ("fingerprint", "rule", "path", "reason")
# Characters YAML may not hold raw, or reads as a line break inside a double-quoted scalar: escaped as \u or \U.
# Listed as the characters outside YAML's printable set (C0 controls but tab and line breaks, DEL, the C1 controls, the
# surrogates, U+FFFE and U+FFFF) plus the line breaks and the byte order mark.
_YAML_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff\u2028\u2029\ufeff]")


class BaselineError(ValueError):
    """The file cannot be used at all (refused YAML, wrong shape, unknown key): exit 2, nothing suppressed."""


@dataclass(frozen=True)
class Entry:
    fingerprint: str
    rule: str
    path: str
    reason: str
    added: date
    expires: date


@dataclass(frozen=True)
class Baseline:
    entries: tuple[Entry, ...] = ()
    invalid: tuple[Notice, ...] = ()


def _date_of(value: object) -> date | None:
    """A YAML date (`2026-12-01` loads as `datetime.date`) or a `YYYY-MM-DD` string; a timestamp is not a date."""
    if isinstance(value, datetime):
        return None
    if isinstance(value, date):
        return value
    if isinstance(value, str) and _DATE.fullmatch(value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            return None
    return None


def _entry_of(raw: Mapping) -> tuple[Entry | None, str | None]:
    """The entry, or the reason it is invalid, for the checks that do not depend on the evaluation date."""
    fingerprint = raw.get("fingerprint") or ""
    if not _FINGERPRINT.fullmatch(fingerprint):
        return None, "fingerprint must be 64 hexadecimal characters"
    reason = raw.get("reason") or ""
    if not reason.strip():
        return None, "reason is missing"
    added, expires = _date_of(raw.get("added")), _date_of(raw.get("expires"))
    if added is None:
        return None, "added must be a YYYY-MM-DD date"
    if expires is None:
        return None, "expires must be a YYYY-MM-DD date"
    if added > expires:
        return None, f"added {added.isoformat()} is after expires {expires.isoformat()}"
    span = (expires - added).days
    if span > MAX_SPAN_DAYS:
        return None, f"expires is {span} days after added; the limit is {MAX_SPAN_DAYS} days"
    rule = raw.get("rule") or ""
    if rule in MALICIOUS_RULES and span > MALICIOUS_SPAN_DAYS:
        return None, f"{rule} is a malicious-indicator rule: at most {MALICIOUS_SPAN_DAYS} days between added and expires"
    if rule.startswith(ADVISORY_PREFIX) and span > MALICIOUS_SPAN_DAYS:
        return None, f"{rule} is an advisory match: at most {MALICIOUS_SPAN_DAYS} days between added and expires"
    if rule.startswith(REG_PREFIX) and span > REG_SPAN_DAYS:
        return None, f"{rule} is a registry gate rule: at most {REG_SPAN_DAYS} days between added and expires"
    return Entry(fingerprint.lower(), rule, raw.get("path") or "", reason, added, expires), None


def parse_baseline(document: object, *, name: str = BASELINE_PATH) -> Baseline:
    if not isinstance(document, dict):
        raise BaselineError(f"{name} must be a mapping with `version: 1`")
    unknown = sorted(str(key) for key in document if key not in _TOP_KEYS)
    if unknown:
        raise BaselineError(f"{name}: unknown key {unknown[0]!r}")
    version = document.get("version")
    if type(version) is not int or version != 1:
        raise BaselineError(f"{name}: version must be 1")
    accepted = document.get("accepted")
    if accepted is None:
        accepted = []
    if not isinstance(accepted, list):
        raise BaselineError(f"{name}: accepted must be a list")
    entries: list[Entry] = []
    invalid: list[Notice] = []
    for number, raw in enumerate(accepted, start=1):
        if not isinstance(raw, dict):
            raise BaselineError(f"{name}: entry {number} is not a mapping")
        unknown = sorted(str(key) for key in raw if key not in _ENTRY_KEYS)
        if unknown:
            raise BaselineError(f"{name}: entry {number} has the unknown key {unknown[0]!r}")
        for key in _TEXT_KEYS:
            if raw.get(key) is not None and not isinstance(raw[key], str):
                raise BaselineError(f"{name}: entry {number}: {key} must be text")
        if raw.get("rule") and not RULE_ID.fullmatch(raw["rule"]):
            raise BaselineError(f"{name}: entry {number}: rule must be a rule id such as SW-SKL-007")
        entry, problem = _entry_of(raw)
        if entry is None:
            invalid.append(Notice("baseline_invalid", name, f"entry {number}: {problem}"))
        else:
            entries.append(entry)
    return Baseline(tuple(entries), tuple(invalid))


def load_baseline(root: str, relative: str = BASELINE_PATH, *, required: bool = False,
                  read: Callable[[str, int], bytes] | None = None) -> Baseline:
    """`read(relative, max_bytes)`, when given, supplies the bytes (on a pull or merge request, the base revision's
    file, `ci.revision_source`; spec 6.7, D35); else the working tree's file is read, contained."""
    try:
        relative = paths.contain("", relative)
    except paths.UnsafePath as exc:
        raise BaselineError(f"{relative}: the baseline must be a path inside the scan root") from exc
    try:
        if read is not None:
            data = read(relative, safe_yaml.BASELINE_MAX)
        else:
            data, _mode = paths.read_contained(root, relative, max_bytes=safe_yaml.BASELINE_MAX)
    except FileNotFoundError:
        if required:
            raise BaselineError(f"{relative} does not exist") from None
        return Baseline()
    except paths.TooLarge as exc:
        raise BaselineError(f"{relative} is larger than {safe_yaml.BASELINE_MAX} bytes") from exc
    except (OSError, paths.UnsafePath) as exc:
        raise BaselineError(f"{relative} cannot be read: {exc}") from exc
    try:
        document = safe_yaml.loads(data, max_bytes=safe_yaml.BASELINE_MAX, name=relative)
    except safe_yaml.YamlRefused as exc:
        raise BaselineError(str(exc)) from exc
    except (ValueError, ArithmeticError) as exc:  # 1.47.0: a scalar the reader takes for a date or a number and cannot build
        raise BaselineError(f"{relative}: refused (not_yaml): it holds a value that looks like a date or a number and is "
                            "none") from exc
    return parse_baseline(document, name=relative)


def is_connected_rule(rule: str) -> bool:
    return rule.startswith(CONNECTED_PREFIXES) or rule in DELEGATION_RULE_IDS


def is_lookup_rule(rule: str) -> bool:
    return rule.startswith(LOOKUP_PREFIXES)


def _span(entry: Entry) -> int:
    return (entry.expires - entry.added).days


def _problem_at(entry: Entry, finding: Finding, as_of: date) -> str | None:
    """The checks that need the evaluation date or the matched finding."""
    if entry.added > as_of:
        return f"added {entry.added.isoformat()} is after the evaluation date {as_of.isoformat()}"
    if finding.malicious_indicator and _span(entry) > MALICIOUS_SPAN_DAYS:
        return (f"{finding.rule_id} is a malicious indicator: at most {MALICIOUS_SPAN_DAYS} days between added and "
                f"expires, this entry has {_span(entry)}")
    if finding.rule_id.startswith(ADVISORY_PREFIX) and _span(entry) > MALICIOUS_SPAN_DAYS:
        return (f"{finding.rule_id} is an advisory match: at most {MALICIOUS_SPAN_DAYS} days between added and expires, "
                f"this entry has {_span(entry)}")
    if finding.rule_id.startswith(REG_PREFIX) and _span(entry) > REG_SPAN_DAYS:
        return (f"{finding.rule_id} is a registry gate rule: at most {REG_SPAN_DAYS} days between added and expires, "
                f"this entry has {_span(entry)}")
    return None


def apply(baseline: Baseline, findings: Sequence[ReportFinding], *, as_of: date, name: str = BASELINE_PATH
          ) -> tuple[list[ReportFinding], list[Notice], list[Notice]]:
    """`(findings with their suppression, notices, errors)`. Idempotent: applying twice gives the same findings."""
    notices: list[Notice] = []
    errors: list[Notice] = list(baseline.invalid)
    reported: set[Entry] = set()
    by_fingerprint: dict[str, list[Entry]] = {}
    for entry in baseline.entries:
        by_fingerprint.setdefault(entry.fingerprint, []).append(entry)
    kept: list[ReportFinding] = []
    for item in findings:
        finding = item.finding
        chosen: Entry | None = None
        for entry in by_fingerprint.get(finding.fingerprint, ()):
            problem = _problem_at(entry, finding, as_of)
            if problem is not None:
                if entry not in reported:
                    reported.add(entry)
                    errors.append(Notice("baseline_invalid", name, f"{entry.fingerprint[:12]}: {problem}"))
                continue
            if as_of > entry.expires:
                notices.append(Notice("baseline_expired", finding.location.path,
                                      f"The acceptance of {finding.rule_id} ({entry.fingerprint[:12]}) expired on "
                                      f"{entry.expires.isoformat()}; the finding counts again."))
                continue
            chosen = entry
            break
        if chosen is None:
            kept.append(replace(item, suppressed=False, baseline=None))
            continue
        if (chosen.rule and chosen.rule != finding.rule_id) or (chosen.path and chosen.path != finding.location.path):
            notices.append(Notice("baseline_mismatch", finding.location.path,
                                  f"The entry {chosen.fingerprint[:12]} names {chosen.rule or '-'} {chosen.path or '-'}; "
                                  f"the finding is {finding.rule_id} {finding.location.path}. It still applies."))
        kept.append(replace(item, suppressed=True, baseline={"reason": chosen.reason, "added": chosen.added.isoformat(),
                                                              "expires": chosen.expires.isoformat()}))
    for entry in baseline.entries:
        if entry not in reported and entry.added > as_of:
            errors.append(Notice("baseline_invalid", name, f"{entry.fingerprint[:12]}: added {entry.added.isoformat()} "
                                                           f"is after the evaluation date {as_of.isoformat()}"))
    return kept, notices, errors


def entry_state(entry: Entry, *, as_of: date, current: Mapping[str, Finding],
                checked_files: Collection[str] = frozenset()) -> str:
    """`invalid`, `expired`, `active`, or for an entry that matches no current finding `connected` (a rule only a connected run
    produces), `policy` (1.47.0: a rule of the delegation policy, whose findings may need the CI identity), `lookup` (1.31.0: a
    SW-DEP rule whose file was not checked in full, `checked_files` being the report's `dependency_files_checked`: no lookup ran,
    or a package of that file was not looked up, or an entry or included file of it was not read; review r1:F1 judges each entry
    on its own file, never on the whole report) or `unmatched`."""
    finding = current.get(entry.fingerprint)
    if entry.added > as_of or (finding is not None and _problem_at(entry, finding, as_of) is not None):
        return "invalid"
    if as_of > entry.expires:
        return "expired"
    if finding is None:
        if entry.rule in DELEGATION_RULE_IDS:
            return "policy"
        if is_connected_rule(entry.rule):
            return "connected"
        judged = entry.path in checked_files and not entry.rule.startswith(NEVER_JUDGED)
        return "lookup" if is_lookup_rule(entry.rule) and not judged else "unmatched"
    return "active"


def _scalar(text: str) -> str:
    """A YAML double-quoted scalar: JSON's escaping (valid YAML) plus \\u escapes for what YAML reads otherwise."""
    quoted = json.dumps(text, ensure_ascii=False)
    return _YAML_UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}" if ord(m.group()) <= 0xFFFF else f"\\U{ord(m.group()):08x}",
                            quoted)


def render_baseline(entries: Sequence[Entry]) -> bytes:
    ordered = sorted(entries, key=lambda e: (e.path, e.rule, e.fingerprint))
    if not ordered:
        return b"version: 1\naccepted: []\n"
    lines = ["version: 1", "accepted:"]
    for entry in ordered:
        lines += [f"  - fingerprint: {_scalar(entry.fingerprint)}", f"    rule: {_scalar(entry.rule)}",
                  f"    path: {_scalar(entry.path)}", f"    reason: {_scalar(entry.reason)}",
                  f"    added: {entry.added.isoformat()}", f"    expires: {entry.expires.isoformat()}"]
    return ("\n".join(lines) + "\n").encode("utf-8")


# --- commands --------------------------------------------------------------------------------------------------------

def _days(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number of days") from None
    if value < 1:
        raise argparse.ArgumentTypeError("--days must be at least 1")
    return value


# What `entry_state` says of an entry, for whoever reads the list
_STATES = ("Print every entry with its state: active (it accepts a current finding), expired (its last day is over), invalid "
           "(its dates or another field are not allowed, so it accepts nothing), connected (only a connected run gives the "
           "findings of its rule), policy (only a run with a delegation policy does), lookup (the dependencies of its file were "
           "not all looked up here), unmatched (no current finding has its fingerprint).")


def add_parser(commands_: argparse._SubParsersAction) -> None:
    parser = commands_.add_parser("baseline", help="Accept findings with a reason and an expiry date.")
    actions = parser.add_subparsers(dest="baseline_command", required=True, parser_class=type(parser))
    add = actions.add_parser("add", help="Accept findings in .spellwarden/baseline.yml.")
    add.add_argument("path", nargs="?", default=".")
    which = add.add_mutually_exclusive_group(required=True)
    which.add_argument("--fingerprint", nargs="+", metavar="FP", help="The fingerprints of the findings to accept.")
    which.add_argument("--all", action="store_true", help="Accept every current finding not yet accepted.")
    add.add_argument("--reason", required=True, help="Why the finding is acceptable; kept in the file.")
    add.add_argument("--rule", metavar="RULE", help="With one --fingerprint taken from a connected report, a report of a CI run "
                     "with a delegation policy, or a report with a dependency lookup or an advisory match: the finding's rule, "
                     "an SW-REG, SW-ORG, SW-DEP or SW-ADV rule id, or SW-A2A-020 to SW-A2A-023 (this command cannot see such a "
                     "finding by itself).")
    add.add_argument("--finding-path", metavar="PATH", dest="finding_path", default="",
                     help="With --rule: the finding's path, kept in the entry.")
    until = add.add_mutually_exclusive_group()
    until.add_argument("--expires", type=commands.iso_date, metavar="YYYY-MM-DD")
    until.add_argument("--days", type=_days, metavar="N", help="Expiry after N days (default 90; 30 for a malicious "
                       "indicator or an advisory match).")
    add.set_defaults(handler=cmd_add)
    review = actions.add_parser("review", help="Go through the findings a model called likely harmless, one by one.")
    review.add_argument("path", nargs="?", default=".")
    review.add_argument("--report", required=True, metavar="FILE", help="The JSON report of a `scan --opinions` of this folder.")
    review.set_defaults(handler=cmd_review, expires=None, days=None)
    prune = actions.add_parser("prune", help="Remove entries that match nothing or expired more than 30 days ago.")
    prune.add_argument("path", nargs="?", default=".")
    prune.set_defaults(handler=cmd_prune)
    listing = actions.add_parser("list", help="Print every entry with its state.", description=_STATES)
    listing.add_argument("path", nargs="?", default=".")
    listing.set_defaults(handler=cmd_list)
    for sub in (add, review, prune, listing):
        sub.add_argument("--as-of", type=commands.iso_date, dest="as_of", metavar="YYYY-MM-DD",
                         help="The evaluation date (default: today in UTC).")
        sub.add_argument("--follow-links", action="store_true", dest="follow_links",
                         help="Follow a linked directory in an instruction folder and an instruction file that is a link to "
                              "a link, as `scan --follow-links` does.")
        sub.add_argument("--osv-db", metavar="DIR", dest="osv_db", default=None,
                         help="Look the dependencies up in the offline OSV database in DIR, as `scan --osv-db` does, so SW-DEP "
                              "findings can be accepted and kept; no network call.")


def _prepare(args: argparse.Namespace, *, rewrite: bool) -> tuple[str, date, Baseline]:
    root = commands.scan_root(args.path)
    try:
        existing = load_baseline(root)
    except BaselineError as exc:
        raise commands.CommandError(str(exc)) from exc
    if rewrite and existing.invalid:
        raise commands.CommandError(f"{BASELINE_PATH} has invalid entries; fix them first ({existing.invalid[0].message})")
    return root, args.as_of or commands.today(), existing


def _expiry(args: argparse.Namespace, finding: Finding, as_of: date) -> date:
    malicious = finding.malicious_indicator or finding.rule_id in MALICIOUS_RULES
    gate = finding.rule_id.startswith(REG_PREFIX)
    advisory = finding.rule_id.startswith(ADVISORY_PREFIX)
    limit = MALICIOUS_SPAN_DAYS if malicious or advisory else REG_SPAN_DAYS if gate else MAX_SPAN_DAYS
    if args.expires is not None:
        expires = args.expires
    elif args.days is not None:
        expires = as_of + timedelta(days=args.days)
    else:
        expires = as_of + timedelta(days=min(DEFAULT_DAYS, limit))
    span = (expires - as_of).days
    if span < 0:
        raise commands.CommandError(f"the expiry {expires.isoformat()} is before the addition date {as_of.isoformat()}")
    if span > limit:
        kind = "a malicious indicator" if malicious else "a registry gate finding" if gate else "an advisory match" if advisory \
            else "a finding"
        raise commands.CommandError(f"{finding.rule_id} {finding.fingerprint[:12]}: {kind} can be accepted for at most "
                                    f"{limit} days; {expires.isoformat()} is {span} days after {as_of.isoformat()}")
    return expires


def _connected_finding(args: argparse.Namespace) -> Finding:
    """The finding `--rule` names for the one `--fingerprint`: it comes from a connected report, (1.31.0) from a report with
    a dependency lookup or a match with an advisory, or (1.47.0) from a CI run with a delegation policy, so this scan cannot look
    it up. Only a registry, organisation, dependency, advisory or delegation rule may be named this way."""
    if not RULE_ID.fullmatch(args.rule) or not (is_connected_rule(args.rule) or is_lookup_rule(args.rule)):
        raise commands.CommandError(f"--rule takes an SW-REG, SW-ORG, SW-DEP or SW-ADV rule id, or SW-A2A-020 to SW-A2A-023 "
                                    "(SW-REG-001, SW-ORG-012, SW-DEP-001, SW-ADV-001, SW-A2A-020); "
                                    f"{args.rule!r} is judged by the scan itself, so name it without --rule")
    if len(args.fingerprint) != 1:
        raise commands.CommandError("--rule describes one finding: give exactly one --fingerprint")
    if not _FINGERPRINT.fullmatch(args.fingerprint[0]):
        raise commands.CommandError("--fingerprint must be 64 hex characters")
    return Finding(args.rule, "high", "", Location(args.finding_path), "", args.fingerprint[0].lower())


def cmd_add(args: argparse.Namespace) -> int:
    reason = args.reason
    if not reason.strip() or len(reason) > REASON_MAX:
        return commands.fail(f"--reason must hold between 1 and {REASON_MAX} characters")
    try:
        root, as_of, existing = _prepare(args, rewrite=True)
        if (args.rule or args.finding_path) and not args.fingerprint:
            raise commands.CommandError("--rule and --finding-path go with --fingerprint")
        if args.rule is not None:
            chosen = [_connected_finding(args)]
        else:
            report = commands.current_report(root, as_of=as_of, env=os.environ, follow_links=args.follow_links,
                                             osv_db=args.osv_db)
            if any(error.code == "baseline_invalid" for error in report.errors):
                raise commands.CommandError(f"{BASELINE_PATH} has invalid entries; fix them first")
            if args.all:
                chosen = [item.finding for item in report.findings if not item.suppressed]
                # 1.32.0 (reviewed lines spec 2026-12-07 section 5.5): a review acceptance is suppressed, so it is skipped; say so
                skipped = sum(1 for item in report.findings if item.accepted_by_review)
                if skipped:
                    print(f"{skipped} reviewed line{'s' if skipped != 1 else ''} skipped; add one with --fingerprint, "
                          "or include them with SPELLWARDEN_REVIEWED=false")
            else:
                current = {item.finding.fingerprint: item.finding for item in report.findings}
                missing = [fp for fp in args.fingerprint if fp.lower() not in current]
                if missing:
                    raise commands.CommandError(f"no current finding has the fingerprint {missing[0][:12]}")
                chosen = [current[fp.lower()] for fp in dict.fromkeys(args.fingerprint)]
        entries = {entry.fingerprint: entry for entry in existing.entries}
        for finding in chosen:
            entries[finding.fingerprint] = Entry(finding.fingerprint, finding.rule_id, finding.location.path, reason, as_of,
                                                 _expiry(args, finding, as_of))
        if not chosen:
            print("Nothing to accept: every current finding is already accepted or there are none.")
            return 0
        commands.write_in_root(root, BASELINE_PATH, render_baseline(list(entries.values())))
    except (commands.CommandError, OSError) as exc:
        return commands.fail(str(exc))
    print(f"Accepted {len(chosen)} finding{'s' if len(chosen) != 1 else ''} in {BASELINE_PATH}.")
    return 0


def _called_harmless(path: str) -> dict[str, dict]:
    """The opinions "likely harmless" of a JSON report of `scan --opinions`, by the finding's fingerprint."""
    try:
        if os.path.getsize(path) > REPORT_MAX:
            raise commands.CommandError(f"{path} is larger than a report is")
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        rows = [(row["fingerprint"], row["opinion"]) for row in document["findings"] if row.get("opinion")]
        return {str(mark): {"reason": str(said["reason"]), "path": str(said["quote"]["path"]), "line": int(said["quote"]["line"]),
                            "text": str(said["quote"]["text"])} for mark, said in rows if said["opinion"] == "harmless"}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        if isinstance(exc, commands.CommandError):
            raise
        raise commands.CommandError(f"{path} is not a JSON report of `spellwarden scan`") from exc


def cmd_review(args: argparse.Namespace) -> int:
    """2.0.0: each finding a model called likely harmless, shown to a person, who accepts it or not. Never without a person: the
    answers come from a terminal."""
    try:
        if not sys.stdin.isatty():
            raise commands.CommandError("baseline review asks a person about each finding: run it at a terminal")
        called = _called_harmless(args.report)
        root, as_of, existing = _prepare(args, rewrite=True)
        report = commands.current_report(root, as_of=as_of, env=os.environ, follow_links=args.follow_links, osv_db=args.osv_db)
        if any(error.code == "baseline_invalid" for error in report.errors):
            raise commands.CommandError(f"{BASELINE_PATH} has invalid entries; fix them first")
        open_ = {row.finding.fingerprint: row.finding for row in report.findings if not row.suppressed}
        waiting = [(finding, called[mark]) for mark, finding in open_.items() if mark in called]
        gone = len(called) - len(waiting)
        print(f"{len(waiting)} findings the model called likely harmless"
              + (f"; {gone} more are accepted already or not there any more" if gone else "") + ".")
        accepted = []
        for number, (finding, said) in enumerate(waiting, start=1):
            place = finding.location
            shown = escape.terminal
            print(f"\n[{number}/{len(waiting)}] {finding.severity} {finding.rule_id} {shown(place.path)}:{place.line or '-'} "
                  f"{shown(finding.title)}\n  found: {shown(finding.evidence)}\n  model: {shown(said['reason'])}\n"
                  f"  quote: {shown(said['path'])}:{said['line']} {shown(said['text'])}")
            if finding.malicious_indicator or finding.rule_id in MALICIOUS_RULES:
                print(f"  This is a sign of malice: an entry lasts at most {MALICIOUS_SPAN_DAYS} days.")
            answer = input("  Accept it? [y/N, q to stop] ").strip().lower()
            if answer == "q":
                break
            if answer not in ("y", "yes"):
                continue
            reason = input("  Why is it acceptable? ").strip()
            if not reason or len(reason) > REASON_MAX:
                print(f"  Not accepted: the reason must hold between 1 and {REASON_MAX} characters.")
                continue
            accepted.append(Entry(finding.fingerprint, finding.rule_id, place.path, reason, as_of,
                                  _expiry(args, finding, as_of)))
        if accepted:
            entries = {entry.fingerprint: entry for entry in (*existing.entries, *accepted)}
            commands.write_in_root(root, BASELINE_PATH, render_baseline(list(entries.values())))
    except EOFError:
        return commands.fail("the answers ended; nothing was accepted")
    except (commands.CommandError, OSError) as exc:
        return commands.fail(str(exc))
    print(f"\nAccepted {len(accepted)} finding{'s' if len(accepted) != 1 else ''}"
          + (f" in {BASELINE_PATH}." if accepted else "."))
    return 0


def _judged(report, entry: Entry) -> bool:
    """Whether an SW-DEP entry that matches no finding is judged: the scan looked up every package of the file it names, with
    nothing of that file left unread (review r1:F1). One file that could not be checked elsewhere in the repository (a docker
    launch, a git dependency, a package.json without a lock) no longer keeps a stale entry for a fully checked lock."""
    return entry.path in report.dependency_files_checked and not entry.rule.startswith(NEVER_JUDGED)


def cmd_prune(args: argparse.Namespace) -> int:
    try:
        root, as_of, existing = _prepare(args, rewrite=True)
        if not existing.entries:
            print("Nothing to prune.")
            return 0
        report = commands.current_report(root, as_of=as_of, env=os.environ, follow_links=args.follow_links,
                                         osv_db=args.osv_db)
        current = {item.finding.fingerprint for item in report.findings}
        cutoff = as_of - timedelta(days=PRUNE_GRACE_DAYS)
        # A registry or organisation entry cannot match anything in an offline scan, and a delegation entry may not without the CI
        # identity (1.47.0): both stay until they have expired. So does a SW-DEP entry unless its own file was checked in full
        # (1.31.0: no --osv-db, or a lookup that left a package of that file out, or an entry or included file of it unread).
        kept = [entry for entry in existing.entries
                if (entry.fingerprint in current or is_connected_rule(entry.rule)
                    or (is_lookup_rule(entry.rule) and not _judged(report, entry)))
                and entry.expires >= cutoff]
        removed = len(existing.entries) - len(kept)
        if removed:
            commands.write_in_root(root, BASELINE_PATH, render_baseline(kept))
    except (commands.CommandError, OSError) as exc:
        return commands.fail(str(exc))
    print(f"Removed {removed} entr{'ies' if removed != 1 else 'y'} from {BASELINE_PATH}.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    try:
        root, as_of, existing = _prepare(args, rewrite=False)
        report = commands.current_report(root, as_of=as_of, env=os.environ, follow_links=args.follow_links,
                                         osv_db=args.osv_db)
    except commands.CommandError as exc:
        return commands.fail(str(exc))
    current = {item.finding.fingerprint: item.finding for item in report.findings}
    for entry in sorted(existing.entries, key=lambda e: (e.expires, e.fingerprint)):
        state = entry_state(entry, as_of=as_of, current=current, checked_files=report.dependency_files_checked)
        print(f"{state:<9} {entry.expires.isoformat()}  {entry.fingerprint[:12]}  {escape.terminal(entry.rule or '-')}  "
              f"{escape.terminal(entry.path or '-')}  {escape.terminal(entry.reason)}")
    for notice in existing.invalid:
        print(f"{'invalid':<9} {escape.terminal(notice.message)}")
    return 0
