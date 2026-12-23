"""`spellwarden verify`, the judgement (1.43.0): which statement describes an item, and what it says about it. It reads no
file and makes no call: the items, the statements and the facts of the run come in, one `Row` per item comes out. The
statuses and their exit codes are the register of the README's "Signed attestations" section."""
from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from spellwarden_scan import attestation as att
from spellwarden_scan import reviewed

from spellwarden_cli.identities import Identified
from spellwarden_cli.verify_statements import Problem, Statement

ADVISORY_RULE = "SW-ADV-001"
FAIL_LEVELS = ("critical", "high", "medium", "low", "never")
GATES = ("stdio", "plugins")
ALWAYS = ("skill", "mcp-server")  # what `--require admission` covers without a gate option
GATED = {"stdio": "mcp-command", "plugins": "plugin"}  # `plugins` also adds marketplaces, see `covered`
MOST_NAMED = 20
NAMED_OUTSIDE = 5  # files with findings outside every item, in the notice
_CLASH = re.compile(r"@[0-9a-f]{12}\Z")  # what `identities` adds to one name of several digests
# worst first: the exit code's precedence is 2 over 1 over 3
ORDER = ("invalid", "incomplete", "failed", "revoked", "missing", "unidentified", "changed", "stale", "expired", "verified",
         "not_gated")
EXIT = {"invalid": 2, "incomplete": 2, "failed": 1, "revoked": 1, "missing": 3, "unidentified": 3, "changed": 3, "stale": 3,
        "expired": 3, "verified": 0, "not_gated": 0}

MESSAGES = {
    "attested_at_other_commit": "The attestation for {path} was made at commit {commit}; the content is the same.",
    "line_endings_differ": ("{path} matches the attestation only with LF line endings. Check out the files without changing "
                            "line endings."),
    "tools_not_compared": "The tools of {path} could not be read in full, so they were not compared with the attestation.",
    "reviewed_not_known": ("The attestation for {path} accepts {findings} on reviewed lines that this scanner does not list "
                           "({ids}). {are} counted."),
    "findings_outside_items": ("The scan also found {findings} in content no attestation covers by digest, such as instruction "
                               "files and hooks ({names}).{fails}{accepted}"),
    "files_outside_digest": "{path} holds {files} the attestation does not cover ({names}). Verify a clean copy.",
    "advisory_lists_content": ("A published Spellwarden advisory lists {path} ({id}). It counts as a critical finding, whatever "
                               "the attestation says."),
    "content_not_judged": "The attestation says the scan did not judge {parts} of {path} ({codes}).",
    # 1.46.0: what a remote party did not give at the scan, which is no error of it and still less than the whole
    "attested_remote_not_read": "The attestation says {checks} of {path} did not run to the end ({codes}).",
    "attested_tools_incomplete": "The attestation covers lists the server of {path} sent only in part ({kinds}).",
    "admitted_by_allow_entry": ("{path} is admitted by an allow entry, an exception a person added. Nothing scanned it for the "
                                "admission."),
    "attestation_superseded": ("Spellwarden has signed a newer attestation for the target of {path}. This one is still a true "
                               "record of its scan. Fetch the newer one for the latest result."),
    # 1.46.0: Spellwarden says it has no record of the statement, and that says nothing about it
    "attestation_key_not_published": ("Spellwarden has no record of the attestation for {path}. It was signed with a key from "
                                      "--keys that is not one of Spellwarden's, so its status could not be checked."),
    "attestation_record_ended": ("Spellwarden no longer keeps a record of the attestation for {path}: records are kept for 400 "
                                 "days after a scan and after the end of an admission. Its status could not be checked."),
}
STATUS_WORDS = {
    "verified": "Verified", "incomplete": "Not read in full: not a pass", "missing": "No attestation",
    "changed": "Changed since the attestation", "stale": "Attestation too old", "expired": "Admission attestation ended",
    "not_gated": "Not checked by a registry",
}


@dataclass(frozen=True)
class Options:
    """What the command line asked for, after parsing: `now` is the moment freshness and expiry are judged against (the end of
    `--as-of`'s day-start, or the clock), `rules_floor` the parsed `--min-rules-version`."""
    require: str = "scan"
    org: str | None = None
    gate: tuple[str, ...] = ()
    signer: str = "any"
    fail_on: str = "high"
    trust_accepted: bool = False
    max_age: int = 30
    rules_floor: tuple[int, ...] | None = None
    now: datetime = datetime(2026, 1, 1, tzinfo=UTC)
    probe: bool = False


@dataclass
class Row:
    """The judgement of one item. `kind` is the item's kind and `path` where it lies; `statement` is the one judged (None when
    there is none); `notices` are `(code, message)`; `reason` is the invalid reason, or a status reason of the registry."""
    kind: str
    path: str
    name: str
    digest: str
    status: str
    reason: str | None = None
    statement: Statement | None = None
    files_outside: tuple[str, ...] = ()
    notices: list[tuple[str, str]] = field(default_factory=list)
    including_accepted: bool = False
    subject: str = ""
    entry: dict | None = None  # the `items[]` entry of the statement the row was judged by


def message(code: str, **values: object) -> tuple[str, str]:
    return code, MESSAGES[code].format(**values)


def counted(number: int, what: str) -> str:
    return f"{number:,} {what}" if number == 1 else f"{number:,} {what}s"


def outside_message(findings: Sequence[tuple[str, str, bool]], fail_on: str, accepted: int = 0) -> tuple[str, bool]:
    """1.46.0: the text of the notice `findings_outside_items` for the findings outside every item, each as its file, the
    severity thresholds judge it by and whether it counts for the exit code; and whether they fail the run: they do at `fail_on`
    or worse, as in a scan. Before, they were only shown. `accepted` of them are in the folder's own baseline."""
    names = sorted({path for path, _severity, _counts in findings})
    more = f" and {len(names) - NAMED_OUTSIDE} more" if len(names) > NAMED_OUTSIDE else ""
    levels = () if fail_on == "never" else att.SEVERITIES[:att.SEVERITIES.index(fail_on) + 1]
    failing = sum(counts and severity in levels for _path, severity, counts in findings)
    if not failing:
        fails = ""
    elif len(findings) == 1:
        fails = f" It is at or above {fail_on}, so the run fails."
    else:
        fails = f" {failing:,} of them {'is' if failing == 1 else 'are'} at or above {fail_on}, so the run fails."
    who = "" if not accepted else " It is" if len(findings) == 1 else f" {accepted:,} of them {'is' if accepted == 1 else 'are'}"
    return message("findings_outside_items", findings=counted(len(findings), "finding" if accepted else "open finding"),
                   names=", ".join(names[:NAMED_OUTSIDE]) + more, fails=fails,
                   accepted=who and f"{who} accepted in the folder's own baseline, which counts only with --trust-accepted."
                   )[1], failing > 0


def path_of(item: Identified) -> str:
    """Where the item lies: the folder or file of a skill, a plugin folder or an agent card, else the report's key of the
    configuration entry that declares it (the file and the server's name), which says more than a server's address."""
    if item.kind in ("skill", "plugin-dir", "agent-card") or not item.keys:
        return item.subject.partition(":")[2]
    return item.keys[0]


def covered(item: Identified, options: Options) -> bool:
    """Whether the admission check covers `item`: skills and remote servers, pinned commands with `--gate stdio`, plugins and
    marketplaces with `--gate plugins`. Agent cards, plugin folders and uploads never."""
    if item.kind in ALWAYS:
        return True
    if item.kind == "mcp-command":
        return "stdio" in options.gate
    return item.kind in ("plugin", "marketplace") and "plugins" in options.gate


def _strip(subject: str) -> str:
    return subject.partition("@")[0]


def _names_alias(statement: Statement, item: Identified) -> bool:
    """Whether a scan statement is about an item of `item`'s kind and second name: by a subject of that name, or, as for the
    item's own name, by an entry of that name when Spellwarden signed it. Only the suffix of a clash is taken off a subject, so
    the name `deploy@team` is not `deploy`."""
    if item.alias is None:
        return False
    if any(_CLASH.sub("", subject["name"]) == f"{item.kind}:{item.alias}" for subject in statement.document["subject"]):
        return True
    return statement.signer == "spellwarden" and any(
        entry["kind"] == item.kind and entry["name"] == item.alias for entry in statement.predicate["items"])


def _entry(statement: Statement, item: Identified, digest: str | None = None) -> dict | None:
    """The statement's `items[]` entry for `item`: the one whose subject has the item's digest, preferring the one named like the
    item."""
    digest = digest or item.digest
    names = [subject["name"] for subject in statement.document["subject"] if subject["digest"]["sha256"] == digest]
    entries = [entry for entry in statement.predicate.get("items", []) if entry.get("subject") in names]
    named = [entry for entry in entries if _strip(entry["subject"]) == _strip(item.subject)]
    return (named or entries or [None])[0]


def _by_identity(statement: Statement, item: Identified) -> dict | None:
    return next((entry for entry in statement.predicate.get("items", [])
                 if entry.get("kind") == "mcp-server" and entry.get("identity") == item.identity), None)


def _newest(statements: Iterable[Statement]) -> Statement | None:
    return max(statements, key=lambda statement: (statement.when, statement.payload_sha256), default=None)


def _allowed(statement: Statement, options: Options) -> bool:
    return options.signer == "any" or statement.signer == options.signer


def _admits(statement: Statement, item: Identified, options: Options) -> bool:
    registry = statement.predicate["registry"]
    return (statement.kind == "admission" and registry["organisation"]["slug"] == options.org
            and statement.predicate["subject_kind"] == item.kind)


def _reaches(counts: Mapping[str, int], level: str) -> bool:
    return level != "never" and any(counts[severity] for severity in att.SEVERITIES[:att.SEVERITIES.index(level) + 1])


def _unknown_reviewed(entry: Mapping) -> tuple[dict[str, int], list[str]]:
    """The reviewed findings this scanner's own list does not hold for that rule, per severity, and their ids: the count of the
    entry beyond the rows it names counts as unknown too."""
    shipped = reviewed.shipped()
    listed = {(row.id, row.rule) for row in shipped.entries if row.id not in shipped.withdrawn}
    unknown = att.no_counts()
    for severity in att.SEVERITIES:
        unknown[severity] = entry["reviewed_counts"][severity]
    ids: list[str] = []
    for row in entry["reviewed"]:
        if (row["id"], row["rule_id"]) in listed:
            unknown[row["severity"]] -= row["count"]
        else:
            ids.append(row["id"])
    return unknown, sorted(set(ids))


def _scan_verdict(statement: Statement, entry: dict, row: Row, options: Options, advisory: str | None) -> None:
    """Sets `row.status` from a matched scan statement's entry: incomplete, stale, failed or verified."""
    predicate = statement.predicate
    if entry["result"] == "incomplete":
        row.status = "incomplete"
        return
    floor = options.rules_floor
    version = att.rules_version_key(predicate["scanner"]["rules_version"])
    if (options.now - statement.when > timedelta(days=options.max_age)
            or (floor is not None and (version is None or version < floor))):
        row.status = "stale"
        return
    counts = dict(entry["open_counts"])
    unknown, ids = _unknown_reviewed(entry)
    if ids or any(unknown.values()):
        row.notices.append(message("reviewed_not_known", path=row.path, findings=counted(sum(unknown.values()), "finding"),
                                   are="It is" if sum(unknown.values()) == 1 else "They are",
                                   ids=", ".join(ids) or "left out"))
    for severity in att.SEVERITIES:
        counts[severity] += unknown[severity] + (0 if options.trust_accepted else entry["accepted_counts"][severity])
    if advisory is not None:
        counts["critical"] += 1
        row.notices.append(message("advisory_lists_content", path=row.path, id=advisory))
    if _reaches(counts, options.fail_on):
        row.status = "failed"
        row.including_accepted = not _reaches(entry["open_counts"], options.fail_on) and advisory is None
        return
    row.status = "verified"


def _context(statement: Statement, entry: dict | None, row: Row, head: str | None) -> None:
    """The notices a matched statement brings: what it did not judge, what a remote party did not give, its allow entry, the
    commit it was made at."""
    if entry is not None:
        codes = sorted({notice["code"] for notice in entry.get("notices", []) if notice["class"] == "content"})
        if codes:
            row.notices.append(message("content_not_judged", parts=counted(len(codes), "part"), path=row.path,
                                       codes=", ".join(codes)))
        remote = sorted({notice["code"] for notice in entry.get("notices", []) if notice["class"] == "remote"})
        if remote:
            row.notices.append(message("attested_remote_not_read", checks=counted(len(remote), "remote check"), path=row.path,
                                       codes=", ".join(remote)))
        complete = (entry.get("tools") or {}).get("complete") or {}
        in_part = sorted(kind.replace("_", " ") for kind, whole in complete.items() if not whole)
        if in_part:
            row.notices.append(message("attested_tools_incomplete", path=row.path, kinds=", ".join(in_part)))
    if statement.kind == "admission" and statement.predicate["basis"] == "allow_entry":
        row.notices.append(message("admitted_by_allow_entry", path=row.path))
    run = statement.predicate.get("run") if statement.kind == "scan" else None
    if run and statement.outside and run.get("commit") and head and run["commit"] != head:
        row.notices.append(message("attested_at_other_commit", path=row.path, commit=run["commit"][:12]))


def judge(item: Identified, statements: Sequence[Statement], problems: Sequence[Problem], options: Options, *,
          kind: str, advisory: str | None, outside: tuple[str, ...], head: str | None) -> Row:
    """The row of `item` judged against statements of `kind` (`scan` or `admission`). `advisory` is the id of a published
    advisory that lists it, `outside` the files its folder holds beside its digest, `head` the commit the directory is at
    (None: not a git checkout)."""
    # An item that is the checked folder itself has a second name (`Identified.alias`), the one it has when the folder above is
    # given. It only fills `other`, so it can turn `missing` into `changed` and nothing else: what matches is the digest's alone.
    row = Row(item.kind, path_of(item), item.name, item.digest, "missing", subject=item.subject)
    usable = [statement for statement in statements if _allowed(statement, options)]
    if kind == "admission":
        same = [statement for statement in usable if statement.kind == "admission" and _admits(statement, item, options)]
        matches = [statement for statement in same if item.digest in statement.digests]
        other = [statement for statement in same if item.digest not in statement.digests
                 and statement.document["subject"][0]["name"] in {f"{item.kind}:{name}" for name in (item.name, item.alias)
                                                                  if name is not None}]
        entry = None
    else:
        scans = [statement for statement in usable if statement.kind == "scan"]
        matches = [statement for statement in scans if item.digest in statement.digests]
        # a remote server is the same server only when its identity is: a hosted statement of another server of the same name
        # never makes it `changed` (the rule by kind and name is for the skills whose hosted subject names carry their name)
        other = [statement for statement in scans if item.digest not in statement.digests and (
            any(_strip(subject["name"]) == _strip(item.subject) for subject in statement.document["subject"])
            or (statement.signer == "spellwarden" and any(
                entry["kind"] == item.kind and entry["name"] == item.name
                and (item.kind != "mcp-server" or entry.get("identity") == item.identity)
                for entry in statement.predicate["items"]))
            or _names_alias(statement, item))]
        by_identity = []
        if item.kind == "mcp-server" and item.identity is not None and item.tools is None:
            by_identity = [statement for statement in scans if _by_identity(statement, item) is not None]
        if not matches and by_identity and item.digest_form == "spellwarden-server-v1":
            matches = by_identity
            row.notices.append(message("tools_not_compared", path=row.path))
        entry = None
    chosen = _newest(matches)
    if chosen is None:
        named = [problem for problem in problems if item.digest in problem.digests]
        if named:
            row.status, row.reason = "invalid", named[0].reason
        elif other:
            row.status = "changed"
        return row
    row.statement = chosen
    if kind == "scan":
        entry = _entry(chosen, item) or _by_identity(chosen, item)
        if entry is None:
            row.status, row.reason = "invalid", "subject_mismatch"
            return row
        row.entry = entry
        _scan_verdict(chosen, entry, row, options, advisory)
    else:
        until = att.parse_time(chosen.predicate["valid_until"])
        if until is None or options.now >= until:
            row.status = "expired"
        elif options.now - chosen.when > timedelta(days=options.max_age):
            row.status = "stale"
        else:
            row.status = "verified"
    _context(chosen, entry, row, head)
    if outside and row.status != "incomplete":
        names = ", ".join(outside[:MOST_NAMED]) + (f" and {len(outside) - MOST_NAMED} more" if len(outside) > MOST_NAMED else "")
        row.status, row.files_outside = "changed", outside
        row.notices.append(message("files_outside_digest", path=row.path, files=counted(len(outside), "file"), names=names))
    return row


def worse(first: Row, second: Row) -> Row:
    """The row that decides the exit code when both kinds of statement were required."""
    return first if ORDER.index(first.status) <= ORDER.index(second.status) else second


def line_endings(row: Row, item: Identified, statements: Sequence[Statement], options: Options) -> None:
    """A package item no statement describes whose LF form one does: it is `changed`, not `missing`, and says why."""
    if row.status not in ("missing", "changed") or item.lf_digest is None or row.statement is not None:
        return
    if any(item.lf_digest in statement.digests and _allowed(statement, options) for statement in statements):
        row.status = "changed"
        row.notices.append(message("line_endings_differ", path=row.path))


def inside(path: str, folder: str) -> bool:
    """Whether `path` (relative, `/` separated) lies in `folder` (`.` is every path)."""
    return folder == "." or posixpath.commonpath([path, folder]) == folder


SCAN_LIMIT = 10_000  # entries looked at inside one directory that no digest counts


def _not_counted(relative: str, nested: tuple[str, ...]) -> bool:
    """Whether the path is one no digest ever counts: a `.DS_Store`, the top `.spellwarden/lock.json`, a top `__MACOSX`, or
    anything inside a skill nested in the folder."""
    return (posixpath.basename(relative) == ".DS_Store" or relative == ".spellwarden/lock.json" or relative == "__MACOSX"
            or any(inside(relative, root) for root in nested))


def _only_not_counted(directory: str, relative: str, nested: tuple[str, ...]) -> bool:
    """Whether every file under `directory` is one no digest counts (a directory that holds none is such too). 1.46.0: not when
    it holds a link to a directory, which `os.walk` does not enter, or a directory that cannot be listed."""
    seen = 0
    unread: list[OSError] = []
    for place, directories, names in os.walk(directory, onerror=unread.append):
        below = os.path.relpath(place, directory).replace(os.sep, "/")
        prefix = relative + ("" if below == "." else "/" + below)
        for name in names:
            seen += 1
            if seen > SCAN_LIMIT or not _not_counted(f"{prefix}/{name}", nested):
                return False
        directories[:] = [name for name in directories if not _not_counted(f"{prefix}/{name}", nested)]
        if any(os.path.islink(os.path.join(place, name)) for name in directories):
            return False
    return not unread


def outside_digest(listed: Sequence[str], item: Identified, folder: str) -> tuple[str, ...]:
    """What a package folder holds beside its digest, from the names `folder_files.beside` lists for the folder at `folder`: not
    what no digest counts (`_not_counted`), and not a directory that holds nothing else. The directory links the digest folds in
    are left out by `beside` itself (1.43.1)."""
    base = item.folder if item.folder not in (None, ".") else None
    nested = tuple(posixpath.relpath(path, base) if base else path for path in item.nested)
    nested = tuple(root.strip("/") for root in nested if root.strip("/"))
    kept = []
    for name in listed:
        bare = name.rstrip("/")
        if _not_counted(bare, nested) or (name.endswith("/") and _only_not_counted(os.path.join(folder, bare), bare, nested)):
            continue
        kept.append(name)
    return tuple(kept)
