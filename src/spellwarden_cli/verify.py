"""`spellwarden verify [PATH]` (1.43.0): checks that what a directory holds is what signed attestations describe. It discovers the
directory as `scan` does, reads the statement files, checks their signatures with the trusted keys, matches each item to a
statement by digest and says per item whether it is verified. It never reads less than a scan would, and nothing it reads
from the network can add trust. Exit 0 when every covered item is verified, 1 when one failed or the scan finds something at
`--fail-on` or worse outside them, 2 when something could not be read or is not valid, 3 when an item has no statement, changed,
is too old, was admitted for a time that ended or lies where no statement of the repository reaches."""
from __future__ import annotations

import argparse
import dataclasses
import os
import sys
from datetime import UTC, datetime, time

from spellwarden_scan import attestation as att
from spellwarden_scan.sigbundle import BUNDLE_MAX_BYTES

from spellwarden_cli import (
    ci, commands, discover, files, folder_files, keylist, run, verify_judge, verify_output, verify_statements,
)
from spellwarden_cli.attestation_files import INSIDE
from spellwarden_cli.attestation_files import lies_inside as _inside
from spellwarden_cli.identities import AttestationInput, Identified
from spellwarden_cli.settings import Connected
from spellwarden_cli.output import attestation as attestation_output
from spellwarden_cli.output import write_stdout
from spellwarden_cli.report import Report
from spellwarden_cli.verify_judge import GATES, Options, Row
from spellwarden_cli.verify_output import Result
from spellwarden_cli.verify_statements import Loaded

DEFAULT_DIRECTORY = os.path.join(".spellwarden", "attestations")
FORMATS = ("text", "json")
UNREADABLE = "The attestation file {file} could not be read: {reason}."
INVALID_FILE = "{file} is not a valid attestation: {reason}."
NO_CHECK = ("Checking attestation signatures needs the Python package `cryptography`, which could not be imported on this Python "
            "({version}): {reason}. Install a `cryptography` build for this Python.")
NO_ITEMS = ("No skill, server, plugin or agent card was found in {path}, so nothing was verified. Check the path, or remove "
            "the check if the folder holds no agent content on purpose.")
NESTED_UNREAD = "nested_repository_unread"
KEYS_UNREADABLE = "The key list {file} could not be read: {reason}."


class _Format(argparse.Action):
    def __call__(self, parser, namespace, values, _option_string=None):
        if values not in FORMATS:
            parser.error(f"--format: {values!r} is not one of {', '.join(FORMATS)}")
        outputs = list(getattr(namespace, "outputs", None) or [])
        outputs.append([values, None])
        namespace.outputs = outputs


class _Output(argparse.Action):
    def __call__(self, parser, namespace, values, _option_string=None):
        outputs = list(getattr(namespace, "outputs", None) or [])
        if not outputs or outputs[-1][1] is not None:
            parser.error("--output must follow the --format it writes")
        outputs[-1][1] = values
        namespace.outputs = outputs


def add_parser(subcommands) -> None:
    parser = subcommands.add_parser("verify", help="check that a directory holds what signed attestations describe")
    parser.add_argument("path", nargs="?", default=".", help="the directory to check (default: the current directory)")
    parser.add_argument("--attestations", action="append", metavar="DIR|FILE",
                        help=f"a directory of *.sigstore.json files or one file; repeatable (default: {DEFAULT_DIRECTORY})")
    parser.add_argument("--trusted-statement", action="append", default=[], metavar="FILE",
                        help="the output of gh attestation verify --format json, or the Sigstore bundle cosign verified; "
                             "repeatable. Only statements made in CI are accepted this way")
    parser.add_argument("--require", choices=("scan", "admission", "both"), default="scan",
                        help="which kind of attestation every item needs (default: scan)")
    parser.add_argument("--org", metavar="SLUG", help="with --require admission or both: the organisation whose registry admits")
    parser.add_argument("--gate", default="", metavar="LIST",
                        help="stdio, plugins or both, comma separated: also require an admission for pinned commands, "
                             "plugins and marketplaces")
    parser.add_argument("--signer", choices=("spellwarden", "ci", "any"), default="any",
                        help="who must have signed (default: any)")
    parser.add_argument("--fail-on", choices=verify_judge.FAIL_LEVELS, default="high",
                        help="fail on findings at this severity or worse, in a statement or in content no statement covers, such "
                             "as instruction files and hooks (default: high)")
    parser.add_argument("--trust-accepted", action="store_true", help="do not count the findings a baseline accepts")
    parser.add_argument("--max-age", type=int, default=30, metavar="DAYS",
                        help="statements older than this are stale (default: 30)")
    parser.add_argument("--min-rules-version", metavar="V", help="statements made with older rules are stale")
    parser.add_argument("--keys", metavar="FILE", help="a key list to trust in place of the one this scanner ships")
    parser.add_argument("--online", action="store_true",
                        help="also ask Spellwarden for the published key list, the status of each statement and the advisory "
                             "feed; what it says can only take trust away. A statement Spellwarden has no record of is "
                             "not valid")
    parser.add_argument("--probe", action="store_true", help="probe remote servers and compare their tool lists")
    parser.add_argument("--as-of", metavar="YYYY-MM-DD", default=None, help="judge freshness as of this day (default: today)")
    parser.add_argument("--format", action=_Format, metavar="FMT", dest="format", help="text (default) or json; repeatable")
    parser.add_argument("--output", action=_Output, metavar="FILE", help="the file the preceding --format writes")
    parser.add_argument("--quiet", action="store_true", help="print only the requested outputs")
    parser.set_defaults(handler=cmd_verify, outputs=None)


def _usage(args: argparse.Namespace) -> str | None:
    gate = tuple(part for part in args.gate.split(",") if part)
    if any(part not in GATES for part in gate):
        return f"--gate: expected {' and/or '.join(GATES)}, comma separated"
    if args.require in ("admission", "both") and not args.org:
        return f"--require {args.require} needs --org SLUG, the organisation whose registry must have admitted the content"
    if args.max_age < 0:
        return "--max-age: a number of days, 0 or more"
    if args.min_rules_version is not None and att.rules_version_key(args.min_rules_version) is None:
        return "--min-rules-version: a version such as 2026.12.20"
    outputs = args.outputs or [["text", None]]
    if sum(1 for _fmt, path in outputs if path is None) > 1:
        return "at most one format can go to stdout; give the others an --output"
    return None


def _statement_paths(args: argparse.Namespace, root: str) -> list[str]:
    """The statement files and folders to read: `--attestations`, else `.spellwarden/attestations` of the checked directory."""
    if args.attestations:
        return list(args.attestations)
    default = os.path.join(root, DEFAULT_DIRECTORY)
    return [default] if os.path.isdir(default) else []


def _read(path: str) -> tuple[bytes | None, str | None]:
    try:
        with open(path, "rb") as handle:
            return handle.read(BUNDLE_MAX_BYTES + 1), None
    except OSError as error:
        return None, error.strerror or type(error).__name__


def _collect(args: argparse.Namespace, keys: keylist.KeyList, moment: datetime, result: Result,
             root: str, items: tuple[Identified, ...]) -> Loaded | None:
    """Reads every statement file into a `Loaded`; None when the run must end (the error is in `result`)."""
    given = _statement_paths(args, root)
    files, too_many = verify_statements.list_files(given)
    if too_many is not None:
        result.errors.append(("verify_too_many", "", too_many))
        return None
    if not files and not args.trusted_statement:
        where = given[0] if given else os.path.join(root, DEFAULT_DIRECTORY)
        result.errors.append(("verify_no_statements", "", verify_statements.NO_STATEMENTS.format(dir=where)))
        return None
    for file in [*files, *args.trusted_statement]:
        for item in items:
            if item.folder is not None and _inside(file, item.folder, root):
                result.errors.append(("attestations_inside_content", file, INSIDE.format(file=file, path=item.folder)))
                return None
    loaded = Loaded()
    for file in files:
        content, why = _read(file)
        if content is None:
            result.errors.append(("attestation_unreadable", file, UNREADABLE.format(file=file, reason=why)))
            continue
        verify_statements.read_signed(file, content, keys, loaded, moment=moment)
    for file in args.trusted_statement:
        content, why = _read(file)
        if content is None:
            result.errors.append(("attestation_unreadable", file, UNREADABLE.format(file=file, reason=why)))
        elif not verify_statements.read_trusted(file, content, loaded, moment=moment):
            result.errors.append(("trusted_statement_form", file, verify_statements.TRUSTED_FORM.format(file=file)))
    return loaded


def _advisories(data: AttestationInput) -> dict[str, str]:
    """The published advisory each item's finding of `SW-ADV-001` names, by the item's subject."""
    found: dict[str, str] = {}
    for row in data.findings:
        if row.finding.rule_id == verify_judge.ADVISORY_RULE and not row.suppressed:
            for item in data.identities.items:
                if row.item in item.keys:
                    found[item.subject] = row.finding.title.rpartition(" ")[2]
    return found


def _outside(root: str, item: Identified) -> tuple[str, ...]:
    if item.folder is None:
        return ()
    folder = os.path.join(root, item.folder)
    return verify_judge.outside_digest(folder_files.beside(folder, item.counted, item.links), item, folder)


def _judged(items, statements, problems, options: Options, advisories: dict[str, str], root: str,
            head: str | None) -> list[list[Row]]:
    """Every row judged for each item: one per kind of statement the run requires."""
    groups: list[list[Row]] = []
    for item in items:
        outside = _outside(root, item)
        judged: list[Row] = []
        kinds = ("scan", "admission") if options.require == "both" else (options.require,)
        for kind in kinds:
            if kind == "admission" and not verify_judge.covered(item, options):
                if options.require == "admission":
                    judged.append(Row(item.kind, verify_judge.path_of(item), item.name, item.digest, "not_gated"))
                continue
            row = verify_judge.judge(item, statements, problems, options, kind=kind, advisory=advisories.get(item.subject),
                                     outside=outside, head=head)
            if kind == "scan":
                verify_judge.line_endings(row, item, statements, options)
            judged.append(row)
        groups.append(judged)
    return groups


def _merged(judged: list[Row]) -> Row:
    """The row of an item: the worse of the rows its kinds were judged to, with what each said."""
    row = judged[0]
    for other in judged[1:]:
        row = verify_judge.worse(row, other)
    if len(judged) > 1:  # both kinds were judged: the row says what each said
        row.notices[:0] = [notice for other in judged if other is not row for notice in other.notices]
    return row


def _status(rows: list[Row], result: Result) -> None:
    """Asks the status route about each statement the rows were judged by, and takes trust away where it says so: a revoked
    statement makes its item `revoked`, one Spellwarden has no record of makes it `invalid`, a superseded one is noticed, and one
    that cannot be checked changes nothing.
    Its session is new: the limit of the online reads counts from here, not from before the scan, which may take longer."""
    from spellwarden_cli import attestations_live

    ids = list(dict.fromkeys(row.statement.predicate["statement_id"] for row in rows
                             if row.statement is not None and row.statement.predicate.get("statement_id")))
    answers, notices = attestations_live.statuses(ids, attestations_live.Session())
    result.notices.extend((code, "", message) for code, message in notices)
    for row in rows:
        answer = answers.get(row.statement.predicate.get("statement_id")) if row.statement is not None else None
        if answer is None or row.status in ("invalid", "incomplete"):
            continue
        if answer.status == "revoked":
            row.status, row.reason = "revoked", answer.reason or "revoked"
        elif answer.status == "not_known":
            row.status, row.reason = "invalid", "not_known"
        elif answer.status == "superseded":
            row.notices.append(verify_judge.message("attestation_superseded", path=row.path))


def run_verify(args: argparse.Namespace, env: dict[str, str]) -> Result:
    """The result of the command; usage problems are raised as `commands.CommandError`."""
    problem = _usage(args)
    if problem is not None:
        raise commands.CommandError(problem)
    root = commands.scan_root(args.path)
    as_of = commands.iso_date(args.as_of) if args.as_of else commands.today()
    now = datetime.combine(as_of, time.min, UTC) if args.as_of else datetime.now(UTC)
    gate = tuple(part for part in args.gate.split(",") if part)

    result = Result("", as_of.isoformat(), args.require, args.org, gate, args.trust_accepted, args.fail_on)
    try:
        if args.keys:
            content, why = _read(args.keys)
            if content is None:
                raise keylist.KeyListError(why or "unreadable")
            keys = keylist.load_key_list(content)
        else:
            keys = keylist.load_embedded()
    except keylist.KeyListError as error:
        result.errors.append(("verify_keys_unreadable", "", KEYS_UNREADABLE.format(file=args.keys or "embedded", reason=error)))
        return result
    if args.online:
        from spellwarden_cli import attestations_live  # here: only an online run imports it

        keys = attestations_live.merged_keys(keys, attestations_live.Session(), result.notices)
    # The directory's own `include` and `exclude` are ignored: whoever hands over the folder wrote that file, and a skill it
    # leaves out would be unread content that exits 0.
    # Connected mode is off too: verify sends nothing and fetches no policy, so `connected.required` must not stop it.
    settings = dataclasses.replace(commands.settings_for(root, env), include=(), exclude=(), connected=Connected(),
                                   probe=args.probe, preset=None,
                                   preset_source=None, preset_origin=None, osv=False, osv_db=None, advisories_live=args.online)
    report = run.scan(run.ScanOptions(root=root, settings=settings, as_of=as_of, env=dict(env), attestation=True,
                                      worktrees=False))
    result.scanner_version = report.scanner_version
    result.errors.extend((error.code, error.path, error.message) for error in report.errors
                         if error.code != NESTED_UNREAD)
    data = report.attestation
    if not isinstance(data, AttestationInput):
        _nested(report, result)
        return result
    loaded = _collect(args, keys, now, result, root, data.identities.items)
    if loaded is None:
        return result
    if loaded.unavailable is not None:
        version = ".".join(str(part) for part in sys.version_info[:3])
        result.errors.append(("signature_check_unavailable", "", NO_CHECK.format(version=version, reason=loaded.unavailable)))
        return result
    for file in loaded.keyless:
        result.notices.append(("keyless_not_checked", file, verify_statements.KEYLESS.format(file=file)))
    options = Options(args.require, args.org, gate, args.signer, args.fail_on, args.trust_accepted, args.max_age,
                      att.rules_version_key(args.min_rules_version) if args.min_rules_version else None, now, args.probe)
    head = ci.git_head_of(root, env=env)
    judged = _judged(data.identities.items, loaded.statements, loaded.problems, options, _advisories(data), root, head)
    if args.online:  # before the rows of an item are merged, so a revoked admission is seen next to a current scan
        _status([row for group in judged for row in group], result)
    result.rows = [_merged(group) for group in judged]
    for kind, path, reason in data.identities.unidentified:
        result.rows.append(Row(kind, path, "", "", "unidentified", reason))
    for kind, path in _ignored_content(root, settings, dict(env)):
        result.rows.append(Row(kind, path, "", "", "unidentified", "ignored_by_git"))
    _nested(report, result)
    named = {digest for row in result.rows for digest in ([row.digest] if row.digest else [])}
    for problem in loaded.problems:
        if not (problem.digests & named):
            result.errors.append(("attestation_invalid", problem.file, INVALID_FILE.format(
                file=problem.file, reason=verify_statements.REASON_WORDS[problem.reason])))
    if not result.rows and not result.errors:
        result.errors.append(("verify_no_items", "", NO_ITEMS.format(path=args.path or ".")))
    outside = [(row.finding.location.path, row.finding.fail_severity(), counts)
               for row, counts in attestation_output.outside_items(report, data)]
    if outside:
        text, result.outside_fails = verify_judge.outside_message(outside, args.fail_on)
        result.notices.append(("findings_outside_items", "", text))
    return result


def _nested(report: Report, result: Result) -> None:
    """1.46.0: a submodule, a nested repository or a linked worktree with agent content (or one not looked at whole) is a row
    that is not verified, like content git ignores: an agent loads it from the disk and no statement of this repository covers
    it. Which folders are linked worktrees is said by the `.git` of the folder that was handed over, so it is never trusted.
    One without agent content is a notice."""
    unread = sorted({error.path for error in report.errors if error.code == NESTED_UNREAD})
    result.rows.extend(Row("nested-repository", path, "", "", "unidentified", "nested_repository") for path in unread)
    result.notices.extend((notice.code, notice.path, f"{notice.path}: {notice.message}") for notice in report.notices
                          if notice.code == "nested_repository" and notice.path not in unread)


def _ignored_content(root: str, settings, env: dict[str, str]) -> list[tuple[str, str]]:
    """The skills, plugin folders, agent cards and configuration files that lie in a path git ignores: `(kind, path)`.

    The scan lists files the way git does, so content in an ignored folder is no item of it; an agent still loads it from
    disk. The folder is walked without git and each such piece of content becomes a row that is not verified. Ignore rules
    come from the folder that was handed over, so they are never trusted to leave content out."""
    top = files.work_tree_top(root)
    if top is None:
        return []
    ignored = [path.removeprefix("./") for path in files.ignored_paths(top, root, env)
               if not path.rstrip("/").endswith("__pycache__")]
    if not ignored:
        return []

    def hidden(path: str) -> bool:
        return any(path == entry.rstrip("/") or (entry.endswith("/") and path.startswith(entry)) for entry in ignored)

    walked = files.list_files(root, settings, git="", env=env)
    found = discover.discover(walked, listed_cards=settings.a2a.cards, agents_configured=bool(settings.a2a.agents),
                              instructions=False)
    pieces = [("skill", skill.path) for skill in found.skills]
    pieces += [("plugin-dir", plugin.path) for plugin in found.plugin_dirs]
    pieces += [("agent-card", card.path) for card in found.agent_cards]
    pieces += [("config", document.path) for document in found.documents]
    return sorted({(kind, path) for kind, path in pieces if hidden(path)})


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        result = run_verify(args, dict(os.environ))
    except commands.CommandError as error:
        return commands.fail(str(error))
    outputs = args.outputs or [["text", None]]
    for fmt, path in outputs:
        body = verify_output.render_json(result) if fmt == "json" else verify_output.text(result, quiet=args.quiet)
        if path is None:
            write_stdout(body, sys.stdout)
        else:
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(body)
    return result.exit_code()

