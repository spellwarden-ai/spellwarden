"""The `spellwarden` command (spec 6.2): argument parsing, the `scan` and
`version` commands, output writing and exit codes. Later commands live in
their own modules and register a sub-parser below the anchor line of
`build_parser`; each sub-parser sets `handler`, which `main` calls."""
from __future__ import annotations

import argparse
import math
import os
import sys
import tempfile
import time
from datetime import UTC, date, datetime
from typing import TextIO

from spellwarden_scan import RULES_VERSION, RuleSet, TooManySubjects, __version__, advisories

import dataclasses

from spellwarden_cli import api, distant_links, escape, files, paths, run
from spellwarden_cli.output import FORMATS, attestation, markdown, write_stdout
from spellwarden_cli.presets import PRESETS
from spellwarden_cli.report import LockState, Notice, Report
from spellwarden_cli.secret import Credentials, Secret, read_credentials, take_secret
from spellwarden_cli.settings import ANALYZE_FORMS, FAIL_ON, RECOMMENDED, Flags, SettingsError, load_settings


MODEL_KEY_VARIABLE = "SPELLWARDEN_MODEL_KEY"  # 1.17.0 (spec 11.3): the analyzer's key, from the environment only
ANALYZE_MAX_BYTES_LIMIT = 10_000_000
# 1.19.0: the one notice of `scan --staged` when SPELLWARDEN_ORG or SPELLWARDEN_API_KEY is set
STAGED_CREDENTIALS_IGNORED = "--staged sends nothing to Spellwarden; SPELLWARDEN_ORG and the key are ignored."
# 1.19.0: the notice of `scan --staged` in CI when the settings say `connected.required: true`, which a scan without it obeys
STAGED_CONNECTED_REQUIRED = ("connected.required is set in .spellwarden/config.yml, but --staged sends nothing to Spellwarden, "
                             "so connected mode was not evaluated: the organisation's rules and the registry gate were not "
                             "applied. A scan without --staged applies them.")


def _iso_date(text: str) -> date:
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date of the form YYYY-MM-DD") from exc


def _positive_seconds(text: str) -> float:
    """1.24.0: the value of `--time-limit`, a positive finite number of seconds."""
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive number of seconds")
    return value


class _FormatAction(argparse.Action):
    """`--format` appends `[format, None]`; the next `--output` names that format's file (spec 6.2)."""

    def __call__(self, parser, namespace, values, _option_string=None):
        if values not in FORMATS:
            parser.error(f"--format: {values!r} is not one of {', '.join(sorted(FORMATS))}")
        outputs = list(getattr(namespace, "outputs", None) or [])
        outputs.append([values, None])
        namespace.outputs = outputs


class _OutputAction(argparse.Action):
    def __call__(self, parser, namespace, values, _option_string=None):
        outputs = list(getattr(namespace, "outputs", None) or [])
        if not outputs or outputs[-1][1] is not None:
            parser.error("--output must follow the --format it writes")
        outputs[-1][1] = values
        namespace.outputs = outputs


def _add_scan(commands) -> None:
    scan = commands.add_parser("scan", help="scan a directory for agent content and judge it")
    scan.add_argument("path", nargs="?", default=None, help="the scan root (default: the current directory)")
    scan.add_argument("--user", action="store_true",
                      help="scan the agent clients' configuration in your home directory instead of a repository")
    scan.add_argument("--inventory", action="store_true", help="with --user: list what is installed, without judging it")
    scan.add_argument("--device-label", metavar="TEXT",
                      help="with --user --upload: the name your organisation sees for this device (kept for later runs)")
    scan.add_argument("--format", action=_FormatAction, metavar="FMT", dest="format",
                      help="text (default), json, sarif, markdown, gitlab-codequality, cyclonedx, html, attestation, "
                           "attestation-predicate, attestation-type or attestation-subjects; repeatable")
    scan.add_argument("--output", action=_OutputAction, metavar="FILE", help="the file the preceding --format writes")
    scan.add_argument("--fail-on", choices=FAIL_ON, default=None,
                      help="fail at this severity or worse; recommended (the default) fails at high or worse, and in "
                      "skills and instruction files also on a finding shown at medium")
    # 1.18.0: the severities of named rules (`presets.ROWS`); no preset, or balanced, is the scanner's behaviour without presets
    scan.add_argument("--preset", choices=PRESETS, default=None,
                      help="strict, balanced or low-noise: raise or lower named rules (default: none, each rule's own)")
    scan.add_argument("--locked", action="store_true", help="fail when .spellwarden/lock.json is absent or stale")
    probe = scan.add_mutually_exclusive_group()
    probe.add_argument("--probe", dest="probe", action="store_true", default=None,
                       help="probe remote MCP servers of the configuration (off by default)")
    probe.add_argument("--no-probe", dest="probe", action="store_false")
    private = scan.add_mutually_exclusive_group()
    private.add_argument("--probe-private", dest="probe_private", action="store_true", default=None,
                         help="allow probing private addresses on a trusted run (spec 6.8)")
    private.add_argument("--no-probe-private", dest="probe_private", action="store_false")
    # 1.32.0 (reviewed lines spec 2026-12-07 section 5.5): the lines Spellwarden reviewed as harmless are accepted unless turned
    # off
    reviewed = scan.add_mutually_exclusive_group()
    reviewed.add_argument("--reviewed", dest="reviewed", action="store_true", default=None,
                          help="accept the findings of lines Spellwarden reviewed as harmless (the default)")
    reviewed.add_argument("--no-reviewed", dest="reviewed", action="store_false",
                          help="count the findings of reviewed lines like any other finding")
    can_do = scan.add_mutually_exclusive_group()
    can_do.add_argument("--capabilities", dest="capabilities", action="store_true", default=None,
                        help="add what each skill can do to the reports: the programs it starts, the hosts it reaches, the files "
                             "outside its folder, the variables, packages and tools it names (facts, never findings)")
    can_do.add_argument("--no-capabilities", dest="capabilities", action="store_false")
    installed = scan.add_mutually_exclusive_group()  # 2.3.0
    installed.add_argument("--dependency-folders", dest="dependency_folders", action="store_true", default=None,
                           help="read the dependency folders (node_modules, .venv, venv) that the listing leaves out, as "
                                "ordinary folders, and judge what is in them (off by default)")
    installed.add_argument("--no-dependency-folders", dest="dependency_folders", action="store_false")
    # 1.34.0 (engine 1.34.0 spec 5): the package sources the organisation accepts for SW-SKL-040
    scan.add_argument("--package-source", dest="package_sources", action="append", default=None, metavar="URL",
                      help="a package source your organisation accepts for SW-SKL-040, https://host or https://host/path-prefix "
                           "(repeatable; SPELLWARDEN_PACKAGE_SOURCES, comma separated, and the key package_sources do the same)")
    scan.add_argument("--model-host", dest="model_hosts", action="append", default=None, metavar="HOST",
                      help="a host your organisation sends its model traffic to, so SW-CFG-016 does not report it "
                           "(repeatable; SPELLWARDEN_MODEL_HOSTS, comma separated, and the key model_hosts do the same)")
    # 1.31.0 (engine 1.31.0 spec 5.1): known vulnerabilities and malicious packages; off unless one of these is given
    osv = scan.add_mutually_exclusive_group()
    osv.add_argument("--osv", dest="osv", action="store_true", default=None,
                     help="look the dependencies up at OSV.dev (off by default): each package name and version is sent to "
                          "OSV.dev, a Google service")
    osv.add_argument("--no-osv", dest="osv", action="store_false")
    scan.add_argument("--osv-db", metavar="DIR", default=None,
                      help="look the dependencies up in the database `spellwarden osv download DIR` wrote, with no network "
                           "call")
    scan.add_argument("--osv-cache", metavar="DIR", default=None,
                      help="with --osv: keep the records fetched in DIR and reuse them")
    # 1.37.0: content a Spellwarden advisory lists; the shipped advisories always apply
    live = scan.add_mutually_exclusive_group()
    live.add_argument("--advisories-live", dest="advisories_live", action="store_true", default=None,
                      help="also read the public advisory feed at dash.spellwarden.ai (off by default): nothing about the scan "
                           "is sent")
    live.add_argument("--no-advisories-live", dest="advisories_live", action="store_false")
    scan.add_argument("--advisories-cache", metavar="DIR", default=None,
                      help="with --advisories-live: keep the feed in DIR for six hours (default: your user cache directory)")
    scan.add_argument("--repo", metavar="URL", default=None,
                      help="with --commit: the github.com, gitlab.com or bitbucket.org repository the scanned files come from, "
                           "to match advisories by address (default: the CI job's)")
    scan.add_argument("--commit", metavar="SHA", default=None,
                      help="with --repo: the full commit the scanned files are, unchanged")
    scan.add_argument("--baseline", metavar="FILE", help="the baseline file, relative to the scan root")
    scan.add_argument("--config", metavar="FILE", help="a settings file instead of .spellwarden/config.yml")
    scan.add_argument("--as-of", type=_iso_date, metavar="YYYY-MM-DD", help="evaluation date (default: today, UTC)")
    scan.add_argument("--no-telemetry", action="store_true", help="send no usage ping")
    # Scan links back (spec 5.9): one flag, no settings key and no environment variable, so a scanned file cannot change it
    scan.add_argument("--no-invite", action="store_true",
                      help="leave the Spellwarden dashboard line and the README badge offer out of the Markdown report, the "
                           "dashboard paragraph out of the HTML report, and the report-a-false-alarm line out of the text, "
                           "Markdown and HTML reports; the rule page links stay")
    upload = scan.add_mutually_exclusive_group()
    upload.add_argument("--upload", dest="upload", action="store_true", default=None,
                        help="in connected mode, upload the results in CI (default: on); with --user, upload the "
                             "workstation inventory (default: off)")
    upload.add_argument("--no-upload", dest="upload", action="store_false")
    # 1.45.0: what Spellwarden signed about the items of this run, kept with the pipeline's files
    scan.add_argument("--save-attestations", metavar="DIR", default=None,
                      help="in connected mode, save Spellwarden's signed statements about the scanned items as files in DIR, a "
                           "directory outside every skill and plugin folder; what cannot be saved is a notice and never changes "
                           "the exit code")
    # 1.19.0: the file set, the settings, the baseline and the lock from the git index; nothing sent to Spellwarden (the hook)
    scan.add_argument("--staged", action="store_true",
                      help="scan what is staged in the git index only, never untracked files or unstaged changes; sends "
                           "nothing to Spellwarden (what the pre-commit hook runs)")
    # Engine 1.20.0 (owner decision spec:Q5): follow a linked directory in an instruction folder; off by default, and not
    # recorded in the lock, so `lock` and `baseline` take it too
    scan.add_argument("--follow-links", action="store_true",
                      help="follow a linked directory in an instruction folder and judge its files under the link's path, and "
                           "read an instruction file that is a link to a link (off by default; give lock and baseline the same "
                           "argument)")
    scan.add_argument("--follow-references", action="store_true",
                      help="fetch the text files and scripts on other hosts that a skill or an instruction file tells the agent "
                           "to follow or run, and judge them too (off by default: it makes network calls)")
    scan.add_argument("--inspect-packages", action="store_true",
                      help="fetch the npm and PyPI packages that lock files and server launches pin, compare each with its "
                           "hash and judge what its code does when it is installed or started (off by default: it makes "
                           "network calls)")
    scan.add_argument("--assume-public-registry", action="store_true",
                      help="with --inspect-packages: ask npm's and PyPI's own registry also for packages whose file names no "
                           "registry (pnpm-lock.yaml, requirements.txt, launch lines); without it they are only counted, so that "
                           "the name of a private package stays here")
    # 1.24.0 (speed and deadline spec 10.1): a limit on the engine's reading of skills and instruction files, and on the
    # judging of what a probed server sent, where reaching it is a notice and not exit 2; there is no
    # environment variable and no settings key for it, so a file in the repository cannot raise or remove it
    scan.add_argument("--time-limit", type=_positive_seconds, metavar="SECONDS", default=None,
                      help="stop reading skills and instruction files after SECONDS and end the scan incomplete (exit 2); with "
                           "--probe a server is also judged only for what is left, and one judged in part is a notice; "
                           "default: no limit")
    # 1.17.0 (Phase 4 batch B spec 11.3): the model-assisted analyzer, off by default; the key comes from
    # SPELLWARDEN_MODEL_KEY only, never a flag
    scan.add_argument("--analyze", action="store_true",
                      help="also send each skill's text files, the instruction files, the hook commands and, with "
                           "--probe, the MCP servers' descriptions to your model endpoint for an advisory review")
    scan.add_argument("--opinions", action="store_true",
                      help="also ask your model endpoint for a second opinion on each SW-SKL finding at medium or above: likely "
                           "real, likely harmless or cannot tell; a note beside the finding, which changes no result")
    scan.add_argument("--model-endpoint", metavar="URL", help="with --analyze or --opinions: your OpenAI-compatible endpoint")
    scan.add_argument("--model", metavar="NAME", help="with --analyze or --opinions: the model name the endpoint expects")
    scan.add_argument("--analyze-max-bytes", type=int, metavar="N",
                      help="with --analyze: the bound of what one skill, or one other item, may send (default 120000)")
    scan.add_argument("--analyze-form", choices=ANALYZE_FORMS, metavar="FORM",
                      help="with --analyze: the form of the review: normal, or short for a small local model (default normal)")
    scan.add_argument("--analyze-cache", metavar="DIR",
                      help="with --analyze or --opinions: keep the model's results in DIR and reuse them")
    talk = scan.add_mutually_exclusive_group()
    talk.add_argument("--quiet", action="store_true", help="print only the requested outputs and errors")
    talk.add_argument("--verbose", action="store_true", help="print network events and timings to stderr")
    scan.set_defaults(handler=cmd_scan, outputs=None)


def _add_version(commands) -> None:
    version = commands.add_parser("version", help="print the scanner and rules versions")
    version.set_defaults(handler=cmd_version)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spellwarden",
                                     description="Scan agent skills, MCP server configurations and Claude Code hooks.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND",
                                     parser_class=argparse.ArgumentParser)
    _add_scan(commands)
    _add_version(commands)
    # 1.31.0 (engine 1.31.0 spec 4.6): listed in the help only. `main` hands `guard ...` to `spellwarden_cli.guard.main` before
    # parsing (the guard reads its own words with `guardline.parse_guard_args`), and the console entry point
    # (`spellwarden_cli.entry`) does so without importing this module.
    commands.add_parser("guard", add_help=False,
                        help="start an MCP server over stdio and withhold the definitions the lock file does not approve")
    # Tasks 8, 9 and 10 add their sub-parsers below this line.
    from spellwarden_cli import ci  # imported here like the seams of run.py: ci imports main inside run_gitlab

    ci.add_parser(commands)
    from spellwarden_cli import rulescmd

    rulescmd.add_parser(commands)
    from spellwarden_cli import baseline, lockfile  # imported here: both import `run`, which main also imports

    lockfile.add_parser(commands)
    baseline.add_parser(commands)
    from spellwarden_cli import otelcmd

    otelcmd.add_parser(commands)
    from spellwarden_cli import osv_db  # 1.31.0 (engine 1.31.0 spec 5.11): `spellwarden osv download DIR`

    osv_db.add_parser(commands)
    from spellwarden_cli import pinspull  # 1.34.0 (engine 1.34.0 spec 12.2 E7): `spellwarden pins pull --org SLUG`

    pinspull.add_parser(commands)
    from spellwarden_cli import hashcmd  # 1.37.0: `spellwarden hash PATH`

    hashcmd.add_parser(commands)
    from spellwarden_cli import verify  # 1.43.0: `spellwarden verify`

    verify.add_parser(commands)
    return parser


def cmd_version(_args: argparse.Namespace) -> int:
    from spellwarden_scan import reviewed  # 1.32.0 (spec 2026-12-07 section 5.5): the list's number on a second line

    listed = reviewed.shipped()
    count = len(listed.entries)
    write_stdout(f"spellwarden {__version__} (rules {RULES_VERSION})\n"
                 f"reviewed lines list {listed.number} ({count} {'entry' if count == 1 else 'entries'})\n", sys.stdout)
    return 0


def _stderr(line: str) -> None:
    print(f"spellwarden: {line}", file=sys.stderr)


def _error_report(fail_on: str, as_of: date, code: str, path: str, message: str,
                  notices: tuple[Notice, ...] = ()) -> Report:
    """A report that holds one error (and the notices that explain where its settings came from) and nothing else:
    written in every requested format, exit 2."""
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of=as_of.isoformat(), fail_on=fail_on,
                  items=(), findings=(), probes=(), lock=LockState(), notices=notices,
                  errors=(Notice(code, path, message),), repo_prefix=None, rules=RuleSet.baseline()).sorted()


def _scan_report(args: argparse.Namespace, context, credentials: Credentials,
                 scope: str | None = "", model_key: Secret | None = None) -> tuple[Report, bool]:
    """The report and the effective telemetry setting (False when the settings were refused: no ping). On a pull or
    merge request in CI the settings file and the baseline come from the base revision (`ci.revision_source`, D35).
    Under `--staged` (1.19.0) they come from the git index, as the files do (`files.StagedIndex`); nothing is sent to
    Spellwarden, so the telemetry setting is False and no connected call is made."""
    from spellwarden_cli import ci

    as_of = args.as_of or datetime.now(UTC).date()
    fail_on = args.fail_on or RECOMMENDED
    root = os.path.abspath(args.path)
    caller = tuple(getattr(args, "notices", ()))
    if not os.path.isdir(root):
        return _error_report(fail_on, as_of, "path_not_directory", args.path, "the scan path must be a directory",
                             caller), False
    flags = Flags(fail_on=args.fail_on, probe=args.probe, probe_private=args.probe_private,
                  telemetry=False if args.no_telemetry else None, upload=args.upload, preset=getattr(args, "preset", None),
                  osv=getattr(args, "osv", None), osv_db=getattr(args, "osv_db", None),
                  reviewed=getattr(args, "reviewed", None), capabilities=getattr(args, "capabilities", None),
                  dependency_folders=getattr(args, "dependency_folders", None),
                  package_sources=tuple(args.package_sources) if getattr(args, "package_sources", None) else None,
                  model_hosts=tuple(args.model_hosts) if getattr(args, "model_hosts", None) else None,
                  advisories_live=getattr(args, "advisories_live", None), analyze_form=getattr(args, "analyze_form", None))
    log = _stderr if args.verbose else run._silent
    api_url, overridden = api.api_url(os.environ, log)  # the ignore line is api_url's own
    staged = None
    connected_source = None
    if getattr(args, "staged", False):
        try:
            staged = files.StagedIndex(root, env=os.environ, given=args.path)
        except files.StagedUnavailable as exc:  # outside a git repository, no git, or an index git cannot read: exit 2
            return _error_report(fail_on, as_of, "staged_unavailable", "", str(exc), caller), False
        except Exception as exc:  # a crash before the settings are read still writes every output (spec 6.2); no ping
            return _error_report(fail_on, as_of, "crash", "", f"internal error: {type(exc).__name__}: {exc}", caller), False
        source = ci.RevisionSource(read=staged.read, notices=caller)
    else:
        try:
            source = ci.revision_source(root, context, config=args.config is None, baseline=args.baseline is None,
                                        env=os.environ)
            # P47: under --config on a request, `connected.pack` and `connected.required` still come from the base revision.
            connected_source = (ci.revision_source(root, context, config=True, baseline=False, env=os.environ)
                                if args.config is not None else None)
        except Exception as exc:  # a crash before the settings are read still writes every output (spec 6.2); no ping
            return _error_report(fail_on, as_of, "crash", "", f"internal error: {type(exc).__name__}: {exc}", caller), False
        # The caller's notices (`main(notices=...)`) travel with the base revision's, into every report from here on.
        source = dataclasses.replace(source, notices=(*source.notices, *caller))
    try:
        settings = load_settings(root, config=args.config, flags=flags, env=os.environ, read=source.read,
                                 connected_read=connected_source.read if connected_source is not None else None,
                                 connected_credential=bool(credentials.org) or credentials.key is not None)
    except SettingsError as exc:
        if staged is not None:  # 1.19.0: the index's git process ends here, not when the object is collected
            staged.close()
        at = exc.path or args.config or ".spellwarden/config.yml"  # 1.47.0: the base revision's file, when that is at fault
        return _error_report(fail_on, as_of, "settings_invalid", at, str(exc), source.notices), False
    connected_mode = bool(credentials.org) or credentials.key is not None or settings.connected.required
    if staged is not None and settings.connected.required and context is not None and context.provider is not None:
        # 1.19.0: in CI a scan without --staged would connect for `required`; a staged scan says that it did not (a notice)
        source = dataclasses.replace(source, notices=(*source.notices,
                                                      Notice("staged_connected_required", "", STAGED_CONNECTED_REQUIRED)))
    # The base revision's notices travel in connected mode: `settings_from_base` when it set something, and
    # `base_unavailable` always (an unreadable base silently defaulting pack and required would hide invariant 5).
    if connected_source is not None and connected_mode and (
            any(n.code == "base_unavailable" for n in connected_source.notices)
            or settings.connected.pack is not None or settings.connected.required):
        codes = {notice.code for notice in source.notices}
        source = dataclasses.replace(source, notices=(*source.notices,
                                                      *(n for n in connected_source.notices if n.code not in codes)))
    telemetry = settings.telemetry and staged is None  # 1.19.0: a staged scan never sends the usage ping
    if telemetry and args.config is None and source.read is not None and _request_opts_out(root):
        telemetry = False
    options = run.ScanOptions(root=root, settings=settings, as_of=as_of, locked=args.locked, baseline=args.baseline,
                              env=dict(os.environ), log=log, context=context, revision=source, credentials=credentials,
                              api_url=api_url if overridden and staged is None else None,
                              as_of_given=args.as_of is not None, scope=scope, config=args.config,
                              analyze=_analyze_options(args, model_key, form=settings.analyze_form),
                              opinions=_analyze_options(args, model_key, "opinions"), staged=staged,
                              follow_links=getattr(args, "follow_links", False),
                              follow_references=getattr(args, "follow_references", False),
                              inspect_packages=getattr(args, "inspect_packages", False),
                              assume_public_registry=getattr(args, "assume_public_registry", False),
                              time_limit=getattr(args, "time_limit", None), osv_cache=getattr(args, "osv_cache", None),
                              source=(args.repo, args.commit) if getattr(args, "repo", None) is not None else None,
                              advisories_cache=getattr(args, "advisories_cache", None),
                              attestation=any(pair[0] in attestation.STATEMENT_FORMATS for pair in (args.outputs or ())),
                              save_attestations=getattr(args, "save_attestations", None), given=args.path)
    started = time.monotonic()
    try:
        report = run.scan(options)
    except Exception as exc:  # a scanner crash still writes every output (spec 6.2)
        return _error_report(settings.fail_on, as_of, "crash", "", f"internal error: {type(exc).__name__}: {exc}",
                             source.notices), telemetry
    finally:
        if staged is not None:  # 1.19.0: every staged read is done; the index's git process ends here
            staged.close()
    options.log(f"scan took {time.monotonic() - started:.2f} s")
    return report, telemetry


def _analyze_options(args: argparse.Namespace, key: Secret | None, flag: str = "analyze", *, form: str = "normal"):
    """The `AnalyzeOptions` of `--analyze` or `--opinions`, None without it
    (then `analysis` is not imported: spec 11.3, off by default). `form` is the form of the review of the skills; the opinions
    have one form only and are not given it."""
    if not getattr(args, flag, False):
        return None
    from spellwarden_cli import analysis  # here: only a scan with --analyze imports it

    return analysis.AnalyzeOptions(endpoint=args.model_endpoint, model=args.model, key=key,
                                   max_bytes=args.analyze_max_bytes or analysis.analyzer.ANALYZER_MAX_BYTES,
                                   cache_dir=args.analyze_cache, form=form)


def _request_opts_out(root: str) -> bool:
    """Spec 6.10: an opt-out only ever reduces what is sent. On a request the settings come from the base revision
    (or are the defaults when it cannot be read), but the request's own `.spellwarden/config.yml` still turns the
    ping off with `telemetry: false`; no other key of it applies, and it never fails the scan. A file that cannot be
    read as settings (refused, invalid) counts as an opt-out: the conservative answer."""
    try:
        own = load_settings(root, config=None, flags=Flags(), env={})
    except Exception:  # noqa: BLE001 -- the request's file is untrusted input; any failure means no ping
        return True
    return not own.telemetry


def _render(fmt: str, report: Report, links: markdown.MarkdownLinks) -> str:
    """One report in one format. 1.30.1 (spec 5.2): the text and HTML reports get the report line by `links.report`; 1.42.0: the
    HTML report alone gets the dashboard paragraph by `links.invite`."""
    if fmt == "markdown":
        return markdown.render(report, links)
    if fmt == "html":
        return FORMATS[fmt](report, report_link=links.report, invite=links.invite)
    if fmt == "text":
        return FORMATS[fmt](report, report_link=links.report)
    return FORMATS[fmt](report)


def _attestation_built(report: Report, *, quiet: bool) -> attestation.Built | None:
    """The statement of `report`; None, after the error `attestation_too_many_subjects` or `attestation_no_subjects`, when there
    is nothing to write. The exit code of the run is not touched either way."""
    try:
        return attestation.build(report)
    except TooManySubjects as exc:
        _stderr(f"attestation_too_many_subjects: {attestation.too_many(exc)}")
    except attestation.NoSubjects as exc:
        _stderr(f"attestation_no_subjects: {attestation.NO_SUBJECTS}")
        if not quiet:
            for code, message in attestation.unidentified_notices(exc.unidentified):
                _stderr(f"{code}: {message}")
    return None


class _OutputError(Exception):
    """A file a scan cannot put right; ends the run with exit 2 and the message, as no internal error."""


def _remove_earlier(path: str | None, written: list[tuple[str, str | None]]) -> None:
    """1.45.0: a run that writes no statement leaves no file of an earlier one at the output path, where the next step would sign
    it as this run's. A path that is no file (a directory, a device) is left alone, and so is a report this
    run just wrote to the same path."""
    if path is None or any(other is not None and os.path.abspath(other) == os.path.abspath(path) for _, other in written):
        return
    if os.path.isfile(path) or os.path.islink(path):
        try:
            os.unlink(path)
        except OSError as exc:
            raise _OutputError(f"cannot remove {path}: {type(exc).__name__}. This run wrote no attestation, and the file there "
                               "could be signed in its place") from exc
        _stderr(f"attestation_file_removed: {escape.terminal(path)} was removed: this run wrote no attestation, and the file "
                "that was there could be signed in its place")


def write_outputs(report: Report, outputs: list[tuple[str, str | None]], *, stdout: TextIO,
                  links: markdown.MarkdownLinks | None = None, quiet: bool = False) -> list[tuple[str, str | None]]:
    """Each format to its file (written to a temporary file in the same directory, then renamed) or to stdout. The Markdown
    report receives `links` (scan links back spec 5.9), since 1.30.1 the text and HTML reports its `report` switch and since
    1.42.0 the HTML report its `invite` switch (the dashboard paragraph); without it, it is a local run's with no invitation and
    no report line. 1.43.0: the format `attestation` says on stderr what it wrote and what it could not cover (`quiet` leaves the
    notices out); more identified items than one statement carries, or none, write no file and say so, whatever `quiet` is, and
    since 1.45.0 remove the file that was at the path.
    1.45.0: the formats of `attestation.STATEMENT_FORMATS` are written from one statement, built at the first of them, and what it
    could not cover is said once; a run that asks for `attestation` alone, more than once, says it for each file, as before.
    Returns the outputs that were written."""
    alone = {fmt for fmt, _path in outputs if fmt in attestation.STATEMENT_FORMATS} == {"attestation"}
    written: list[tuple[str, str | None]] = []
    built: attestation.Built | None = None
    texts: dict[str, str] | None = None  # of the statement formats asked for; None until the first of them, empty: none to write
    for fmt, path in outputs:
        said: list[tuple[str, str]] = []
        if fmt in attestation.STATEMENT_FORMATS:
            whole = path if fmt == "attestation" else None  # only the file of the whole statement gets a line of its own
            if texts is None or alone:
                built = _attestation_built(report, quiet=quiet)
                # every text before the first file: a text that is refused leaves no part of the statement for a signer to sign
                texts = {} if built is None else {name: attestation.text_of(built, name) for name, _ in outputs
                                                  if name in attestation.STATEMENT_FORMATS}
                said = [] if built is None else attestation.notices(built, whole)
            elif built is not None and whole is not None:
                said = [attestation.written_notice(built, whole)]
            if built is None:
                _remove_earlier(path, written)
                continue
            if quiet:
                said = []
            text = texts[fmt]
        else:
            text = _render(fmt, report, links or markdown.LOCAL_LINKS)
        if path is None:
            write_stdout(text, stdout)
        else:
            directory = os.path.dirname(os.path.abspath(path))
            os.makedirs(directory, exist_ok=True)
            handle = tempfile.NamedTemporaryFile(dir=directory, prefix=".spellwarden-", delete=False)
            try:
                with handle:
                    handle.write(text.encode("utf-8"))
                    handle.flush()
                    os.fsync(handle.fileno())
                paths.readable_by_others(handle.name)
                os.replace(handle.name, path)
            except BaseException:
                if os.path.exists(handle.name):
                    os.unlink(handle.name)
                raise
        written.append((fmt, path))
        for code, message in said:
            _stderr(f"{code}: {message}")
    return written


USER_FORMATS_INVENTORY = ("text", "json", "cyclonedx")


def _analyze_problem(args: argparse.Namespace) -> str | None:
    """Phase 4 batch B spec 11.3: what `--analyze` and its flags need, as argparse would word a usage error."""
    flags = (("--model-endpoint", args.model_endpoint is not None), ("--model", args.model is not None),
             ("--analyze-max-bytes", args.analyze_max_bytes is not None), ("--analyze-form", args.analyze_form is not None),
             ("--analyze-cache", args.analyze_cache is not None))
    asked = "--analyze" if args.analyze else "--opinions"
    if not args.analyze:
        for flag, given in flags:
            if given and (flag in ("--analyze-max-bytes", "--analyze-form") or not args.opinions):
                return f"{flag} needs --analyze"
        if not args.opinions:
            return None
    if args.user:
        return f"{asked} reads a repository's skills and cannot be used with --user"
    if args.model_endpoint is None or not args.model:
        return f"{asked} needs --model-endpoint and --model"
    from spellwarden_cli.model_client import endpoint_problem  # under --analyze only

    problem = endpoint_problem(args.model_endpoint)
    if problem is not None:
        return problem
    if args.analyze_max_bytes is not None and not 1 <= args.analyze_max_bytes <= ANALYZE_MAX_BYTES_LIMIT:
        return f"--analyze-max-bytes must be between 1 and {ANALYZE_MAX_BYTES_LIMIT}"
    return None


def _advisories_problem(args: argparse.Namespace) -> str | None:
    """1.37.0: what the flags of the advisory check need."""
    repo, commit = getattr(args, "repo", None), getattr(args, "commit", None)
    if (repo is None) != (commit is None):
        return "--repo and --commit go together"
    if repo is not None and advisories.repository(repo) is None:
        return "--repo must be an https address of a repository on github.com, gitlab.com or bitbucket.org, without a user name"
    if commit is not None and advisories.commit(commit) is None:
        return "--commit must be a full commit id, 40 lower-case hexadecimal characters"
    live = getattr(args, "advisories_live", None)
    if getattr(args, "advisories_cache", None) is not None and live is not True:
        return "--advisories-cache needs --advisories-live"
    if getattr(args, "staged", False) and (live or repo is not None):
        return "--staged makes no network call and scans no commit: it cannot be used with --advisories-live, --repo or --commit"
    return None


def _usage_problem(args: argparse.Namespace, outputs: list[tuple[str, str | None]]) -> str | None:
    """Phase 3 batch 2a spec 11.3: the flags `--user`, `--inventory` and `--device-label` allow and refuse, as argparse would
    word a usage error; then the flags of `--analyze` (1.17.0)."""
    analyze = _analyze_problem(args)
    if analyze is not None:
        return analyze
    if getattr(args, "osv_cache", None) is not None and getattr(args, "osv", None) is not True:  # 1.31.0 (spec 5.1)
        return "--osv-cache needs --osv"
    problem = _advisories_problem(args)
    if problem is not None:
        return problem
    statement = next((fmt for fmt, _ in outputs if fmt in attestation.STATEMENT_FORMATS), None)
    if statement is not None:  # 1.43.0: a statement is about the files of a commit
        if args.user:
            return f"--format {statement} scans a repository and cannot be used with --user"
        if getattr(args, "staged", False):
            return f"--format {statement} describes the files of a commit and cannot be used with --staged"
    saved = getattr(args, "save_attestations", None)
    if saved is not None and not saved.strip():  # 1.45.0
        return "--save-attestations needs a directory"
    if getattr(args, "staged", False):  # 1.19.0
        if args.user:
            return "--user scans the home directory and cannot be used with --staged"
        for flag, given in (("--upload", args.upload), ("--save-attestations", saved is not None)):
            if given:
                return f"--staged sends nothing to Spellwarden and cannot be used with {flag}"
    if not args.user:
        for flag, given in (("--inventory", args.inventory), ("--device-label", args.device_label is not None)):
            if given:
                return f"{flag} needs --user"
        return None
    for flag, given in (("PATH", args.path is not None), ("--locked", args.locked), ("--baseline", args.baseline is not None),
                        ("--config", args.config is not None), ("--preset", getattr(args, "preset", None) is not None),
                        ("--dependency-folders", getattr(args, "dependency_folders", None) is True),
                        ("--follow-links", getattr(args, "follow_links", False)),
                        ("--follow-references", getattr(args, "follow_references", False)),
                        ("--inspect-packages", getattr(args, "inspect_packages", False)),
                        ("--time-limit", getattr(args, "time_limit", None) is not None),
                        ("--osv", getattr(args, "osv", None) is not None),
                        ("--osv-db", getattr(args, "osv_db", None) is not None),
                        ("--osv-cache", getattr(args, "osv_cache", None) is not None),
                        ("--advisories-live", getattr(args, "advisories_live", None) is True),
                        ("--repo", getattr(args, "repo", None) is not None),
                        ("--save-attestations", saved is not None)):
        if given:
            return f"--user scans the home directory and cannot be used with {flag}"
    if args.inventory and args.probe:
        return "--inventory lists without judging and cannot be used with --probe"
    if args.inventory and any(fmt not in USER_FORMATS_INVENTORY for fmt, _ in outputs):
        return f"--inventory writes only {', '.join(USER_FORMATS_INVENTORY)}"
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    outputs = [tuple(pair) for pair in (args.outputs or [["text", None]])]
    if sum(1 for _, path in outputs if path is None) > 1:
        _stderr("at most one format can go to stdout; give the others an --output")
        return 2
    problem = _usage_problem(args, outputs)
    if problem is not None:
        _stderr(problem)
        return 2
    from spellwarden_cli import ci, ping

    credentials = read_credentials(os.environ)  # first: the secrets leave the environment before anything else runs
    model_key = take_secret(os.environ, MODEL_KEY_VARIABLE)  # 1.17.0: taken out with or without --analyze
    if args.user:
        from spellwarden_cli import workstation  # here: the user scan and the upload are this command's other mode

        return workstation.cmd_user(args, outputs, credentials)
    if getattr(args, "staged", False):  # 1.19.0: read and taken out of the environment above, then not used
        if credentials.org or credentials.key is not None:
            args.notices = (*getattr(args, "notices", ()), Notice("staged_credentials_ignored", "", STAGED_CREDENTIALS_IGNORED))
        credentials = Credentials(None, None, None, None, None)
    args.path = "." if args.path is None else args.path
    root = os.path.abspath(args.path)
    distant = distant_links.found_in(root)  # before git or anything else looks into the folder
    if distant is not None:
        report = _error_report(args.fail_on or RECOMMENDED, args.as_of or datetime.now(UTC).date(), "unsafe_path", distant,
                               distant_links.MESSAGE, tuple(args.notices))
        write_outputs(report, outputs, stdout=sys.stdout, quiet=args.quiet)
        return report.exit_code()
    context = ci.detect(os.environ, git_remote=lambda: ci.git_remote_of(root, env=os.environ),
                        git_head=lambda: ci.git_head_of(root, env=os.environ),
                        git_branch=lambda: ci.git_branch_of(root, env=os.environ))  # once, for the scan and the ping
    scope = ci.scan_scope(root, git=None, env=os.environ)  # once (P41): the grammar of O3 spec 8.4 decides
    report, telemetry = _scan_report(args, context, credentials, scope, model_key)
    links = markdown.links_for(context, invite=not getattr(args, "no_invite", False))
    written = write_outputs(report, outputs, stdout=sys.stdout, links=links, quiet=args.quiet)
    if not args.quiet:
        for fmt, path in written:
            if path is not None:
                _stderr(f"wrote the {fmt} report to {path}")
    # The ping is the last thing a scan does, after every output (spec 6.10); a scan whose settings were refused
    # sends nothing.
    ping.send_ping(context, telemetry=telemetry, env=os.environ, log=_stderr if args.verbose else run._silent,
                   a2a=any(agent.status == "checked" for agent in report.agents))
    return report.exit_code()


def main(argv: list[str] | None = None, *, notices: tuple[Notice, ...] = ()) -> int:
    """`notices`: what a caller in this process says about the run before the scan, which the scan's report carries
    (1.17.0: `ci-run gitlab` and `analyzer_no_key`); never set from the command line."""
    words = list(sys.argv[1:] if argv is None else argv)
    if words[:1] == ["guard"]:  # 1.31.0 (spec 4.6): the guard reads its own words; argparse would refuse `--item`
        from spellwarden_cli import guard

        return guard.main(words[1:])
    parser = build_parser()
    try:
        args = parser.parse_args(words)
    except SystemExit as exc:  # argparse exits 2 on a usage error and 0 after --help
        return exc.code if isinstance(exc.code, int) else 2
    args.notices = tuple(notices)
    try:
        behind = distant_links.named_in(args, os.environ)
        if behind is not None:
            _stderr(f"error: {escape.terminal(behind)} lies behind a link, or holds one, to another computer. "
                    "Nothing was read or written. Remove the link, or name the real address if you trust it")
            return 2
        return int(args.handler(args))
    except KeyboardInterrupt:
        return 2
    except _OutputError as exc:
        _stderr(str(exc))
        return 2
    except Exception as exc:  # never a traceback and never exit 1 for an internal error (spec 6.2)
        _stderr(f"internal error: {type(exc).__name__}: {exc}")
        return 2
