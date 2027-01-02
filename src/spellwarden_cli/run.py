"""One scan (spec 6.5): list the files, discover the items, call the engine
once per skill and once for every configuration document, then the probe,
the baseline and the lock, and return the sorted `Report`. The three seams
at the end are filled by Task 8 (baseline, lock) and Task 11 (probe)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
import dataclasses
from dataclasses import dataclass, field
from datetime import date
import hashlib
import os
import posixpath
import re
import time
from typing import TYPE_CHECKING

from spellwarden_scan import (RULES_VERSION, Finding, OrgRuleBudget, RuleSet, __version__, lint, scan_agent_config,
                              scan_skill_package)
from spellwarden_scan.deadline import Deadline, TimeLimit
from spellwarden_scan.frontmatter import FrontmatterLimit, metadata_of
from spellwarden_scan.guardline import hidden_guard
from spellwarden_scan.identity import is_skill_file
from spellwarden_scan.model import ConfigDocument, ConfigScanResult, SkillMeta, SkillScanResult
from spellwarden_scan.package import NOT_CLEAN, ContentLimit, TextLimit, not_clean_message
from spellwarden_scan.rules import SEVERITY_RANK
from spellwarden_scan.rules.a2a import DELEGATION_RULE_IDS
from spellwarden_scan.rules.agent_settings import accepted_hosts
from spellwarden_scan.rules.textparse import ParserUnavailable

from spellwarden_cli import agents as agents_module
from spellwarden_cli import advisories, delegation, dependencies, dependency_folders, details, discover, files
from spellwarden_cli import nested_repositories
from spellwarden_cli.ci import ORG_RE
from spellwarden_cli.discover import Discovery, InstructionFile, SkillPackage
from spellwarden_cli.report import LockState, Notice, ProbeReport, Report, ReportFinding, SkillLint, mark_in_tests
from spellwarden_cli.secret import Credentials
from spellwarden_cli.settings import Settings

if TYPE_CHECKING:
    from spellwarden_cli.analysis import AnalyzeOptions
    from spellwarden_cli.ci import CiContext, RevisionSource
    from spellwarden_cli.connected import ConnectedState


# 1.24.0 (speed and deadline spec 10.2): the clock of `--time-limit`, as `connected.CLOCK` is that of the org-rule budget; tests
# replace it
CLOCK: Callable[[], float] = time.monotonic

# O3 spec 6.2: the shape of a pipeline key. A connector token (`swc_`) or a CI token (`swt_`) does not match.
KEY_RE = re.compile(r"swk_[A-Za-z0-9_-]{40}")


def _silent(_line: str) -> None:
    return None


@dataclass(frozen=True)
class ScanOptions:
    root: str  # absolute
    settings: Settings
    as_of: date
    locked: bool = False
    baseline: str | None = None  # scan-root-relative baseline file; None means .spellwarden/baseline.yml
    env: Mapping[str, str] = field(default_factory=dict)
    log: Callable[[str], None] = _silent  # --verbose lines (stderr)
    context: CiContext | None = None  # the CI context `main` detected once; None: detected from `env` when needed
    revision: RevisionSource | None = None  # where the default baseline is read (D35); None: the working tree
    credentials: Credentials | None = None  # read once from the environment by `main` (O3 spec 6.1); None: none
    api_url: str | None = None  # SPELLWARDEN_API_URL when honoured (loopback HTTP only; O3 spec 6.2), else None
    as_of_given: bool = False  # `--as-of` was passed; refused in connected mode
    scope: str | None = ""  # the scan root below its work tree (`ci.scan_scope`, P41); None: outside the grammar of 8.4
    config: str | None = None  # the `--config` argument (O4 spec 6.5: where findings on remote agents point), None without it
    analyze: AnalyzeOptions | None = None  # 1.17.0 (Phase 4 batch B spec 11.3): `--analyze` and its flags; None without it
    opinions: AnalyzeOptions | None = None  # 2.0.0: `--opinions`, with the flags of the model endpoint
    # 1.19.0: `--staged`, the git index the files, the settings, the baseline and the lock come from (nothing is sent to
    # Spellwarden); None: the working tree
    staged: files.StagedIndex | None = None
    # Engine 1.20.0 (scan selection, 7.20.1): `--follow-links`, a linked directory in an instruction folder is followed
    follow_links: bool = False
    # 2.0.0: `--follow-references`, the files on other hosts that agent content tells the agent to follow or run are judged too
    follow_references: bool = False
    # 2.0.0: `--inspect-packages`, the code inside the packages that the repository pins is fetched and judged too
    inspect_packages: bool = False
    # 2.0.0: `--assume-public-registry`, the user's word that packages whose file names no registry are npm's or PyPI's own
    assume_public_registry: bool = False
    # 1.24.0 (speed and deadline spec 10.1): `--time-limit`, seconds from the start of the scan; None: no limit
    time_limit: float | None = None
    # 1.31.0 (engine 1.31.0 spec 5.1, 5.10): `--osv-cache DIR`, where the online lookup keeps the records it fetched; None: none
    osv_cache: str | None = None
    # 1.37.0: `--repo` and `--commit`, the repository and the commit the scanned files are, for the advisory check; None: the CI
    # job's. `--advisories-cache DIR`, where `--advisories-live` keeps the feed; None: the user's cache directory
    source: tuple[str, str] | None = None
    advisories_cache: str | None = None
    # 1.43.0: `--format attestation` was asked for; the run keeps the identities and the findings before the preset for it
    attestation: bool = False
    # 1.45.0: `--save-attestations DIR` as given (relative to the current directory); None: the option was not given
    save_attestations: str | None = None
    # 1.46.0: the scanned repository says which folders are its linked worktrees (`files.list_files`); `verify` does not ask it
    worktrees: bool = True
    # 1.46.0: `root` as the command line has it, for the commands the messages name; None: not said
    given: str | None = None
    # 1.49.0: the dependency folders inside skills are read for hidden payloads; `verify`, which judges no rule, does not
    vendored: bool = True


# 1.45.0: `--save-attestations` in a run that has no credential and is no request of a fork or by Dependabot
NOT_CONNECTED = ("--save-attestations works in connected mode only: set SPELLWARDEN_ORG with the pipeline's identity, or "
                 "SPELLWARDEN_API_KEY with a CI key.")
UNCONNECTED = "this run was not connected to Spellwarden"  # the reason of the notice in a run that could not be connected
NO_REGISTRY = "the organisation has no private registry"


def connected_config_problem(options: ScanOptions) -> Notice | None:
    """The checks of O3 spec 6.2 that need no network, in order: both credentials, a key of the wrong shape, `--as-of`
    in connected mode. The result is an error that stops the run before any file is listed and any request is made.
    Whether the run is connected is `connected.activation`'s decision (Task 8); here only what the variables and the
    settings in force already say. No message carries a credential."""
    credentials = options.credentials
    if credentials is None:
        return None
    if credentials.org and credentials.key:
        return Notice("connected_config", "", "SPELLWARDEN_ORG and SPELLWARDEN_API_KEY are both set. Use SPELLWARDEN_ORG "
                      "with the pipeline's identity, or SPELLWARDEN_API_KEY alone, not both.")
    if credentials.key is not None and KEY_RE.fullmatch(credentials.key.value) is None:
        return Notice("connected_key_invalid", "", "SPELLWARDEN_API_KEY is not a CI key. A CI key starts with swk_. "
                      "Create one under Settings, API keys, with access CI.")
    if credentials.org and ORG_RE.fullmatch(credentials.org) is None:
        return Notice("connected_config", "", "SPELLWARDEN_ORG is not an organisation slug: use the slug of the dashboard "
                      "address (2 to 64 lower-case letters, digits and hyphens).")
    in_ci = options.context is not None and options.context.provider is not None
    connected = bool(credentials.org) or credentials.key is not None or (options.settings.connected.required and in_ci)
    if connected and options.as_of_given:
        return Notice("connected_config", "", "--as-of cannot be used in connected mode: the server works out when "
                      "baseline entries expire.")
    if connected and options.scope is None:  # P41: the server binds a CI token to a scope of this grammar
        from spellwarden_cli import ci

        return Notice("connected_config", "", "the scan root's path cannot be a scan root in connected mode: "
                      f"{ci.scope_path(options.root)}")
    return None


def _stopped(options: ScanOptions, notices: list[Notice], problem: Notice) -> Report:
    """A report that holds the one error and the notices that explain where the settings came from."""
    return Report(scanner_version=__version__, rules_version=RULES_VERSION, as_of=options.as_of.isoformat(),
                  fail_on=options.settings.fail_on, items=(), findings=(), probes=(), lock=LockState(),
                  notices=tuple(notices), errors=(problem,), repo_prefix=None, rules=RuleSet.baseline()).sorted()


def content_folders(found: Discovery) -> list[str]:
    """The folder of every skill and local plugin of the scan, sorted: also of one that was found and not read (over the limits,
    a member that cannot be read, the time limit), which `found.skills` and `found.plugin_dirs` leave out."""
    folders = {skill.path for skill in found.skills} | {plugin.path for plugin in found.plugin_dirs}
    folders |= {error.path for error in found.errors if error.code == "package_too_large"}
    if found.fileset is not None:
        folders |= {posixpath.dirname(path) or "." for path in found.fileset.paths() if is_skill_file(path)}
    return sorted(folders)


def _inside_content(options: ScanOptions, found: Discovery) -> Notice | None:
    """1.45.0: the error `attestations_inside_content` when the directory of `--save-attestations` is the folder of a skill or a
    local plugin, or lies in one: what is saved there would change that item's digest. None otherwise."""
    from spellwarden_cli.attestation_files import INSIDE, lies_inside

    given = options.save_attestations or ""
    folder = next((folder for folder in content_folders(found) if lies_inside(given, folder, options.root)), None)
    if folder is None:
        return None
    return Notice("attestations_inside_content", folder, INSIDE.format(file=given, path=folder))


def _save_attestations(options: ScanOptions, found: Discovery, state: ConnectedState | None) -> list[Notice]:
    """1.45.0: `--save-attestations`, the last connected call of a run. It asks for the statements of every item a registry check
    of the whole repository would send, whatever this request changed and whether or not the check was made. The notices for what
    was not saved are all it adds: nothing here, an error of its own included, can change the exit code."""
    from spellwarden_cli import connected, save_attestations  # here: a scan without the option loads nothing for it

    if state is None:
        return [save_attestations.not_saved(UNCONNECTED)]
    if state.registry_name is None:
        return [save_attestations.not_saved(NO_REGISTRY)]
    directory = options.save_attestations or ""
    try:
        from spellwarden_cli.attestation_files import wanted

        linked = save_attestations.through_a_link(directory, options.root, options.env)
        if linked is not None:  # said before anything is asked for: there is nowhere to put an answer
            return [save_attestations.not_saved(linked)]
        repeated: list[Notice] = []  # the gate's walk said them already, or the gate is off and they are not said at all
        candidates, _resolvers = connected.registry_candidates(found, options, state.ci_policy["gate"], repeated)
        asked, unaskable = wanted(candidates)
        return save_attestations.save(state.client, state.session.org["slug"], asked, unaskable, directory, log=options.log)
    except Exception as exc:  # noqa: BLE001 -- whatever it was, the scan is done and its result stands
        return [save_attestations.not_saved(f"internal error: {type(exc).__name__}")]


def _skipped_folders(fileset: files.FileSet, notices: Sequence[Notice], errors: Sequence[Notice],
                     settings: Settings) -> Notice | None:
    """2.3.0: the notice on the dependency folders the listing left out: not on one that the settings leave out whole, nor on one
    that has the notice `dependency_folder` or an error at its own path."""
    said = {error.path for error in errors} | {notice.path for notice in notices if notice.code == "dependency_folder"}

    def excluded(folder: str) -> bool:
        if folder != ".":
            return nested_repositories.left_out(folder, settings)
        # the scan root itself: any `include` can reach something in it, and only a pattern for every file leaves it out whole
        return any(pattern.strip("/") in ("**", "**/*") for pattern in settings.exclude)

    return dependency_folders.skipped_notice(
        [folder for folder in fileset.dependency_dirs if folder not in said and not excluded(folder)],
        fileset.partly_listed, user=False)


def scan(options: ScanOptions) -> Report:
    from spellwarden_cli import ci, connected

    # 1.24.0 (spec 10.2): the limit counts from here, so listing files, discovery and, in connected mode, the session count
    deadline = Deadline.after(options.time_limit, CLOCK) if options.time_limit is not None else None
    rules = RuleSet.baseline()
    early: list[Notice] = [*(options.revision.notices if options.revision else ())]
    if options.api_url is not None:
        early.append(Notice("api_url_override", "", "SPELLWARDEN_API_URL is honoured: the connected calls go to a loopback "
                                                    "address, not to the Spellwarden service."))
    problem = connected_config_problem(options) if options.staged is None else None  # 1.19.0: no connected mode staged
    if problem is not None:
        return _stopped(options, early, problem)
    # Connected mode (O3 spec 6.2 to 6.5): the session and the policy come first, but a failure before the session is
    # only kept: `required` decides after discovery, which the Dependabot exemption needs (P35).
    credentials = options.credentials if options.credentials is not None else Credentials(None, None, None, None, None)
    context = options.context
    saving = options.staged is None and options.save_attestations is not None
    if options.staged is None and context is None and (credentials.org or credentials.key is not None
                                                       or options.settings.connected.required or saving):
        context = ci.detect(options.env)
    if saving and context is not None and connected.activation(options.settings, context, credentials) is None:
        # 1.45.0: a request of a fork or by Dependabot gets no secrets, which nothing in it can change: it is scanned, and a
        # notice says that no statement was saved. Any other run without a credential is set up wrongly.
        if not (context.is_request and (context.fork or context.dependabot)):
            return _stopped(options, early, Notice("connected_config", "", NOT_CONNECTED))
    state = stop = None
    if options.staged is None and context is not None and connected.activation(options.settings, context,
                                                                               credentials) is not None:
        try:
            state = connected.establish(options, context, credentials, options.scope, connected.make_client)
        except connected.ConnectedStop as caught:
            stop = caught
        except connected.ConnectedFail as failed:
            return _stopped(options, early, Notice(failed.code, "", failed.message))
    # 1.34.0 (engine 1.34.0 spec 12.2 E3): in a connected run whose policy allows it, Spellwarden's own copy of the OSV database
    # is the record source unless an explicit choice (`dependencies.choice`) says otherwise
    hosted_lookup = state is not None and state.ci_policy["revision"].hosted_lookup
    fileset = (options.staged.fileset(options.settings) if options.staged is not None
               else files.list_files(options.root, options.settings, env=options.env, worktrees=options.worktrees,
                                     given=options.given))
    a2a = options.settings.a2a
    # 1.47.0: the delegation policy of the run, decided before any agent is read: only a run that has one keeps the parsed cards
    policy_notices: list[Notice] = []
    policy_errors: list[Notice] = []
    policy = delegation.policy_in_force(a2a, state, policy_notices, policy_errors)
    here = context if context is not None or policy is None else ci.detect(options.env)  # the run as the pass knows it
    # the agents a request adds in its own settings file, read for their addresses alone; `--staged` reads nothing but the index
    of_request = policy is not None and here.is_request and options.staged is None
    added = delegation.added_reports(delegation.added_agents(a2a.agents, options.root, policy_errors)) if of_request else []
    of_gate = state is not None and context is not None and context.is_request and connected.gate_covers_agents(state)
    early = delegation.with_the_exception(early, *(["the delegation policy"] if of_request else []),
                                          *(["the private registry"] if of_gate else []))
    policy_notices.extend(delegation.of_the_config_file(a2a, options.root, judging=policy is not None or of_gate))
    if policy is None and a2a.policy is None and options.staged is None:  # at most one word on a policy that did not judge
        policy_notices.extend(_without_the_base(options, context) or delegation.policy_of_the_config_file(a2a, options.root))
    found = discover.discover(fileset, listed_cards=a2a.cards, agents_configured=bool(a2a.agents or added),
                              instructions=options.settings.instructions, follow_links=options.follow_links, deadline=deadline,
                              dependencies=dependencies.active(options, hosted=hosted_lookup) or options.inspect_packages,
                              lookup_chosen_by_server=dependencies.choice(options, hosted_lookup) == "hosted",
                              vendored=(lambda path: files.selected(path, options.settings)) if options.vendored else None,
                              vendored_folder=lambda path: nested_repositories.left_out(path, options.settings))
    notices: list[Notice] = [*fileset.notices, *found.notices, *early, *policy_notices]
    errors: list[Notice] = [*fileset.errors, *found.errors, *policy_errors]
    if options.vendored and (skipped := _skipped_folders(fileset, notices, errors, options.settings)) is not None:
        notices.append(skipped)
    options.log(f"{len(fileset.entries)} files listed, {len(found.items)} items discovered")
    if saving:  # 1.45.0: as soon as the folders are known, connected or not, and before anything but the policy is asked for
        misplaced = _inside_content(options, found)
        if misplaced is not None:
            return _stopped(options, early, misplaced)
    if stop is not None and context is not None:
        changed = ci.changed_paths(options.root, context, env=options.env) if context.is_request and context.dependabot else None
        error, notice = connected.decide_stop(stop, options.settings, context, found, changed)
        errors.extend([error] if error is not None else [])
        notices.extend([notice] if notice is not None else [])
    org_budget = None
    if state is not None:
        rules = rules.with_rules(state.compiled)
        notices.extend(connected.state_notices(state, options.settings))
        org_budget = connected.org_rule_budget if state.compiled else None
    refused: dict[str, str] = {}  # the skills and instruction files whose front matter the engine refused, and the file
    text_limited: set[str] = set()  # the keys of `refused` refused for a text file over the read limit, not a front matter
    content_limited: dict[str, str] = {}  # 1.33.0: the keys of `refused` refused for a `ContentLimit`, with the limit
    time_limited: set[str] = set()  # 1.24.0: the keys of `refused` for a package the time limit stopped
    findings = engine_findings(found, rules, notices, errors, org_budget=org_budget, refused=refused,
                               text_limited=text_limited, deadline=deadline, time_limited=time_limited,
                               reviewed=options.settings.reviewed, content_limited=content_limited,
                               package_sources=options.settings.package_sources, model_hosts=options.settings.model_hosts)
    remote = agents_module.RemotePhase(trust=agents_module.load_trust(a2a, notices, errors))
    # 1.47.0: whether a policy or the registry gate judges the agents of this run, which then do not wait behind the servers
    agents_judged = policy is not None or (state is not None and connected.gate_covers_agents(state))
    followed = follow_references(options, found, notices, deadline)
    referred = None
    if followed is not None:
        from spellwarden_cli import references

        budget = {"org_rule_budget": org_budget()} if org_budget is not None else {}
        referred = references.run_phase(followed, rules, findings, notices, deadline=deadline,
                                        scan={"package_sources": options.settings.package_sources, **budget})
    probes = run_probes(options, found, rules, findings, notices, org_budget=org_budget, remote=remote, deadline=deadline,
                        keep_cards=policy is not None, agents_apart=agents_judged)
    if agents_judged:
        notices.extend(delegation.cards_not_checked(remote.reports))
    for probe in probes:
        if probe.result is not None and probe.result.org_rules_incomplete:
            errors.append(connected.org_rules_incomplete_error(probe.result.org_rules_incomplete, probe.item))
        if state is not None and probe.result is not None and probe.result.not_judged is not None:
            from spellwarden_cli import probing  # a scan without --probe does not load it

            own = {rule.id for rule in state.compiled}
            if stopped := tuple(rule for rule in probe.result.not_judged.rules if rule in own):
                passed = probing.limit_passed(probe)
                errors.append(connected.org_rules_not_judged_error(stopped, probe.item, passed))
    agent_reports, agent_findings = agents_module.repository_reports(found, rules, a2a, notices, errors, fetched=remote.fetched,
                                                                     trust=remote.trust, keep_cards=policy is not None)
    agent_reports.extend(remote.reports)
    errors.extend(agents_module.signature_check_errors(agent_reports))  # 1.34.0 (spec 11): unchecked signatures, exit 2
    findings.extend(agent_findings)
    if policy is not None:  # 1.47.0: SW-A2A-020 to 023, before the baseline, which may accept them
        remote.reports.clear()  # `agent_reports` has them; a second list would hold their parsed cards past the pass
        agent_reports, policy_findings = delegation.judge([*agent_reports, *added], policy,
                                                          delegation.repository_identity(state, here),
                                                          settings_location(options, here), notices)
        findings.extend(policy_findings)
    registry = None
    if state is not None and context is not None:
        try:  # O3 spec 6.6: the SW-REG findings join the others before the baseline, which may accept them
            gate_findings, registry = connected.run_gate(state, found, probes, context, options, notices)
            findings.extend(gate_findings)
        except connected.ConnectedFail as failed:  # the check could not be made: exit 2, no SW-REG findings
            if not any((error.code, error.message) == (failed.code, failed.message) for error in errors):
                errors.append(Notice(failed.code, "", failed.message))  # else the delegation policy's reader has said it
    # 1.31.0 (engine 1.31.0 spec 5.12): the dependency lookup of --osv and --osv-db, after the probe and the registry gate and
    # before the baseline, so its findings are marked, baselined and counted like any other; None (no block) without an option
    hosted_records = None
    if hosted_lookup and state is not None:
        from spellwarden_cli import osv_hosted  # here: a scan that is no connected run imports it never

        hosted_records = osv_hosted.SpellwardenRecords(state.client, state.session.org["slug"])
    dependency_phase = dependencies.run_phase(options, found, rules, findings, notices, errors, deadline=deadline,
                                              hosted=hosted_records)
    from spellwarden_cli import packages  # 2.0.0

    packages.check_names(found, rules, findings, notices, deadline)
    inspected = packages.inspect(options, found, rules, findings, notices, errors, deadline=deadline)
    # 1.37.0: the advisory check, which costs nothing while no advisory is listed
    findings.extend(advisories.run_phase(options, found, notices, errors=errors, deadline=deadline))
    findings, second_rows = one_row_each(found, findings)
    # 1.28.0 (spec 5.1): every finding source is gathered, so the findings in tests and fixtures are marked here, once, before the
    # baseline (which keeps the mark on the findings it accepts). A repository scan only: `scan --user` never comes here.
    findings = list(mark_in_tests(findings))
    findings = apply_baseline(options, findings, notices, errors, base_gate=state is not None and context is not None
                              and context.is_request, organisation_policy=delegation.of_the_organisation(state))
    # 1.32.0 (reviewed lines spec 2026-12-07 section 5.5 step 3): after the baseline, which wins; before the upload and the preset
    # In connected mode the organisation's declines for this scan root keep their rows open (owner decision O1)
    findings = apply_reviewed(findings, declined=state.reviewed_declined if state is not None else frozenset())
    lock = check_lock(options, found, errors, probes=probes if options.settings.probe else None, notices=notices)
    if followed:
        lock = references.against_lock(followed, options.root, lock, notices, locked=options.locked,
                                       read=options.staged.read if options.staged is not None else None)
    from spellwarden_cli import can_do, skill_verdicts  # here, like `lockfile`

    summaries, changes = can_do.for_report(options, context, found.skills, deadline=deadline)
    skill_lints = skill_lint(found, refused)
    if skill_lints is not None:
        notices.append(lint_notice(skill_lints))
    second = None
    if options.opinions is not None:
        from spellwarden_cli import opinions  # here, like `analysis`

        findings, second = opinions.give(found, findings, options.opinions, {rule.id: rule.title for rule in rules}, notices)
    analysed = None
    if options.analyze is not None:
        from spellwarden_cli import analysis  # here: a scan without --analyze imports neither it nor the model client

        analysed = analysis.analyse(found, with_every_row(findings, second_rows), options.analyze, notices, errors,
                                    refused=refused, text_limited=text_limited, time_limited=time_limited,
                                    content_limited=content_limited, probes=probes)
    report = Report(
        scanner_version=__version__, rules_version=RULES_VERSION, as_of=options.as_of.isoformat(),
        fail_on=options.settings.fail_on, items=found.items, findings=tuple(findings), probes=tuple(probes), lock=lock,
        notices=tuple(notices), errors=tuple(errors), repo_prefix=fileset.repo_prefix, rules=rules,
        agents=tuple(agent_reports), root_name=os.path.basename(options.root), details=scan_details(found),
        connected=({**connected.report_block(state, context), "registry": registry}
                   if state is not None and context is not None else None), lint=skill_lints,
        verdicts=skill_verdicts.for_report(found.skills, with_every_row(findings, second_rows), refused, notices, errors,
                                           analysed) or None,
        capabilities=summaries, capability_changes=changes, references=referred, analysis=analysed, opinions=second,
        dependencies=dependency_phase.block, inspected_packages=inspected,
        dependency_files_checked=dependency_phase.checked_files)
    report = report.sorted()
    if state is not None and context is not None and report.connected is not None:
        # O3 spec 6.7: after the exit code is decided and before any output is written, so every output carries the
        # outcome. The upload is a notice; the exit code is what `report` already says.
        # 1.31.0 (spec 5.12): SW-DEP findings stay on the machine; the notice that says so is in the body (review osv m5), so
        # the dashboard shows why a run they failed failed, and in the report when the upload went through
        revision = state.ci_policy["revision"]
        held_back = connected.dependency_notice(report, sent=revision.dependency_findings)
        own = connected.advisory_notice(report, sent=revision.advisory_findings)  # 1.37.0: the same for SW-ADV findings
        added = tuple(notice for notice in (held_back, connected.package_notice(report), own) if notice is not None)
        sent = dataclasses.replace(report, notices=(*report.notices, *added)).sorted() if added else report
        # 1.34.0 (spec 12.2 E5): the lock's stdio pins travel with the upload of a server that says it takes them, never in the
        # report written here; None (the lock could not be read) leaves `connected.pins` out
        pins = connected.lock_pins(options.root, found, options.staged.read if options.staged is not None else None) \
            if revision.capable else None
        # 1.40.0: the preset the check runs under goes with the upload (`name`, `source`, `changed`, `off` and the exit code it
        # gives); the findings stay the rules' own. `presets.apply` is pure, so applying it to what is sent tells the exit code
        # before the upload, and the notice, which says what the upload did, is made after it
        from spellwarden_cli import presets as preset_module

        under_preset = preset_module.apply(sent, options.settings.preset, source=options.settings.preset_source or "flag",
                                           origin=options.settings.preset_origin or "--preset")
        outcome = connected.upload(state, sent, context, options, pins, connected.preset_block(under_preset))
        report = sent if outcome.get("status") == "uploaded" else report
        report.connected["upload"] = outcome
        report = dataclasses.replace(report, notices=(*report.notices, connected.upload_notice(outcome))).sorted()
    if saving:  # 1.45.0: after the upload, whose body never holds these notices and whose calls come first in the run's budget
        report = dataclasses.replace(report, notices=(*report.notices, *_save_attestations(options, found, state))).sorted()
    # 1.32.0 (engine review finding 1): the reports' expired-entry notices say the review keeps a row accepted; after the upload,
    # whose body carries the baseline's own words
    report = dataclasses.replace(report, notices=tuple(reword_expired(report.findings, report.notices))).sorted()
    # 1.18.0: the preset last, after the upload, so the upload carries every finding at its rule's own severity and the exit code
    # that gives; the reports written and the process exit code are the preset's. No preset, or balanced: the same report.
    from spellwarden_cli import presets

    settings = options.settings
    if options.attestation:  # 1.43.0: before the preset drops the findings it turns off, so a statement never looks better
        from spellwarden_cli import identities

        whole = dataclasses.replace(report, findings=tuple(with_every_row(report.findings, second_rows)))
        report = dataclasses.replace(report, attestation=identities.attestation_input(
            found, options, whole, context if context is not None else ci.detect(options.env)))
    return presets.apply(report, settings.preset, source=settings.preset_source or "flag",
                         origin=settings.preset_origin or "--preset")


def scan_details(found: Discovery) -> dict[str, dict]:
    """`details.item_details`, plus the facts discovery found for items that are no document, server or skill (Engine 1.20.0:
    scan selection, 7.8: the Codex entries of a repository's `config.toml`), merged as `scan --user` merges its own."""
    merged = details.item_details(found)
    for path, extra in found.facts.items():
        merged[path] = {**merged.get(path, {}), **extra}
    return merged


# 1.19.0: a repository scan's way out of a front matter past a limit; `scan --user` reads no settings file and passes its own
FRONTMATTER_WAY_OUT = "make the front matter smaller, or leave the file out with `exclude` in .spellwarden/config.yml"


def frontmatter_refused(error: FrontmatterLimit, path: str, way_out: str = FRONTMATTER_WAY_OUT) -> Notice:
    """1.19.0: the error `unreadable` of a front matter past one of the engine's limits (`frontmatter.FrontmatterLimit`): the
    file, the limit and the way out. The skill or instruction file holding it is not judged, so the scan is incomplete
    (exit 2); an unread front matter is never a finding."""
    return Notice("unreadable", path, f"{error.detail}; not read, so the scan is incomplete: {way_out}")


# 1.22.0 (P6-4 spec 6.7.3): the way out of a text file over the engine's read limit. The command and `scan --user` stop at the
# same 10 MiB before the engine sees a file, so only a later path into the engine can reach it.
TEXT_WAY_OUT = "make the file smaller, or leave it out with `exclude` in .spellwarden/config.yml"


def text_refused(error: TextLimit, path: str) -> Notice:
    """1.22.0 (P6-4 spec 6.7.3): the error `unreadable` of a text file over the engine's read limit (`package.TextLimit`): the
    file, its size and the way out. The skill or instruction file holding it is not judged, so the scan is incomplete (exit 2)."""
    return Notice("unreadable", path, f"{error}; not read, so the scan is incomplete: {TEXT_WAY_OUT}")


# 1.33.0 (skill recall spec 10.2, 12): the way out of a container or a bytecode cache the engine does not read, for `scan`
# (a reviewed narrowing, `exclude`) and for `scan --user` (which reads no settings file: remove the file or the skill)
CONTENT_WAY_OUT = ("replace the file with plain files a reviewer can read, or leave it out with `exclude` in "
                   ".spellwarden/config.yml")
CONTENT_USER_WAY_OUT = "remove the file, or remove the skill if it is not used"
BYTECODE_WAY_OUT = ("delete the compiled file (a newer scanner reads it), or leave it out with `exclude` in "
                    ".spellwarden/config.yml")
BYTECODE_USER_WAY_OUT = "delete the compiled file (a newer scanner reads it), or remove the skill if it is not used"


def content_way_out(limit: str, *, user: bool = False) -> str:
    """The way out of a `ContentLimit` (spec 12's "Way out" column: `scan`; `scan --user`)."""
    if limit == "bytecode_version":
        return BYTECODE_USER_WAY_OUT if user else BYTECODE_WAY_OUT
    return CONTENT_USER_WAY_OUT if user else CONTENT_WAY_OUT


def content_refused(error: ContentLimit, path: str, *, user: bool = False) -> Notice:
    """1.33.0 (skill recall spec 10.2): the error `unreadable` of a container or cache the engine did not read (`ContentLimit`):
    the file, the member being read, the limit by name, the facts known before it and the way out (`user`: `scan --user`'s). The
    skill is not judged, so the scan is incomplete (exit 2); unread content never looks like a pass."""
    known = f"; known: {'; '.join(error.known)}" if error.known else ""
    return Notice("unreadable", path, f"{error} (limit {error.limit}){known}; not read, so the scan is incomplete: "
                                      f"{content_way_out(error.limit, user=user)}")


# 1.24.0 (speed and deadline spec 10.4): the way out of a scan that reached `--time-limit`; the clause names a file or `a file`
TIME_WAY_OUT = "split the content, leave {} out with `exclude` in .spellwarden/config.yml, or raise --time-limit"


def time_refused(error: TimeLimit, path: str, *, kind: str = "skill", file: str | None = None) -> Notice:
    """1.24.0 (speed and deadline spec 10.4): the error `time_limit` of a package the engine did not finish (`TimeLimit`): the
    skill or instruction file (`path`, `kind` `skill` or `instructions`), the file being read when the limit was reached (`file`,
    as written in the repository; `error.path` when not given) and the way out. Nothing of the package was judged, so the scan is
    incomplete (exit 2); an unread package is never a finding. Three forms: a file named, the limit reached before the package
    was read, and the limit reached between two steps of judging it."""
    what = "this instruction file" if kind == "instructions" else "this skill"
    named = file if file is not None else error.path
    lead = "the scan's time limit was reached"
    if named is not None:
        return Notice("time_limit", path, f"{lead} while reading {named}; {what} was not judged, so the scan is incomplete: "
                                          + TIME_WAY_OUT.format("the file"))
    when = "before this skill was read" if error.stage == "before" else "while judging this skill"
    if kind == "instructions":
        when = when.replace("this skill", "this instruction file")
    return Notice("time_limit", path,
                  f"{lead} {when}; it was not judged, so the scan is incomplete: " + TIME_WAY_OUT.format("a file"))


def program_unread(path: str) -> Notice:
    """1.49.0: the error `unreadable` of a program that was too large or too dense to be searched for a decoded and run payload.
    The findings of the rest of the skill are kept."""
    return Notice("unreadable", path, "too large or too dense a program to be searched for a decoded and run payload, so the "
                                      "scan is incomplete: split it, or leave it out with `exclude` in .spellwarden/config.yml")


def parser_refused(error: ParserUnavailable, path: str, *, kind: str = "skill") -> Notice:
    """1.34.0 (text reading model spec 3.1, D72): the error `parser_unavailable` of a package the engine could not read because a
    grammar did not load. It is Spellwarden's own fault and never a pass: the scan is incomplete (exit 2) and the message says
    what failed and the way out."""
    what = "this instruction file" if kind == "instructions" else "this skill"
    member = getattr(error, "member", None)  # r0:F10: the engine names a container member as the container and the member
    named = f" to read {error.path}" + (f" (member {member})" if member else "") if error.path else ""
    message = (f"the {error.grammar} grammar{named} could not be loaded ({error.cause}); {what} was not judged, so the scan is "
               "incomplete: reinstall the scanner with its dependencies (pip install --force-reinstall spellwarden)")
    return Notice("parser_unavailable", path, message)


def fault(error: Exception, path: str, *, kind: str = "skill") -> Notice:
    """2.0.0: the error `crash` of a skill, an instruction file or a configuration file a rule could not judge because of a fault
    of its own. The rest of the scan goes on, and is incomplete (exit 2): what no rule finished is never a pass."""
    what = {"skill": "this skill", "instructions": "this instruction file"}.get(kind, "this configuration file")
    return Notice("crash", path, f"internal error: {type(error).__name__}: {str(error)[:300]}; {what} was not "
                                 "judged, so the scan is incomplete: please report it at https://github.com/spellwarden-ai/spellwarden/issues")


def judged_documents(documents: list[ConfigDocument], judge: Callable[[list[ConfigDocument]], object],
                     errors: list[Notice]) -> tuple[list[ConfigDocument], object | None]:
    """2.0.0: `judge` over all documents at once, as the rules expect them. When a rule fails, the documents that fail alone are
    named in `errors` and the others are judged together; None when nothing could be judged."""
    try:
        return documents, judge(documents)
    except Exception:  # noqa: BLE001 -- whatever it was, it must not take the other files with it
        pass
    sound = []
    for document in documents:
        try:
            judge([document])
            sound.append(document)
        except Exception as exc:  # noqa: BLE001
            errors.append(fault(exc, document.path, kind="configuration"))
    try:
        return sound, judge(sound) if sound else None
    except Exception as exc:  # noqa: BLE001 -- each is sound alone and they fail together: none of them is judged
        errors.extend(fault(exc, document.path, kind="configuration") for document in sound)
        return [], None


MAX_REFUSED = 5  # files of closed folders the engine refuses one by one; then the skill is judged without any of them


def _with_closed(skill: SkillPackage, own: SkillScanResult | None, judge: Callable[[SkillPackage], SkillScanResult],
                 errors: list[Notice], way_out: str, user: bool) -> SkillScanResult:
    """2.2.0: the verdict on a skill with files of its closed folders (`closed_folders`), which never cost it a finding on its own
    files: one that the engine refuses is an error and the rest is judged, and where the time ran out, findings were cut off or
    rules of the organisation did not finish, the skill's own are those of a scan without these files. `own` is that scan, when
    it was made already. A refusal of the skill's own files is raised as before."""
    if not skill.closed:
        return own or judge(skill)
    rest = skill
    for count in range(MAX_REFUSED + 1):
        try:
            result = judge(rest)
            break
        except Exception as exc:  # noqa: BLE001 -- the kinds are told apart below, and any other is raised by the second scan
            path = getattr(exc, "path", None)
            if not rest.closed:
                raise
            if path not in rest.closed or count == MAX_REFUSED - 1 or (own is not None and isinstance(exc, TimeLimit)):
                own = own or judge(skill.without(skill.closed))  # raises what is wrong with the skill itself
                errors.append(_closed_refused(exc, path if path in rest.closed else skill.path, way_out, user))
                if not isinstance(exc, TimeLimit) and (left := rest.closed - {path}):
                    errors.append(Notice("unreadable", skill.path, f"{len(left):,} more files in the folders of this "
                                         "skill that the listing leaves out were not judged for that reason"))
                return own
            errors.append(_closed_refused(exc, path, way_out, user))
            rest = rest.without({path})
            if own is not None and not rest.closed:
                return own
    held = tuple(finding for finding in result.findings if finding.location.path in rest.closed)
    if not (result.truncated and held) and not (rest.closed and result.org_rules_incomplete):
        return result  # nothing was cut off, or none of these files took the place of a finding of the skill's own
    own = own or judge(skill.without(skill.closed))
    cut = len(result.findings) + result.truncated - len(own.findings) - len(held)
    return dataclasses.replace(result, findings=(*own.findings, *held), truncated=max(cut, own.truncated, 0))


def _usual_results(found: Discovery, judge: Callable[[SkillPackage], SkillScanResult], errors: list[Notice],
                   way_out: str) -> list[tuple[SkillPackage, SkillScanResult]]:
    """2.3.0: the verdicts of a scan without the setting `dependency_folders` on the skills below which the setting had something
    read (`Discovery.usual_skills`). One that the engine refuses is refused there too, and has its error here."""
    results = []
    for skill in found.usual_skills:
        try:
            results.append((skill, _with_closed(skill, None, judge, errors, way_out, False)))
        except TimeLimit as exc:
            errors.append(_closed_refused(exc, skill.path, way_out, False))
        except Exception:  # noqa: BLE001 -- the scan of the skill with its folders names what is wrong with it
            continue
    return results


def _same(finding: Finding) -> tuple[object, ...]:
    return finding.rule_id, finding.location, finding.fingerprint


def one_row_each(found: Discovery, findings: Sequence[ReportFinding]) -> tuple[list[ReportFinding], dict[tuple, list[str]]]:
    """2.3.0: a file in the package of a skill can also be one of a skill inside it which only the setting `dependency_folders`
    finds. It belongs to the skill around it, so of a finding that both have, with the same rule, location and fingerprint, the
    inner skill's row goes, unless it is the more severe one. Returns the rows that stay, and by finding the skills whose row
    went (`with_every_row`)."""
    skills = {skill.path: skill for skill in found.skills}
    if not any(skill.added for skill in found.skills):
        return list(findings), {}

    def rank(row: ReportFinding) -> tuple[int, int]:
        return SEVERITY_RANK[row.finding.severity], SEVERITY_RANK[row.finding.fail_severity()]

    around: dict[tuple[object, ...], list[ReportFinding]] = {}
    for row in findings:
        skill = skills.get(row.item)
        if skill is not None and not skill.added and row.finding.location.path in skill.files:
            around.setdefault(_same(row.finding), []).append(row)
    kept: list[ReportFinding] = []
    gone: dict[tuple, list[str]] = {}
    for row in findings:
        skill = skills.get(row.item)
        if skill is not None and skill.added and any(
                (other.item == "." or row.item.startswith(other.item + "/")) and all(map(int.__le__, rank(other), rank(row)))
                for other in around.get(_same(row.finding), ())):
            gone.setdefault(_same(row.finding), []).append(row.item)
        else:
            kept.append(row)
    return kept, gone


def with_every_row(findings: Iterable[ReportFinding], gone: Mapping[tuple, Iterable[str]]) -> list[ReportFinding]:
    """`findings` with the rows back that `one_row_each` took, for what is said of each skill by itself: its verdict, the review
    of a model, and a statement."""
    rows, left = list(findings), dict(gone)
    return rows + [dataclasses.replace(row, item=item) for row in rows for item in left.pop(_same(row.finding), ())]


def _add_missing(findings: list[ReportFinding],
                 usual: Iterable[tuple[Sequence[ReportFinding], Collection[str] | None]]) -> list[ReportFinding]:
    """2.3.0: adds to `findings` those of `usual`, a scan without the setting `dependency_folders`, that it lacks or has only
    milder, and returns the ones that are new. What only the setting adds can push a finding past a limit, and a file can be
    judged with a skill that only the setting finds, whose page says other things of it. `usual` holds the findings of each item
    and the files that are its own (None: all of them): a finding on one of these belongs to the item, and any other is in the
    report already when another item has it with the same fingerprint, which is what a baseline knows it by."""
    held: dict[tuple[object, ...], list[ReportFinding]] = {}
    for row in findings:
        held.setdefault(_same(row.finding), []).append(row)
    new: list[ReportFinding] = []
    replaced: set[int] = set()
    for rows, own in usual:
        for row in rows:
            others = held.setdefault(_same(row.finding), [])
            rank = SEVERITY_RANK[row.finding.fail_severity()]
            if any(SEVERITY_RANK[other.finding.fail_severity()] <= rank and (
                    other.item == row.item or own is not None and row.finding.location.path not in own) for other in others):
                continue
            milder = next((other for other in others if other.item == row.item), None)
            if milder is None:
                new.append(row)
            else:
                replaced.add(id(milder))
                others.remove(milder)
            findings.append(row)
            others.append(row)
    if replaced:
        findings[:] = [row for row in findings if id(row) not in replaced]
    return new


def _keep_usual(found: Discovery, usual: Sequence[tuple[SkillPackage, SkillScanResult]],
                judge: Callable[[InstructionFile], SkillScanResult], findings: list[ReportFinding], cut: dict[str, int],
                errors: list[Notice]) -> None:
    """2.3.0: adds to `findings` what a scan without the setting `dependency_folders` finds on a skill (`usual`) or on an
    instruction file that lies in a skill only the setting finds or completes, and that is missing there. Such a file is that
    skill's, so the finding is too. `cut`, the findings on each skill that were not kept, loses those that are back."""
    rows: list[tuple[list[ReportFinding], Collection[str]]] = []
    for skill, result in usual:
        errors.extend(program_unread(skill.as_written(path)) for path in result.programs_unread)
        rows.append(([ReportFinding(_as_written(skill, finding), skill.path) for finding in result.findings], skill.files))
    for path, file in found.usual_instructions:
        try:
            rows.append(([ReportFinding(finding, path) for finding in judge(file).findings], ()))
        except Exception:  # noqa: BLE001 -- the skill it lies in was refused, or was judged with it: both are said
            continue
    new = _add_missing(findings, rows)
    judged = {skill.path: skill for skill in found.skills}
    back = Counter(row.item for row in new if row.finding.location.path in judged[row.item].files
                   or row.finding.location.path in judged[row.item].caches)
    for skill, result in usual:
        cut[skill.path] = max(cut.get(skill.path, 0) - back[skill.path], result.truncated)


def _closed_refused(exc: Exception, path: str, way_out: str, user: bool) -> Notice:
    if isinstance(exc, TimeLimit):
        return Notice("time_limit", path, "the scan's time limit was reached while judging files in the folders that the listing "
                                          "leaves out; the skill's own files were judged without them, and the scan is "
                                          "incomplete: " + TIME_WAY_OUT.format("the file"))
    if isinstance(exc, FrontmatterLimit):
        return frontmatter_refused(exc, path, way_out)
    if isinstance(exc, ContentLimit):
        return content_refused(exc, path, user=user)
    if isinstance(exc, TextLimit):
        return text_refused(exc, path)
    if isinstance(exc, ParserUnavailable):
        return parser_refused(exc, path)
    return fault(exc, path)


def engine_findings(found: Discovery, rules: RuleSet, notices: list[Notice], errors: list[Notice] | None = None, *,
                    org_budget: Callable[[], OrgRuleBudget] | None = None,
                    way_out: str = FRONTMATTER_WAY_OUT, refused: dict[str, str] | None = None,
                    text_limited: set[str] | None = None, deadline: Deadline | None = None,
                    time_limited: set[str] | None = None, reviewed: bool = True,
                    content_limited: dict[str, str] | None = None, user: bool = False,
                    package_sources: tuple[str, ...] = (), model_hosts: tuple[str, ...] = ()) -> list[ReportFinding]:
    """The engine once per skill (only that package's files, under scan-root keys, so finding paths are scan-root
    paths), once per instruction file and once for every configuration document that parsed or was truncated (spec 5.5, 6.5).
    In connected mode `org_budget` gives each package a time budget for the org rules; a rule that did not finish is the error
    `org_rules_incomplete` (O3 spec 6.5). A package with a front matter past one of the engine's limits is not judged: the
    error `unreadable` names the file and `way_out`, the caller's way out (1.19.0, `frontmatter_refused`), and `refused`, when
    given, maps the path of each package so refused (a skill or an instruction file) to the scan-root path of the file named.
    `deadline` (1.24.0) is the scan's `deadline.Deadline`, passed to every package: one the engine could not finish in time is the
    error `time_limit` (`time_refused`), is not judged, and is added to `refused` and, when given, `time_limited`; every package
    after it is named too, since the deadline has passed when its turn comes. `reviewed` (1.32.0, reviewed lines spec 2026-12-07
    section 5.5) is `Settings.reviewed`, passed to every `scan_skill_package` call: False marks no finding. 1.33.0 (skill recall
    spec 10.2): a package with a container or a cache the engine did not read (`ContentLimit`) is not judged; the error names
    the limit and the way out of `scan`, or of `scan --user` with `user`, and `content_limited`, when given, maps the package to
    the limit (never `text_limited`: the analyzer names each limit in its own words). 1.34.0 (engine 1.34.0 spec 5):
    `package_sources` is `Settings.package_sources`, passed to every skill and instruction file scan; a grammar that cannot be
    loaded (`ParserUnavailable`) is the error `parser_unavailable` and the package is not judged. 2.0.0: `model_hosts` is
    `Settings.model_hosts`, passed with `user` to the scan of the configuration documents. The files that are not clean UTF-8 are
    named in one notice, the last, for every package together; the engine's own, one for each package, is left out."""
    from spellwarden_cli import connected

    findings: list[ReportFinding] = []
    not_clean: set[str] = set()
    refused_to = errors if errors is not None else notices
    refused = refused if refused is not None else {}

    def judge(skill: SkillPackage, until: Deadline | None = deadline) -> SkillScanResult:
        return scan_skill_package(
            skill.judged_files(), rules, root="" if skill.path == "." else skill.path,
            executable_paths=skill.engine_executable(), nested_roots=skill.nested, markdown_paths=skill.markdown,
            reviewed=reviewed, on_disk=skill.on_disk, package_sources=package_sources, unlisted=frozenset(skill.caches),
            vendored=skill.vendored, source_times=skill.source_times,
            **({"org_rule_budget": org_budget()} if org_budget is not None else {}),
            **({"deadline": until} if until is not None else {}))

    def judge_instructions(file: InstructionFile, until: Deadline | None = deadline) -> SkillScanResult:
        # 1.13.0: one file, scanned as an instruction file (every skill rule but the two about the SKILL.md metadata);
        # `markdown_paths` makes a `.mdc` rule, `.cursorrules` and `.windsurfrules` read as Markdown. 1.28.0: its executable bit
        # too, as skills pass theirs, so one with a `#!` first line is read as a script
        return scan_skill_package({file.path: file.content}, rules, root="", kind="instructions",
                                  markdown_paths=frozenset({file.path}),
                                  executable_paths=frozenset({file.path}) if file.executable else frozenset(),
                                  reviewed=reviewed, package_sources=package_sources,
                                  **({"org_rule_budget": org_budget()} if org_budget is not None else {}),
                                  **({"deadline": until} if until is not None else {}))

    # 2.2.0: under a time limit the own files of every skill come first, and the files of closed folders have what is left.
    # 2.3.0: what only the setting `dependency_folders` finds comes behind the rest, the skills and the instruction files
    first = deadline is not None or org_budget is not None
    results: list[tuple[SkillPackage, SkillScanResult]] = []
    for skill in sorted(found.skills, key=lambda one: one.added):
        # a case variant of SKILL.md is read under the engine's SKILL.md key and reported as written (spec 6.5)
        try:
            result = (judge(skill.without(skill.closed)) if first
                      else _with_closed(skill, None, judge, refused_to, way_out, user))
        except FrontmatterLimit as exc:
            refused[skill.path] = skill.as_written(exc.path) if exc.path else skill.path
            refused_to.append(frontmatter_refused(exc, refused[skill.path], way_out))
            continue
        except ContentLimit as exc:  # before `TextLimit`, which it subclasses (D23)
            refused[skill.path] = skill.as_written(exc.path)
            if content_limited is not None:  # review r1 F23: the analyzer names the content limit, not a text limit
                content_limited[skill.path] = exc.limit
            refused_to.append(content_refused(exc, refused[skill.path], user=user))
            continue
        except TextLimit as exc:
            refused[skill.path] = skill.as_written(exc.path)
            if text_limited is not None:  # review r0:F1: the analyzer names the read limit, not a front matter
                text_limited.add(skill.path)
            refused_to.append(text_refused(exc, refused[skill.path]))
            continue
        except TimeLimit as exc:
            refused[skill.path] = skill.as_written(exc.path if exc.path else skill.engine_key())
            if time_limited is not None:
                time_limited.add(skill.path)
            refused_to.append(time_refused(exc, skill.path, file=skill.as_written(exc.path) if exc.path else None))
            continue
        except ParserUnavailable as exc:
            refused[skill.path] = skill.as_written(exc.path) if exc.path else skill.path
            refused_to.append(parser_refused(exc, skill.path))
            continue
        except Exception as exc:  # noqa: BLE001 -- 2.0.0: a fault in one rule names this skill, and the others are judged
            refused[skill.path] = skill.path
            refused_to.append(fault(exc, skill.path))
            continue
        results.append((skill, result))
    until = deadline
    if deadline is not None and found.instruction_files:  # these are still to be judged: half of the time is theirs
        now = deadline.clock()
        until = dataclasses.replace(deadline, at=now + (deadline.at - now) / 2)
    said: list[Notice] = []
    usual = _usual_results(found, lambda some: judge(some, until), said, way_out)
    cut: dict[str, int] = {}  # the findings on a skill that were not kept
    for skill, result in results:
        if first and skill.closed:
            result = _with_closed(skill, result, lambda some: judge(some, until), refused_to, way_out, user)
        if result.org_rules_incomplete and errors is not None:
            errors.append(connected.org_rules_incomplete_error(result.org_rules_incomplete, skill.path))
        refused_to.extend(program_unread(skill.as_written(path)) for path in result.programs_unread)
        findings.extend(ReportFinding(_as_written(skill, finding), skill.path) for finding in result.findings)
        notices.extend(Notice(notice.code, notice.path or skill.path, notice.message) for notice in result.notices
                       if notice.code != NOT_CLEAN)
        not_clean.update(skill.as_written(path) for path in result.not_clean_utf8)
        cut[skill.path] = result.truncated
    if usual or found.usual_instructions:
        _keep_usual(found, usual, lambda file: judge_instructions(file, until), findings, cut, said)
        told = {(one.code, one.path) for one in (*notices, *refused_to)}
        refused_to.extend(error for error in said if (error.code, error.path) not in told)
    notices.extend(Notice("findings_truncated", path, f"{count} more findings were not kept")
                   for path, count in cut.items() if count)
    for instruction in sorted(found.instruction_files, key=lambda file: file.path in found.added):
        try:
            result = judge_instructions(instruction)
        except FrontmatterLimit as exc:
            refused[instruction.path] = exc.path or instruction.path
            refused_to.append(frontmatter_refused(exc, refused[instruction.path], way_out))
            continue
        except ContentLimit as exc:  # 1.33.0: an instruction file is text, but a refusal of the engine is named as it is
            refused[instruction.path] = exc.path
            if content_limited is not None:
                content_limited[instruction.path] = exc.limit
            refused_to.append(content_refused(exc, refused[instruction.path], user=user))
            continue
        except TextLimit as exc:
            refused[instruction.path] = exc.path
            if text_limited is not None:
                text_limited.add(instruction.path)
            refused_to.append(text_refused(exc, refused[instruction.path]))
            continue
        except TimeLimit as exc:
            refused[instruction.path] = exc.path or instruction.path
            if time_limited is not None:
                time_limited.add(instruction.path)
            refused_to.append(time_refused(exc, instruction.path, kind="instructions"))
            continue
        except ParserUnavailable as exc:
            refused[instruction.path] = exc.path or instruction.path
            refused_to.append(parser_refused(exc, instruction.path, kind="instructions"))
            continue
        except Exception as exc:  # noqa: BLE001 -- as for a skill
            refused[instruction.path] = instruction.path
            refused_to.append(fault(exc, instruction.path, kind="instructions"))
            continue
        if result.org_rules_incomplete and errors is not None:
            errors.append(connected.org_rules_incomplete_error(result.org_rules_incomplete, instruction.path))
        refused_to.extend(program_unread(path) for path in result.programs_unread)
        findings.extend(ReportFinding(finding, instruction.path) for finding in result.findings)
        # verification r7 AA18: the notices of the build (`text_read_with_errors`, `binary_named_as_text`), as for a skill
        notices.extend(Notice(notice.code, notice.path or instruction.path, notice.message) for notice in result.notices
                       if notice.code != NOT_CLEAN)
        not_clean.update(result.not_clean_utf8)
        if result.truncated:
            notices.append(Notice("findings_truncated", instruction.path, f"{result.truncated} more findings were not kept"))
    judged = [document for document in found.documents if document.error in (None, "truncated")]
    usual_documents = [document for document in judged if document.path not in found.added]
    alone = None  # 2.3.0: the verdict on the documents that a scan without the setting `dependency_folders` lists

    def judge_config(some: list[ConfigDocument]) -> ConfigScanResult:
        return scan_agent_config(some, rules, model_hosts=model_hosts, user=user, package_sources=package_sources)

    if usual_documents and len(usual_documents) < len(judged):
        _judged, alone = judged_documents(usual_documents, judge_config, [])
    on_files: list[ReportFinding] = []
    left_out = 0
    if judged:
        judged, result = judged_documents(judged, judge_config, refused_to)
        if judged:
            on_files = [ReportFinding(finding, finding.location.path) for finding in result.findings]
            left_out = result.truncated
    if alone is not None:
        back = _add_missing(on_files, [([ReportFinding(finding, finding.location.path) for finding in alone.findings], None)])
        left_out = max(left_out - len(back), alone.truncated)
    if judged:
        accepted = accepted_hosts(judged, model_hosts)
        if accepted:
            named = ", ".join(f"{host} ({count})" for host, count in sorted(accepted.items()))
            notices.append(Notice("model_hosts_accepted", "", "SW-CFG-016 does not report these hosts, which your settings name "
                                                              f"as the organisation's own for model traffic: {named}"))
    findings.extend(on_files)
    if left_out:
        notices.append(Notice("findings_truncated", "", f"{left_out} more configuration findings were not kept"))
    # 1.31.0 (spec 6.5, D38): the servers declared in framework code, in a call of their own, so the findings, caps and order of
    # the configuration files above do not change; a finding's item is the entry's `mcp-server` item, since a source file is none
    code = [document for document in found.code_documents if document.error in (None, "truncated")]
    if code:
        code, result = judged_documents(code, lambda some: scan_agent_config(some, rules, package_sources=package_sources),
                                        refused_to)
    if code:
        shared = shared_line_items(code, rules)
        findings.extend(ReportFinding(finding, code_item(code, finding, shared)) for finding in result.findings)
        if result.truncated:
            notices.append(Notice("findings_truncated", "", f"{result.truncated} more findings on MCP servers declared in "
                                                            "framework code were not kept"))
    notices.extend(guard_notices([*judged, *code]))
    if not_clean:
        notices.append(Notice(NOT_CLEAN, "", not_clean_message(not_clean)))
    return findings


GUARD_NOT_READ = ("starts spellwarden guard in a form the scanner does not read through (through another program, from a shell "
                  "or under another spelling of its name), so the command after its -- is not judged; write it as a guard "
                  "line: the command spellwarden itself (any path), then guard --item ITEM [--lock PATH] -- COMMAND [ARG]...")


def guard_notices(documents: Sequence[ConfigDocument]) -> list[Notice]:
    """1.31.0 review m5: one `guard_not_read` notice per server entry that `guardline.hidden_guard` recognises. The
    configuration rules judge such an entry as written (D34) and never read the command behind the guard, so the scan says
    so rather than look clean."""
    return [Notice("guard_not_read", f"{document.path}#{server.name}", GUARD_NOT_READ)
            for document in documents for server in document.servers
            if server.command and hidden_guard(server.command, server.args)]


def shared_line_items(documents: Sequence[ConfigDocument], rules: RuleSet) -> dict[tuple[str, str], str]:
    """`(rule id, fingerprint) -> item` for the findings of the servers that share a line with another server of their file
    (`[new A({...}), new A({...})]` on one line, review F8): each such server is judged alone, and a finding's fingerprint, which
    holds the server's name, says which of them it is. Servers alone on their line need nothing: their line names them."""
    found: dict[tuple[str, str], str] = {}
    for document in documents:
        lines = Counter(server.line for server in document.servers)
        for server in document.servers:
            if lines[server.line] > 1:
                alone = scan_agent_config([dataclasses.replace(document, servers=(server,))], rules)
                for finding in alone.findings:
                    found[(finding.rule_id, finding.fingerprint)] = f"{document.path}#{server.name}"
    return found


def code_item(documents: Sequence[ConfigDocument], finding: Finding,
              shared: Mapping[tuple[str, str], str] | None = None) -> str:
    """The `mcp-server` item `<file>#<name>` of the entry a finding on framework code stands at: the entry of its document whose
    line is the finding's line, or, for servers that share a line, the one `shared` (`shared_line_items`) names by the finding's
    fingerprint (spec 6.5; review F8: the first in file order took every finding of that line)."""
    if shared and (finding.rule_id, finding.fingerprint) in shared:
        return shared[(finding.rule_id, finding.fingerprint)]
    for document in documents:
        if document.path == finding.location.path:
            for server in document.servers:
                if server.line == finding.location.line:
                    return f"{document.path}#{server.name}"
    return finding.location.path


LINT_GUIDE_URL = ("https://spellwarden.ai/docs/activation-checks?utm_source=scanner&utm_medium=cli"
                  "&utm_campaign=description-lint")


def skill_lint(found: Discovery, refused: Mapping[str, str] | None = None) -> tuple[SkillLint, ...] | None:
    """Phase 4 batch B spec 11.4: the description lint over every skill of the scan together (SW-LINT-004 compares siblings),
    one entry per skill in path order with at most `lint.MAX_NOTES_PER_SKILL` notes and the count left out; None when the
    scan found no skill, so a report without skills is unchanged. A skill whose front matter was not read (1.19.0, the error
    `unreadable` of `engine_findings`, which lists it in `refused`, whichever file of the package it was) is left out; None
    when no skill is left."""
    if not found.skills:
        return None
    metas = []
    skill_files = {skill.path: skill.as_written(skill.engine_key()) for skill in found.skills}  # r0:F2: as written
    for skill in found.skills:
        if refused is not None and skill.path in refused:
            continue
        try:
            metadata = metadata_of(skill.engine_files(), "" if skill.path == "." else skill.path)
        except FrontmatterLimit:
            continue
        # 1.30.0 (engine 1.30.0 spec 5.20, D1): the SKILL.md bytes as the scan read them, so identical copies form one lint group
        skill_md = skill.engine_files().get(skill.engine_key())
        digest = hashlib.sha256(skill_md).hexdigest() if skill_md is not None else None
        metas.append(SkillMeta(skill.path, metadata.name, metadata.description, digest))
    if not metas:
        return None
    notes, left_out = lint.counted(metas)
    by_path: dict[str, list] = {}
    for note in notes:
        by_path.setdefault(note.path, []).append(note)
    return tuple(SkillLint(meta.path, tuple(by_path.get(meta.path, ())), left_out.get(meta.path, 0), skill_files[meta.path])
                 for meta in sorted(metas, key=lambda meta: meta.path))


def lint_notice(entries: tuple[SkillLint, ...]) -> Notice:
    """The notice of the description lint (spec 11.4, 4.10): how many notes on how many skills, that they never change the
    exit code, and the guide."""
    count = sum(len(entry.notes) + entry.left_out for entry in entries)
    with_notes = sum(1 for entry in entries if entry.notes or entry.left_out)
    notes = "note" if count == 1 else "notes"
    skills = "skill" if len(entries) == 1 else "skills"
    return Notice("description_lint", "", f"Description lint: {count} {notes} on {with_notes} of {len(entries)} {skills}, "
                  f"informational, never changing the exit code. What each check means: {LINT_GUIDE_URL}")


def _as_written(skill: SkillPackage, finding: Finding) -> Finding:
    path = skill.as_written(finding.location.path)
    if path == finding.location.path:
        return finding
    return dataclasses.replace(finding, location=dataclasses.replace(finding.location, path=path))


_EXPIRED = re.compile(r"\((?P<fingerprint>[0-9a-f]{12})\) expired on (?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2});")


def apply_reviewed(findings: list[ReportFinding], declined: frozenset[str] = frozenset()) -> list[ReportFinding]:
    """1.32.0 (reviewed lines spec 2026-12-07 section 5.5 step 3): after the baseline, every open row whose finding carries the
    reviewed-line mark of an eligible rule (`reviewed.eligible`), for an entry not in `declined` (the organisation's declines,
    connected mode only), is accepted by Spellwarden's review: suppressed, with `baseline` left None. A row the baseline accepted
    keeps that acceptance; a declined row stays open, so the run fails on it as the dashboard shows it. Idempotent. The notices
    are left as they are: `reword_expired` rewords the reports' copy after the upload (engine review finding 1).

    2.0.0: a declined row is judged at least at its rule's own severity, as the dashboard judges it. The rule may grade such a
    line lower by how it reads; the organisation has read it and said no."""
    from spellwarden_scan import reviewed

    kept: list[ReportFinding] = []
    for row in findings:
        finding, mark = row.finding, row.finding.reviewed
        if mark is None or not reviewed.eligible(finding.rule_id, finding.malicious_indicator):
            kept.append(row)
        elif mark.id in declined:
            kept.append(dataclasses.replace(row, finding=_at_least_own(finding)))
        else:
            kept.append(row if row.suppressed else dataclasses.replace(row, suppressed=True, baseline=None))
    return kept


def _at_least_own(finding: Finding) -> Finding:
    """`finding` judged at least at its rule's own severity; one shown milder than it is judged keeps what it shows."""
    rule, judged = RuleSet.baseline().get(finding.rule_id), finding.fail_severity()
    if rule is None or SEVERITY_RANK[rule.severity_default] >= SEVERITY_RANK[judged]:
        return finding
    if judged != finding.severity:
        return dataclasses.replace(finding, lowered_from=rule.severity_default)
    return dataclasses.replace(finding, severity=rule.severity_default, lowered_from=None)


def reword_expired(findings, notices) -> list[Notice]:
    """1.32.0 (reviewed lines spec 2026-12-07 section 5.5): `notices` with the `baseline_expired` notice of each row Spellwarden's
    review accepted reworded to say the review keeps it accepted. Applied to the report after the upload, so the upload body
    carries the baseline's own words and no entry id (engine review finding 1); linear: the expired notices are indexed once by
    path and fingerprint prefix (finding 3)."""
    index: dict[tuple[str, str], int] = {}
    for position, notice in enumerate(notices):
        found = _EXPIRED.search(notice.message) if notice.code == "baseline_expired" else None
        if found is not None:
            index.setdefault((notice.path, found["fingerprint"]), position)
    if not index:
        return list(notices)
    reworded = list(notices)
    for row in findings:
        if not row.accepted_by_review:
            continue
        finding = row.finding
        position = index.get((finding.location.path, finding.fingerprint[:12]))
        if position is None:
            continue
        notice = notices[position]
        found = _EXPIRED.search(notice.message)
        if found is None or not notice.message.startswith(f"The acceptance of {finding.rule_id} "):
            continue
        reworded[position] = Notice("baseline_expired", notice.path,
                                    f"The baseline entry {found['fingerprint']} expired on {found['date']}; the finding is a "
                                    f"reviewed line ({finding.reviewed.id}) and stays accepted by Spellwarden's review; "
                                    "--no-reviewed counts it.")
    return reworded


def _without_the_base(options: ScanOptions, context: CiContext | None) -> list[Notice]:
    """1.47.0: `delegation.without_the_base` on a request whose base revision cannot be read. The notices of `options.revision`
    say so, unless the command names both the settings file and the baseline: they are about neither file then, and the base
    revision is asked for here, only when there is something to say."""
    said = options.revision is not None and any(notice.code == "base_unavailable" for notice in options.revision.notices)
    if not said and (options.config is None or options.baseline is None):
        return []
    notices = delegation.without_the_base(options.root)
    if said or not notices:
        return notices
    from spellwarden_cli import ci

    source = ci.revision_source(options.root, context or options.context or ci.detect(options.env), config=True, baseline=False,
                                env=options.env)
    return notices if any(notice.code == "base_unavailable" for notice in source.notices) else []


def apply_baseline(options: ScanOptions, findings: list[ReportFinding], notices: list[Notice], errors: list[Notice], *,
                   base_gate: bool = False, organisation_policy: bool = False) -> list[ReportFinding]:
    """Spec 6.7: findings that a valid, current entry accepts are suppressed; an invalid entry or an unusable
    file is an error (exit 2) and suppresses nothing. The default file is read where `options.revision` says (on a
    pull or merge request, the base revision, D35); a `--baseline` file from the working tree, as the operator named it.
    `base_gate` (a connected request, O3 spec 6.6): the findings of the registry gate are accepted by the base
    revision's baseline only, so a `--baseline` file never accepts them (notice `reg_baseline_from_base`). 1.47.0: with
    `organisation_policy`, those of the delegation rules go the same way, because the organisation's own policy gave them; those
    of the repository's policy are accepted as any other finding."""
    from spellwarden_cli import baseline  # here, not at the top: baseline's commands import this module

    relative = options.baseline or baseline.BASELINE_PATH
    read = options.revision.read if options.revision is not None and options.baseline is None else None
    try:
        loaded = baseline.load_baseline(options.root, relative, required=options.baseline is not None, read=read)
    except baseline.BaselineError as exc:
        errors.append(Notice("baseline_invalid", relative, str(exc)))
        return findings
    gate = [item for item in findings if item.finding.rule_id.startswith(baseline.REG_PREFIX)
            or (organisation_policy and item.finding.rule_id in DELEGATION_RULE_IDS)] if base_gate else []
    if not base_gate or options.baseline is None:  # the default file of a request is the base revision's already
        kept, more_notices, more_errors = baseline.apply(loaded, findings, as_of=options.as_of, name=relative)
        notices.extend(more_notices)
        errors.extend(more_errors)
        return kept
    # a request that names its own baseline file: the gate's findings are accepted by the base revision's default file
    from spellwarden_cli import ci

    of_the_policy = " and of the findings of the organisation's delegation policy (SW-A2A-020 to SW-A2A-023)"
    notices.append(Notice("reg_baseline_from_base", relative, f"On a pull or merge request, the acceptances of the registry "
                          f"gate's findings (SW-REG){of_the_policy if organisation_policy else ''} are read from the base "
                          f"revision's {baseline.BASELINE_PATH}, never from {relative}: the request cannot accept its own "
                          "findings."))
    context = options.context
    source = (ci.revision_source(options.root, context, config=False, baseline=True, env=options.env)
              if context is not None else None)
    try:
        base_loaded = baseline.load_baseline(options.root, baseline.BASELINE_PATH, read=source.read if source else None)
    except baseline.BaselineError as exc:
        errors.append(Notice("baseline_invalid", baseline.BASELINE_PATH, str(exc)))
        base_loaded = baseline.Baseline()
    others = [item for item in findings if item not in gate]
    kept, more_notices, more_errors = baseline.apply(loaded, others, as_of=options.as_of, name=relative)
    kept_gate, gate_notices, gate_errors = baseline.apply(base_loaded, gate, as_of=options.as_of, name=baseline.BASELINE_PATH)
    notices.extend([*more_notices, *gate_notices])
    errors.extend([*more_errors, *gate_errors])
    return [*kept, *kept_gate]


def check_lock(options: ScanOptions, found: Discovery, errors: list[Notice], *, probes: list[ProbeReport] | None = None,
               notices: list[Notice] | None = None) -> LockState:
    """Spec 6.6: under `--locked`, the computed lock is compared with `.spellwarden/lock.json`; an unreadable lock
    file is an error (exit 2). `probes` (1.15.0) are the probe phase's reports when the run probed, None when it did not:
    only then do the lock's `mcp-tools` pins take part, under `--locked` as a stale lock or `tools_not_compared` notices,
    without it as `tools_changed` notices, both appended to `notices`."""
    from spellwarden_cli import lockfile  # here, not at the top: lockfile's command imports this module

    read = options.staged.read if options.staged is not None else None  # 1.19.0: under --staged, the lock as staged
    if not options.locked:
        if probes is not None and notices is not None:
            notices.extend(lockfile.changed_pin_notices(options.root, probes, read=read))
        return LockState()
    try:
        return lockfile.compare_lock(options.root, lockfile.compute_lock(found), probes=probes, notices=notices, read=read,
                                     stdio=lockfile.stdio_servers(found))
    except lockfile.LockUnreadable as exc:
        errors.append(Notice("lock_unreadable", lockfile.LOCK_PATH, str(exc)))
        return LockState()


def follow_references(options: ScanOptions, found: Discovery, notices: list[Notice], deadline: Deadline | None) -> list | None:
    """2.0.0: what `--follow-references` fetched, None without it or on a pull or merge request from a fork or Dependabot, as for
    `--probe`: whoever opened it chose the addresses."""
    if not options.follow_references:
        return None
    from spellwarden_cli import ci, net, probing, references  # here, not at the top: only this option loads them

    context = options.context if options.context is not None else ci.detect(options.env)
    if context.is_request and (context.fork or context.dependabot):
        notices.append(Notice("references_fork_disabled", "", "--follow-references is off on a pull or merge request from a "
                                                              "fork or Dependabot: whoever opened it chose the addresses"))
        return None
    on_event = probing.event_logger(options.log)
    return references.follow(found, notices, make_fetcher=lambda: net.Fetcher(on_event=on_event), deadline=deadline)


def settings_location(options: ScanOptions, context: CiContext) -> str:
    """The settings file the `a2a` mapping came from, as findings on a remote agent name it (O4 spec 6.5): the base
    revision's `.spellwarden/config.yml` on a pull or merge request, else the `--config` file (relative to the scan root when
    it is inside it) or the default file."""
    from spellwarden_cli.settings import CONFIG_PATH

    if options.config is None or context.is_request:
        return CONFIG_PATH
    relative = os.path.relpath(os.path.abspath(options.config), options.root).replace(os.sep, "/")
    return relative if not relative.startswith("..") else os.path.basename(options.config)


def run_probes(options: ScanOptions, found: Discovery, rules: RuleSet, findings: list[ReportFinding], notices: list[Notice],
               org_budget: Callable[[], OrgRuleBudget] | None = None, *,
               remote: agents_module.RemotePhase | None = None, deadline: Deadline | None = None,
               keep_cards: bool = False, agents_apart: bool = False) -> list[ProbeReport]:
    """Spec 6.8: the opt-in probe phase. Off unless `probe` is set; off on a pull or merge request from a fork or
    Dependabot; private addresses only on a trusted run (`ci.private_probe_trusted`), whatever the flag says, and
    then only at the origins of the configured servers' and agents' URLs: a URL a probed server supplies, a `jku`, or a
    redirect that leaves the origin, gets the public-address rules (`net.Fetcher(private_origins=...)`).
    `run.scan` calls this before `apply_baseline`, so probe findings appended to `findings` are baselined there.

    O4 spec 6.5: the remote agents of `a2a.agents` and the key sets the repository's cards name are tasks of the same phase,
    under the same budget; `remote` receives the agents' reports and the key sets fetched. An agent that is not fetched (plain
    `http://`, `--probe` off, a fork) is reported as skipped with its reason. With `keep_cards` (1.47.0) those reports keep the
    address as listed and the parsed card, for the pass over a delegation policy. With `agents_apart` (1.47.0) the agents and the
    key sets are fetched beside the servers and not after them (`probing.run_combined`).

    `deadline` is the scan's (`--time-limit`). It shortens the time each server is judged for (`probing.judge_seconds`) and stops
    no connection: what the probe learns of a server's transport, authentication and tools counts also after it has passed."""
    from spellwarden_cli import a2a_probe, ci, net, probing  # here, not at the top, like the other seams

    remote = remote if remote is not None else agents_module.RemotePhase()
    context = options.context if options.context is not None else ci.detect(options.env)
    forked = context.is_request and (context.fork or context.dependabot)
    plan = a2a_probe.plan_remote(options.settings.a2a.agents, settings_location(options, context), probe=options.settings.probe,
                                 fork=forked, request=context.is_request, rules=rules, trust=remote.trust, keep_cards=keep_cards)
    remote.reports.extend(plan.reports)
    findings.extend(plan.findings)
    notices.extend(plan.notices)
    if not options.settings.probe:
        return []
    targets, skipped = probing.probe_targets(found)
    for report in skipped:
        notices.append(Notice("probe_skipped", report.item, "not probed (unresolved: the URL holds a ${...} reference)"))
    if forked:
        notices.append(Notice("probe_fork_disabled", "", "--probe is off on a pull or merge request from a fork or "
                                                         "Dependabot: whoever opened it controls its endpoints"))
        forked_reports = [ProbeReport(target.item, "skipped", "fork", None) for target in targets]
        return sorted([*skipped, *forked_reports], key=lambda report: report.item)
    allow_private = options.settings.probe_private
    if allow_private and not ci.private_probe_trusted(context):
        notices.append(Notice("probe_private_untrusted", "", "--probe-private is ignored: it takes effect only on a "
                                                             "local run or on a push, schedule or manual run of a "
                                                             "protected ref"))
        allow_private = False
    private_origins = (frozenset(target.url for target in targets) | frozenset(task.url for task in plan.tasks)
                       if allow_private else frozenset())
    for url in agents_module.refused_jku_urls(found, remote.trust):  # never fetched: say so, not "no key source" (r0:F5)
        remote.fetched[url] = agents_module.KeyFetch(None, "network")
    jku = agents_module.jku_urls(found, remote.trust)
    keyset_tasks = [a2a_probe.KeysetTask(url) for url in jku[:probing.MAX_CARD_KEYSETS]]
    for url in jku[probing.MAX_CARD_KEYSETS:]:  # the cap of 20 key sets per run (P11)
        remote.fetched[url] = agents_module.KeyFetch(None, "limit")
    on_event = probing.event_logger(options.log)
    phase = probing.run_combined(
        targets, rules, agent_tasks=plan.tasks, keyset_tasks=keyset_tasks,
        fetcher_factory=lambda: net.Fetcher(private_origins=private_origins, on_event=on_event),
        now_iso=f"{options.as_of.isoformat()}T00:00:00Z", notices=notices, org_budget=org_budget, deadline=deadline,
        agents_apart=agents_apart)
    findings.extend(phase.findings)
    for outcome in phase.agents:
        remote.reports.append(outcome.report)
        findings.extend(outcome.findings)
        notices.extend(outcome.notices)
    for outcome in phase.keysets:
        remote.fetched[outcome.url] = outcome.fetch
        notices.extend(outcome.notices)
    return sorted([*skipped, *phase.reports], key=lambda report: report.item)
