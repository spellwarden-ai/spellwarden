"""The delegation policy of a scan (1.47.0): which policy is in force, which names the scanned repository has as a caller, which
agents a pull or merge request adds, and the pass over the agents the scan has read (`rules.a2a.evaluate_delegation`, SW-A2A-020
to 023) with the notices for what it could not judge. `run.scan` calls it after the card rules and before the baseline, and only
when a policy is in force.

The policy and the caller names never come from what is judged. The policy is the organisation's when the run is connected and the
served pack holds one; when it holds none, or the run is not connected, it is the file `a2a.policy` names, read from the base
revision on a pull or merge request, so connecting a repository never turns off the policy its team wrote. The names come from the
CI run and the policy. A card gives none: it is the repository's own text, so committing one would let a repository call whatever
that agent may call.

The request's own settings file is read for the addresses it adds to `a2a.agents`: a request changes what is judged, never what
judges it. Whoever opened the request chose those addresses, so none is fetched, looked up or used for a key. When the base
revision cannot be read, that file also says whether a policy was to be expected (`without_the_base`), for a notice alone. So does
a `--config` file, whose policy never judges a request (`policy_of_the_config_file`); the request's own file then says whether
only the merge is missing.

Nothing here opens a connection, and that settings file is the only one read here (`settings.request_a2a`,
`settings.names_a_policy`)."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING

from spellwarden_scan._json import Refused, load_json
from spellwarden_scan.identity import agent_identity
from spellwarden_scan.packs import DelegationPolicy, PackError, PolicyAgent, validate_delegation
from spellwarden_scan.rules.a2a import DelegationAgent, DelegationVerdict, evaluate_delegation

from spellwarden_cli.agents import reduced
from spellwarden_cli.report import AgentReport, Notice, ReportFinding
from spellwarden_cli.settings import A2A_POLICY_MAX, CONFIG_PATH, A2a, SettingsError, names_a_policy, request_a2a

if TYPE_CHECKING:
    from spellwarden_cli.ci import CiContext
    from spellwarden_cli.connected import ConnectedState

REQUEST_AGENTS_READ = "Only the agents in its a2a.agents are read from the request, to judge them by {}."
BASE_SETTINGS_UNREAD_TOO = f"The base revision's {CONFIG_PATH} could not be read either."


def of_the_organisation(state: ConnectedState | None) -> bool:
    """Whether the policy in force is the organisation's: the run is connected and the served pack holds one."""
    return state is not None and state.document.delegation is not None


def policy_in_force(a2a: A2a, state: ConnectedState | None, notices: list[Notice],
                    errors: list[Notice]) -> DelegationPolicy | None:
    """The policy the run is judged by, None when there is none. It is the organisation's when the served pack holds one, and then
    `a2a.policy` is not used (`a2a_policy_ignored`); otherwise, connected or not, it is the file `a2a.policy` names
    (`of_the_organisation` says which). A file that is not in the revision read is the notice `a2a_policy_missing`. One that is
    there and cannot be read is the error `settings_invalid` (exit 2): a policy the team wrote must not turn into no policy."""
    if state is not None and state.document.delegation is not None:
        if a2a.policy is not None:
            notices.append(Notice("a2a_policy_ignored", "", "The organisation's pack sets the delegation policy; a2a.policy is "
                                  "not used."))
        return state.document.delegation
    if a2a.policy is None:
        return None
    problem = a2a.policy_problem
    if problem is None:
        if a2a.policy_bytes is None:
            notices.append(Notice("a2a_policy_missing", a2a.policy, f"a2a.policy names {a2a.policy}, which is not in the "
                                  "revision read, so no delegation rule ran."))
            return None
        try:
            return validate_delegation(load_json(a2a.policy_bytes, strict=True, max_bytes=A2A_POLICY_MAX))
        except Refused as exc:
            problem = f"a2a.policy: {a2a.policy}: refused ({exc.code}): the file must be strict JSON in UTF-8, with each key once"
        except PackError as exc:
            problem = f"a2a.policy: {a2a.policy}: {exc.message}"
    errors.append(Notice("settings_invalid", a2a.policy, problem))
    return None


def _address(url: str) -> str:
    """An address as the policy compares it, and one that has no identity as its text."""
    return agent_identity(url) or url


def added_agents(base: Sequence[str], root: str, errors: list[Notice]) -> tuple[str, ...]:
    """The agents a pull or merge request adds: the entries of `a2a.agents` in the working tree's own settings file whose address
    is not among `base`, the list of the base revision; in the file's order, each address once. Addresses are compared as the
    policy compares them (`agent_identity`), and one that has no identity as text. A mapping that cannot be used is the error
    `settings_invalid` (exit 2), because it may hold a call the policy forbids; no agent is added then. `base` is empty when the
    base revision could not be read, and then every entry is an added agent."""
    try:
        listed = request_a2a(root).get("agents", ())
    except SettingsError as exc:
        errors.append(Notice("settings_invalid", CONFIG_PATH, str(exc)))
        return ()
    known = {_address(url) for url in base}
    added: list[str] = []
    for url in listed:
        address = _address(url)
        if address not in known:
            known.add(address)
            added.append(url)
    return tuple(added)


def with_the_exception(notices: Sequence[Notice], *judges: str) -> list[Notice]:
    """The notices of a request whose own agents are judged by `judges` (the delegation policy, the private registry): the one
    that says the settings file is never read from the request, or that it could not be read from the base revision, names what is
    read from the request all the same. Under `--config` the one about a base revision that cannot be read may be about the
    baseline alone; it then says it of the settings file too."""
    if not judges:
        return list(notices)
    exception = REQUEST_AGENTS_READ.format(" and ".join(judges))
    of_the_settings = [notice for notice in notices
                       if notice.code in ("settings_from_base", "base_unavailable") and CONFIG_PATH in notice.message]
    reworded: list[Notice] = []
    for notice in notices:
        if notice in of_the_settings:
            notice = replace(notice, message=f"{notice.message} {exception}")
        elif notice.code == "base_unavailable" and not of_the_settings:
            notice = replace(notice, message=f"{notice.message} {BASE_SETTINGS_UNREAD_TOO} {exception}")
        reworded.append(notice)
    return reworded


def of_the_config_file(a2a: A2a, root: str, *, judging: bool) -> list[Notice]:
    """What a request scanned with `--config` has to be told about the settings that were not used; nothing in any other scan. The
    base revision's settings file could not be read (`a2a_base_settings_unread`). Agents that only the `--config` file lists were
    not judged (`settings_from_base`): said when `judging`, a policy or the registry gate judges the agents of this run, or when
    that file names a policy itself. Where nothing judged, the agents that the request's own settings file lists as well only wait
    for the merge. The `--config` file can be the request's own text, so its agents are counted and not named."""
    said: list[Notice] = []
    if a2a.base_problem is not None:
        said.append(Notice("a2a_base_settings_unread", CONFIG_PATH, f"The base revision's {CONFIG_PATH} could not be read as "
                           f"settings ({a2a.base_problem}), so no agents, keys or delegation policy were taken from it. If it "
                           "names a delegation policy, no delegation rule ran."))
    if not a2a.config_agents or not (judging or a2a.config_policy):
        return said
    try:
        own = {_address(url) for url in request_a2a(root).get("agents", ())}
    except SettingsError:  # an error of the run already, or of the gate's check, where the agents are judged
        own = set()
    left = {_address(url) for url in a2a.config_agents} - {_address(url) for url in a2a.agents} - (own if judging else set())
    if left:
        noun, was, them = ("agent", "was", "it") if len(left) == 1 else ("agents", "were", "them")
        added = " and the agents a request adds from its own" if judging else ""
        said.append(Notice("settings_from_base", "", "On a pull or merge request, a2a.agents and a2a.policy are read from the "
                           f"base revision's {CONFIG_PATH}{added}, never from the --config file, so {len(left)} {noun} that the "
                           f"--config file lists {was} not judged. {_to_have_judged(len(left), len(left & own), them)}"))
    return said


def _to_have_judged(left: int, waiting: int, them: str) -> str:
    """What `left` agents lack to be judged on a request, whose own settings file lists `waiting` of them."""
    if not waiting:
        return f"List {them} in {CONFIG_PATH}."
    if waiting == left:
        return f"The request's {CONFIG_PATH} lists {them}; that applies once it is merged."
    return f"The request's {CONFIG_PATH} lists {waiting} of them, which applies once it is merged. List the others there too."


def without_the_base(root: str) -> list[Notice]:
    """`a2a_policy_missing` for a request that no policy judged because its base revision could not be read, when the settings
    file of the working tree names a policy or may name one: the scan then says that the rules did not run instead of looking like
    one that found nothing. The policy itself is not read from the request and not named."""
    verb = names_a_policy(root)
    if verb is None:
        return []
    return [Notice("a2a_policy_missing", "", f"The request's {CONFIG_PATH} {verb} a delegation policy, but the base revision, "
                   "whose settings decide on a pull or merge request, could not be read, so no delegation rule ran.")]


def policy_of_the_config_file(a2a: A2a, root: str) -> list[Notice]:
    """`a2a_policy_missing` for a request that no policy judged and whose `--config` file names one. The same command on a push
    judges by that policy, so the request has to say that the rules did not run, whether or not the file lists agents and the base
    revision could be read. It ends with what is missing: the setting, or only the merge of a request whose own settings file (the
    `--config` file may be that very one) names a policy. Both files can be the request's own text, so no policy is named."""
    if not a2a.config_policy:
        return []
    missing = {None: f"Set a2a.policy in {CONFIG_PATH} to have a policy judge requests.",
               "names": f"The request's {CONFIG_PATH} names a delegation policy; it applies once it is merged.",
               "may name": f"The request's {CONFIG_PATH} seems to name a delegation policy but cannot be read as settings. "
                           "Correct the file; the policy applies once it is merged."}[names_a_policy(root)]
    return [Notice("a2a_policy_missing", "", "The --config file names a delegation policy, but on a pull or merge request "
                   f"a2a.policy is read from the base revision's {CONFIG_PATH}, never from the --config file. None was read "
                   f"there, so no delegation rule ran. {missing}")]


def added_reports(urls: Sequence[str]) -> list[AgentReport]:
    """The reports of the agents a request adds, for the pass: their cards are not read, whatever `--probe` says, and what the
    policy says of them counts for the exit code, unlike that of the base revision's agents."""
    from spellwarden_cli.a2a_probe import card_url  # here, as in `run.run_probes`: that module carries the fetcher

    return [AgentReport(f"a2a-agent:{reduced(url)}", "remote", card_url(url)[2], "skipped", skip_reason="from_request", url=url)
            for url in urls]


def repository_identity(state: ConnectedState | None, context: CiContext) -> str | None:
    """The scanned repository, in lower case: the server's own reading of a connected run, else what the CI variables say; None
    when neither names it, as on a workstation."""
    served = (state.session.run or {}).get("identity") if state is not None else None
    identity = served if isinstance(served, str) and served else context.repository_identity
    return identity.lower() if identity else None


def caller_names(policy: DelegationPolicy, identity: str | None) -> frozenset[str] | None:
    """The names the repository `identity` has as a caller under `policy`: its own, and that of each agent the policy says is
    built from it. None when the repository is not known."""
    if identity is None:
        return None
    return frozenset({f"repo:{identity.lower()}", *(f"agent:{agent.id}" for agent in policy.agents if _builds(identity, agent))})


def _builds(identity: str, agent: PolicyAgent) -> bool:
    return agent.repository is not None and agent.repository.lower() == identity.lower()


def judge(reports: Sequence[AgentReport], policy: DelegationPolicy, identity: str | None, settings_path: str,
          notices: list[Notice]) -> tuple[list[AgentReport], list[ReportFinding]]:
    """The reports with what the policy says of each agent, and the findings. `settings_path` is the settings file that lists the
    remote agents, where their findings point. The parsed cards are let go here: nothing after the pass reads them."""
    agents = [_read_as(report, settings_path) for report in reports]
    verdicts = evaluate_delegation(agents, policy, caller_names(policy, identity))
    judged: list[AgentReport] = []
    findings: list[ReportFinding] = []
    for report, verdict in zip(reports, verdicts, strict=True):
        judged.append(replace(report, delegation=verdict.delegation, document=None))
        findings.extend(ReportFinding(finding, report.item) for finding in verdict.findings)
        if verdict.truncated:
            notices.append(Notice("findings_truncated", report.item, f"{verdict.truncated} more findings were not kept"))
        if verdict.caller_unknown:
            notices.append(Notice("a2a_caller_unknown", report.item, f"Could not check the call to {reduced(report.url)}: "
                                  "whether the policy allows it depends on the repository, and this run does not know the "
                                  "repository. Run in CI, where the repository is known, to check this call."))
        if verdict.address_unread:
            notices.append(Notice("a2a_card_not_checked", report.item, "an address of this agent card has a backslash before its "
                                  "path. URL readers disagree about the host of such an address, so it was not compared with the "
                                  "delegation policy. Write the address with slashes only."))
    if identity is not None:
        notices.extend(_cards_missing(reports, verdicts, policy, identity))
    return judged, findings


def cards_not_checked(reports: Iterable[AgentReport]) -> list[Notice]:
    """`a2a_card_not_checked` for each remote agent whose card `--probe` was to read and did not: the probe phase did not reach
    the agent (its own skip reason, `budget`), or the fetch failed, by an answer that came too late (`timeout`) or in any other
    way. For a run whose agents a policy or the registry gate judges: both judge an agent by its address, so the call can read as
    allowed with no word on the card. `a2a_fetch_failed` says a failed fetch too, but not in every output, since runs that judge
    no agent have it as well. `--probe` off and a fork are said by the notice about the whole run."""
    return [Notice("a2a_card_not_checked", report.item, f"the agent's card was not checked, because {_why_not_read(report)}")
            for report in reports if report.source == "remote" and (report.skip_reason == "budget" or report.status == "failed")]


def _why_not_read(report: AgentReport) -> str:
    """Why the probe phase read no card of a remote agent, and what to do about it. Our own words and the closed reasons of the
    report, never text of the agent's side."""
    if report.skip_reason == "budget":
        return ("the probe phase ran out of time or connections first. Run the scan again; if it stays so, look for an agent in "
                "a2a.agents that answers slowly.")
    if report.fail_reason == "timeout":
        return "its server did not answer in time. Run the scan again; if it stays so, the server is too slow for the scan."
    status = f" {report.fetch['http_status']}" if report.fail_reason == "http_status" and report.fetch else ""
    return f"no card could be read from its address ({report.fail_reason}{status}). Check the address in a2a.agents."


def _read_as(report: AgentReport, settings_path: str) -> DelegationAgent:
    """The agent of a report as the pass takes it. A remote agent that was not fetched has no card."""
    signatures = report.result.signatures if report.result is not None else ()
    if report.source == "remote":
        return DelegationAgent("remote", report.url, settings_path, report.document, report.origin, signatures)
    return DelegationAgent("repository", None, report.item.removeprefix("a2a-card:"), report.document, report.origin, signatures)


def _cards_missing(reports: Iterable[AgentReport], verdicts: Iterable[DelegationVerdict], policy: DelegationPolicy,
                   identity: str) -> Iterator[Notice]:
    """`a2a_policy_agent_card_missing` for each agent the policy says is built from this repository whose endpoint no card of the
    repository declares: a card with another address is judged for no agent, and nothing else would say so."""
    held = {name for report, verdict in zip(reports, verdicts, strict=True) if report.source == "repository"
            for name in verdict.agents}
    for agent in policy.agents:
        if _builds(identity, agent) and agent.endpoint is not None and agent.id not in held:
            yield Notice("a2a_policy_agent_card_missing", "", f"The delegation policy says this repository builds {agent.name}, "
                         f"but no agent card here declares its endpoint {agent.endpoint}, so its skills and sign-in were not "
                         "checked in this run.")
