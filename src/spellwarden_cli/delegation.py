"""The delegation policy of a scan (1.47.0): which policy is in force, which names the scanned repository has as a caller, which
agents a pull or merge request adds, and the pass over the agents the scan has read (`rules.a2a.evaluate_delegation`, SW-A2A-020
to 023) with the notices for what it could not judge. `run.scan` calls it after the card rules and before the baseline, and only
when a policy is in force.

The policy and the caller names never come from what is judged. The policy is the organisation's (connected mode) or the file
`a2a.policy` names, read from the base revision on a pull or merge request; the names come from the CI run and the policy. A card
gives none: it is the repository's own text, so committing one would let a repository call whatever that agent may call.

The request's own settings file is read for the addresses it adds to `a2a.agents` and for nothing else: a request changes what is
judged, never what judges it. Whoever opened the request chose those addresses, so none is fetched, looked up or used for a key.

Nothing here opens a connection, and that settings file is the only one read here (`settings.request_a2a`)."""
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
from spellwarden_cli.settings import A2A_POLICY_MAX, CONFIG_PATH, A2a, SettingsError, request_a2a

if TYPE_CHECKING:
    from spellwarden_cli.ci import CiContext
    from spellwarden_cli.connected import ConnectedState

REQUEST_AGENTS_READ = "Only the agents in its a2a.agents are read from the request, to judge them by {}."


def policy_in_force(a2a: A2a, state: ConnectedState | None, notices: list[Notice],
                    errors: list[Notice]) -> DelegationPolicy | None:
    """The policy the run is judged by, None when there is none. In connected mode it is the served pack's, also when that pack
    has none, and `a2a.policy` is not read (`a2a_policy_ignored`); otherwise it is the file `a2a.policy` names. A file that is not
    in the revision read is the notice `a2a_policy_missing`. One that is there and cannot be read is the error `settings_invalid`
    (exit 2): a policy the team wrote must not turn into no policy."""
    if state is not None:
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
    known = {agent_identity(url) or url for url in base}
    added: list[str] = []
    for url in listed:
        address = agent_identity(url) or url
        if address not in known:
            known.add(address)
            added.append(url)
    return tuple(added)


def with_the_exception(notices: Sequence[Notice], *judges: str) -> list[Notice]:
    """The notices of a request whose own agents are judged by `judges` (the delegation policy, the private registry): the one
    that says the settings file is never read from the request names what is read from it all the same."""
    if not judges:
        return list(notices)
    return [replace(notice, message=f"{notice.message} {REQUEST_AGENTS_READ.format(' and '.join(judges))}")
            if notice.code == "settings_from_base" and CONFIG_PATH in notice.message else notice for notice in notices]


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
    if identity is not None:
        notices.extend(_cards_missing(reports, verdicts, policy, identity))
    return judged, findings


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
