"""The A2A tasks of the probe phase (O4 spec 6.5 and 6.6): the fetch of a remote agent's card and of the key sets a card
names, over `net.Fetcher`, only under `--probe`. This module opens no connection itself (`tests/test_network_boundary.py`).

Each fetch is one `GET` with no body and exactly the headers `Accept` and `User-Agent`: no `Authorization`, no cookie, no
value from the repository other than the URL; it never sends a card, a key or a finding. The address rules, the redirect
rules and the deadlines are the fetcher's, and a request, a redirect or a `jku` cannot reach a private address that the
configured agent URLs do not name (`Fetcher(private_origins=...)`, and only on a trusted run).

An agent task makes at most four requests (the card, the old path, two key sets) plus redirects; a failure is the agent
report status `failed` and a notice, never an error, so a remote agent's outage cannot fail a repository's build.

`check_agent` (1.47.0) is the fetch and judgement of an agent task on its own, for a program that brings its own fetcher; the
scanner does not call it."""
from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import ClassVar
from urllib.parse import urlsplit

from spellwarden_scan import (
    CardOrigin, JcsError, RuleSet, evaluate_agent_card, jcs_canonicalize, parse_agent_card, signature_inputs,
)
from spellwarden_scan.a2a import AgentCardDocument
from spellwarden_scan.a2a_cardhash import CardParts, card_diff, card_parts
from spellwarden_scan.hosts import names_two_hosts
from spellwarden_scan.identity import WELL_KNOWN_CARD, resolved_card_url
from spellwarden_scan.rules.a2a import http_agent_finding

from spellwarden_cli import jws
from spellwarden_cli.agents import (KeyFetch, Trust, fetchable_https, key_notices, notice_keys, outcomes_of, reduced,
                                    truncation_notices)
from spellwarden_cli.net import (ADVICE, MANY_SLASHES, REDIRECT, TOO_LONG, TWO_HOSTS, TWO_NAMES, FetchError, Fetcher,
                                 address_problem)
from spellwarden_cli.probing import _Budget, gated_fetcher
from spellwarden_cli.report import AgentReport, Notice, ReportFinding
from spellwarden_cli.settings import agent_url_problem

ACCEPT = "application/json, application/a2a+json"
CARD_MAX_BYTES = 2**20
MAX_AGENT_KEYSETS = 2  # key sets one agent task may fetch, counted in its four requests
LEGACY = ".well-known/agent.json"
_DOCUMENT_FAILURES = {"too_large": "too_large", "not_utf8": "not_utf8", "not_json": "not_json", "bom": "not_json",
                      "duplicate_key": "duplicate_key", "too_deep": "too_deep", "not_an_object": "not_an_object"}
FETCH_HINT = "End the URL with / for discovery, or give the card's full URL."
_REDIRECT_WHY = {TWO_HOSTS: "has a backslash before its path", MANY_SLASHES: "starts with three or more slashes",
                 TOO_LONG: "is too long", TWO_NAMES: "has a host name that not every reader looks up as the same name",
                 "ValueError": "cannot be read"}


def fetch_hint(error: FetchError | None) -> str:
    """What to do about a card that could not be fetched. After a redirect that is not followed the listed URL is not at fault."""
    detail = (error.detail or "") if error is not None else ""
    why = _REDIRECT_WHY.get(detail.removeprefix(REDIRECT)) if detail.startswith(REDIRECT) else None
    if why is None:
        return FETCH_HINT
    return (f"The agent's server redirects to an address that {why}, and the scanner does not follow it. List the address "
            "the card is really at.")


def failure_reason(error: FetchError) -> str:
    """The closed reason of 6.5 step 4 for a fetch that raised: `private_address`, `not_https`, `too_large`, `timeout` (a
    deadline) or `network` (everything else)."""
    if error.code in ("private_address", "not_https", "too_large"):
        return error.code
    return "timeout" if error.code == "fetch_failed" and error.detail == "deadline" else "network"


def _card_sha256(document) -> str | None:
    """The digest of the attestation form `spellwarden-card-v1`: the SHA-256 of the RFC 8785 form of the card as parsed, its
    `signatures` member kept. None for a card the canonicalisation refuses (a number past 2**53)."""
    try:
        return hashlib.sha256(jcs_canonicalize(document.root)).hexdigest()
    except JcsError:
        return None


def card_url(url: str) -> tuple[str, str | None, str]:
    """`(the URL to fetch, the base URL or None, path_form)` for a listed agent URL (6.5 step 1): one whose path is empty or
    ends in `/` is a base URL, and its card is at the URL followed by `.well-known/agent-card.json`; any other URL is the
    card's own address and is fetched as given. The rule is `identity.resolved_card_url`, which the agent's identity uses too."""
    resolved = resolved_card_url(url)
    if resolved == url:
        return url, None, "direct"
    return resolved, resolved.removesuffix(WELL_KNOWN_CARD), "well_known"


def internal_by_text(host: str) -> bool:
    """Whether a configured agent's host is, by its text alone (no lookup), one that listing exposes nothing about: an IP
    literal in a private, loopback or link-local range, `localhost`, a single-label name, or a name ending `.internal`,
    `.local` or `.localhost` (D30)."""
    host = host.lower().strip("[]")
    try:
        address = ipaddress.ip_address(host)
        return address.is_private or address.is_loopback or address.is_link_local
    except ValueError:
        pass
    return host == "localhost" or "." not in host or host.endswith((".internal", ".local", ".localhost"))


def _host_of(url: str) -> str:
    """The host of an address that was fetched, in lower case. None is named for one that `address_problem` refuses or that
    does not parse: the scanner's own fetcher gives none, and one that another fetcher gives (`check_agent`) is then taken for
    another host than the one asked."""
    try:
        return "" if address_problem(url) is not None else (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def fetch_keyset(fetcher: Fetcher, url: str, notices: list[Notice]) -> KeyFetch:
    """One `GET` of a `jku` URL (6.6 step 2): at most 64 KiB, a JWKS of at most 20 keys read with the strict reader. Anything
    else is the reason: `network`, `timeout`, `http_status`, `not_json`. Only a spent budget is raised, `FetchError("budget")`:
    the caller decides what becomes of its task."""
    try:
        response = fetcher.get(url, max_bytes=jws.KEYS_MAX_BYTES, accept=ACCEPT)
    except FetchError as error:
        if error.code == "budget":
            raise
        reason = failure_reason(error)
        if reason == "too_large":
            reason = "not_json"
        elif reason in ("private_address", "not_https"):
            reason = "network"
        return KeyFetch(None, reason)
    if response.status != 200:
        return KeyFetch(None, "http_status")
    try:
        keyset = jws.load_jwks(response.body, max_keys=jws.KEYS_MAX)
    except jws.JwksError:
        return KeyFetch(None, "not_json")
    notice_keys(keyset, url, notices)
    return KeyFetch(keyset)


@dataclass(frozen=True)
class AgentOutcome:
    report: AgentReport
    findings: list[ReportFinding] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)


@dataclass(frozen=True)
class AgentCheck(AgentOutcome):
    """What `check_agent` gives: the outcome and the card as parsed, None when no card was read. With the outcomes in
    `report.result.signatures` the document makes the card's parts (`a2a_cardhash.card_parts`). `not_judged` names what of the
    card that was read was not compared with the caller's `baseline`, as `CardDiff.not_judged` does: with `("signer",)` in it,
    no SW-A2A-024 finding does not mean that the approved signer signed this card. The card can cause that itself."""
    document: AgentCardDocument | None = field(default=None, compare=False, repr=False)
    not_judged: tuple[str, ...] = ()


@dataclass(frozen=True)
class KeysetOutcome:
    url: str
    fetch: KeyFetch
    notices: list[Notice] = field(default_factory=list)


@dataclass(frozen=True)
class KeysetTask:
    """The fetch of one key set that a repository card's `jku` names (shared by every card that names it)."""
    url: str
    kind: ClassVar[str] = "keyset"

    @property
    def item(self) -> str:
        return f"a2a-keys:{reduced(self.url)}"

    def run(self, fetcher_factory: Callable[[], Fetcher], budget: _Budget) -> KeysetOutcome:
        if budget.spent:
            return self.skipped()
        fetcher, refused = gated_fetcher(fetcher_factory, budget)
        notices: list[Notice] = []
        try:
            fetch = fetch_keyset(fetcher, self.url, notices)
        except FetchError:
            return self.skipped()
        return self.skipped() if refused.is_set() else KeysetOutcome(self.url, fetch, notices)

    def skipped(self) -> KeysetOutcome:
        return KeysetOutcome(self.url, KeyFetch(None, "budget"))


@dataclass(frozen=True)
class AgentTask:
    """The fetch and judgement of one remote agent listed in `a2a.agents`: `url` is the https URL as listed, `location_path` the
    settings file findings point at, `counts_toward_exit` false on a pull or merge request (P16). `keep_cards` (1.47.0) keeps on
    the report what the pass over a delegation policy reads: the address as listed, and the parsed card with its origin."""
    url: str
    rules: RuleSet
    trust: Trust
    location_path: str
    counts_toward_exit: bool = True
    keep_cards: bool = False
    kind: ClassVar[str] = "agent"

    @property
    def item(self) -> str:
        return f"a2a-agent:{reduced(self.url)}"

    @property
    def _listed(self) -> str | None:
        return self.url if self.keep_cards else None

    def skipped(self) -> AgentOutcome:
        _, _, form = card_url(self.url)
        return AgentOutcome(AgentReport(self.item, "remote", form, "skipped", skip_reason="budget",
                                        counts_toward_exit=self.counts_toward_exit, url=self._listed))

    def run(self, fetcher_factory: Callable[[], Fetcher], budget: _Budget) -> AgentOutcome:
        if budget.spent:
            return self.skipped()
        fetcher, refused = gated_fetcher(fetcher_factory, budget)
        try:
            check = self._fetch(fetcher)
        except FetchError:
            return self.skipped()
        return self.skipped() if refused.is_set() else AgentOutcome(check.report, check.findings, check.notices)

    def _failed(self, form: str, reason: str, target: str, status: int | None = None, final: str | None = None,
                error: FetchError | None = None) -> AgentCheck:
        fetch = {"requested_url": reduced(target), "final_url": reduced(final), "http_status": status}
        report = AgentReport(self.item, "remote", form, "failed", fail_reason=reason, fetch=fetch,
                             counts_toward_exit=self.counts_toward_exit, url=self._listed)
        advice = ADVICE.get(address_problem(target) or "")
        why = f"{reason} {status}" if status is not None else reason
        said = (f"the agent's card was not fetched. {advice}" if advice is not None else
                f"the agent's card could not be fetched ({why}). {fetch_hint(error)}")
        note = Notice("a2a_fetch_failed", self.item, said)
        return AgentCheck(report, [], [note])

    def _fetch(self, fetcher: Fetcher, *, baseline: CardParts | None = None, pinned: bool = False,
               judge_without_keys: bool = False) -> AgentCheck:
        """The fetch and the judgement, for `run` and for `check_agent`. A budget spent before the card was read is raised. One
        spent at a key set is raised too, and the task is skipped, unless `judge_without_keys`: then the card is judged and
        that signature is `key_unavailable` (`budget`)."""
        target, base, form = card_url(self.url)
        if address_problem(target) is not None:  # asked here too, for a caller's own fetcher (`check_agent`)
            return self._failed(form, "network", target)
        try:
            response = fetcher.get(target, max_bytes=CARD_MAX_BYTES, accept=ACCEPT)
            if response.status in (404, 410) and base is not None:  # a base URL falls back once to the path before A2A 0.3
                target, form = base + LEGACY, "legacy_path"
                response = fetcher.get(target, max_bytes=CARD_MAX_BYTES, accept=ACCEPT)
        except FetchError as error:
            if error.code == "budget":
                raise
            return self._failed(form, failure_reason(error), target, error=error)
        if response.status != 200:
            return self._failed(form, "http_status", target, response.status, response.url)
        document = parse_agent_card(self.item, response.body)
        if document.error is not None:
            return self._failed(form, _DOCUMENT_FAILURES[document.error], target, 200, response.url)
        notices: list[Notice] = []
        fetched = self._key_sets(fetcher, document, notices, judge_without_keys)
        cross = _host_of(response.url) != _host_of(target)
        origin = CardOrigin("remote", form, reduced(target), reduced(response.url), cross)
        outcomes = outcomes_of(document, self.trust, fetched)
        result = evaluate_agent_card(document, self.rules, origin=origin, signatures=outcomes, location_path=self.location_path,
                                     baseline=baseline, pinned=pinned)
        notices.extend(key_notices(self.item, outcomes))
        notices.extend(truncation_notices(self.item, result))
        fetch = {"requested_url": reduced(target), "final_url": reduced(response.url), "http_status": 200}
        report = AgentReport(self.item, "remote", form, "checked", fetch=fetch, result=result,
                             counts_toward_exit=self.counts_toward_exit, card_sha256=_card_sha256(document), url=self._listed,
                             document=document if self.keep_cards else None, origin=origin if self.keep_cards else None)
        not_judged = () if baseline is None else card_diff(baseline, card_parts(document, outcomes)).not_judged
        findings = [ReportFinding(finding, self.item) for finding in result.findings]
        return AgentCheck(report, findings, notices, document, not_judged)

    def _key_sets(self, fetcher: Fetcher, document, notices: list[Notice], judge_without_keys: bool) -> dict[str, KeyFetch]:
        """The key sets this card's `jku` entries name, fetched inside this task (at most two, 6.5 step 6) unless `a2a.keys` is
        in force (then no `jku` is fetched for any card)."""
        fetched: dict[str, KeyFetch] = {}
        if self.trust.path is not None:
            return fetched
        for si in signature_inputs(document):
            if si.error is not None or si.jku is None or si.jku in fetched or si.alg not in jws.VERIFIED_ALGS:
                continue
            if not fetchable_https(si.jku):  # not https (any case, r1:F3) or does not parse (r0:F1): never fetched
                fetched[si.jku] = KeyFetch(None, "network")
            elif len(fetched) >= MAX_AGENT_KEYSETS:
                fetched[si.jku] = KeyFetch(None, "limit")
            else:
                try:
                    fetched[si.jku] = fetch_keyset(fetcher, si.jku, notices)
                except FetchError:  # the budget, and nothing else
                    if not judge_without_keys:
                        raise
                    fetched[si.jku] = KeyFetch(None, "budget")
        return fetched


def check_agent(fetcher: Fetcher, url: str, *, rules: RuleSet, trust: Trust | None = None, location_path: str,
                baseline: CardParts | None = None, pinned: bool = False) -> AgentCheck:
    """One agent fetched and judged on its own (1.47.0), as the scanner's task does it. The scanner does not call this: it is
    the entry for a service that holds its own `Fetcher`, whose address rules, deadlines and budget apply to every request.

    `url` is an agent's address as `a2a.agents` accepts it: any other is a ValueError before any request, whose message quotes
    nothing of the address. `location_path` is where the findings point. `trust` is the
    trusted keys: `Trust(path, "loaded", keyset)`, where `path` is any name for where they come from. The path is what puts them
    in force, and then no key set a card names is fetched; keys without one would be passed over in silence, so they are a
    ValueError. None and `Trust()` say that there are no trusted keys. `baseline` is the approved card's parts and `pinned` says
    that the caller relies on the agent (SW-A2A-024).

    The report's status is `checked`, `failed` when no card was read (`fail_reason`, and a notice), or `skipped` when the
    fetcher raised `FetchError("budget")` before the card was read. A budget spent at a key set leaves the card judged, that
    signature `key_unavailable` with the detail `budget`, and a notice."""
    problem = agent_url_problem(url)
    if problem is not None:
        raise ValueError(f"the agent's address {problem}")
    trust = trust if trust is not None else Trust()
    if trust.path is None and (trust.state != "none" or trust.keyset is not None):
        raise ValueError("trusted keys need a path: without one they are not in force")
    task = AgentTask(url, rules, trust, location_path)
    try:
        return task._fetch(fetcher, baseline=baseline, pinned=pinned, judge_without_keys=True)
    except FetchError:  # the budget, before the card was read
        return AgentCheck(task.skipped().report)


@dataclass
class RemotePlan:
    """What is decided before any connection: the reports of the agents that will not be fetched, the SW-A2A-004 findings of
    the plain `http://` ones on a public host, the notices, and the tasks for the agents that will."""
    reports: list[AgentReport] = field(default_factory=list)
    findings: list[ReportFinding] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)
    tasks: list[AgentTask] = field(default_factory=list)


def plan_remote(agents: tuple[str, ...], location_path: str, *, probe: bool, fork: bool, request: bool, rules: RuleSet,
                trust: Trust, keep_cards: bool = False) -> RemotePlan:
    """The plan for `a2a.agents` (6.5): an `http://` URL is never fetched (`skipped`, `not_https`; SW-A2A-004 when its host is
    public by its text, D30, or when it names two hosts); without `--probe` every other agent is `skipped` (`probe_off`) and the
    run carries one notice; on a request from a fork they are `skipped` (`fork`); the rest become `AgentTask`s, in settings order.
    `keep_cards` is `AgentTask.keep_cards`; the reports made here then hold the address as listed too. The settings refuse an
    address over `A2A_AGENT_URL_MAX` characters, so what is parsed here is short."""
    plan = RemotePlan()
    off = 0
    for url in agents:
        item = f"a2a-agent:{reduced(url)}"
        _, _, form = card_url(url)
        counts = not request
        listed = url if keep_cards else None
        if urlsplit(url).scheme.lower() == "http":  # (r1:F3) `HTTP://` is the same scheme
            plan.reports.append(AgentReport(item, "remote", form, "skipped", skip_reason="not_https", counts_toward_exit=counts,
                                            url=listed))
            if names_two_hosts(url) or not internal_by_text(urlsplit(url).hostname or ""):
                plan.findings.append(ReportFinding(http_agent_finding(url, location_path), item))
        elif not probe:
            off += 1
            plan.reports.append(AgentReport(item, "remote", form, "skipped", skip_reason="probe_off", counts_toward_exit=counts,
                                            url=listed))
        elif fork:
            plan.reports.append(AgentReport(item, "remote", form, "skipped", skip_reason="fork", counts_toward_exit=counts,
                                            url=listed))
        else:
            plan.tasks.append(AgentTask(url, rules, trust, location_path, counts, keep_cards))
    if off:
        plan.notices.append(Notice("a2a_agents_need_probe", "", f"{off} remote agents named in a2a.agents were not fetched: they "
                                   "are fetched only with --probe"))
    return plan
