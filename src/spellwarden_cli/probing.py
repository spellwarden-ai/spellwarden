"""The probe phase of `spellwarden scan --probe` (spec 6.8; plan decision P8): which servers are probed, the
whole-phase budget, the workers, and the bounds on what an answer may put in a report.

- Probed: every `http` or `sse` server entry of a judged configuration document whose URL is `https://`. A URL holding
  `${` is not probed (`unresolved`); `http://` URLs are SW-CFG-001 findings and are never probed.
- Tasks (O4 spec 6.5): the phase runs `ProbeTask`s of three kinds under one budget: an MCP server probe (`McpTask`), the fetch
  of a remote A2A agent's card (`a2a_probe.AgentTask`) and the fetch of a key set a repository card names
  (`a2a_probe.KeysetTask`). MCP tasks come first, then agents, then key sets, so adding A2A content never takes budget from
  the probes a repository already had. Each kind is capped (50 servers, 20 agents, 20 key sets); what is over the cap is
  skipped, `limit` for a server and `budget` for the other two.
- Agents apart (1.47.0): in a run whose agents a delegation policy or the registry gate judges, servers that answer slowly must
  not decide whether an agent's card is read, nor whether the key set of a repository card is, without which its signature is
  not judged. The agent tasks and, after them, the key set tasks then have four workers and 200 connections of their own beside
  those of the servers, under the same 120 s, so neither side takes anything from the other. An agent the phase still did not
  reach is said in every output (`delegation.cards_not_checked`). Every other run keeps the order above.
- Budget: four tasks at a time; at most 300 connections and 120 s of wall
  clock for the whole phase. Once either is spent no new connection starts (the fetcher's gate), requests in
  flight end at their own 10 s deadline, and every task that was refused a connection or not started is `budget`
  with no partial result kept. An MCP probe's request for a later page of a list (1.16.1) is the exception: it starts only
  while the probe stays within the time a 1.16.0 probe could take (`probe.PAGE_SECONDS`), and its refusal by the budget
  only ends that list, read in part; the probe and its findings are kept.
- Judging: what the servers sent is judged one server at a time, under a lock of the phase, while the other workers go on
  connecting. Each server has `JUDGE_SECONDS` from the moment its turn comes, so a slow neighbour takes nothing from it. With
  `--time-limit` it has what the scan has left when that is less, but never less than `JUDGE_LEAST_SECONDS`: a server decides
  how long it takes to answer, and must not get its texts left unread that way. When the time is over, the findings made until
  then are kept and the notice `probe_not_judged` says what was not judged; it changes no exit code. The listing of a server,
  from which the lock file's pins are made and with which they are compared, is always taken. The 120 s of the phase stop
  connections and not the judging: a server whose answers were there in time is judged after them. `--time-limit` stops no
  connection of the phase.
- A probe refused by the SSRF rules (`private_address`, `not_https`) records the refusal code only, and so does a server whose
  configured address is too long to be parsed (`address_too_long`, 1.47.0), names two hosts (`address_names_two_hosts`, 1.48.0),
  has a host name read in two ways (`host_read_two_ways`, 1.49.0) or cannot be read (`address_unreadable`, 1.49.0), or whose type
  is none the probe knows (`unknown_type`, 1.49.0): it is `refused` and no request is made for it.
- Every string an answer puts in a result is cut to 1000 characters (the server's instructions to 16,000 and a resource
  address to 2,048), every list to 200 items, every mapping to 200 keys and 8 levels before the engine evaluates it; the output
  modules escape what they print (spec 6.13).

This module imports the fetcher and the prober; it opens no connection itself (`tests/test_network_boundary.py`)."""
from __future__ import annotations

import dataclasses
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol
from urllib.parse import urlsplit

from spellwarden_scan import Deadline, Location, OrgRuleBudget, ProbeResult, RuleSet, evaluate_probe, toolhash
from spellwarden_scan.hosts import as_parsed
from spellwarden_scan.schema_texts import shown_name
from spellwarden_scan.version import __version__

from spellwarden_cli import escape
from spellwarden_cli import probe as prober
from spellwarden_cli.discover import Discovery
from spellwarden_cli.net import ADVICE, TOO_LONG, TWO_HOSTS, TWO_NAMES, FetchError, Fetcher, address_problem
from spellwarden_cli.report import Notice, ProbeReport, ReportFinding

MAX_WORKERS = 4
MAX_SERVERS = 50
MAX_AGENTS = 20
MAX_CARD_KEYSETS = 20
MAX_REQUESTS = 300
# The agents' and key sets' own, when they are apart: four requests for each of 20 agents and one for each of 20 key sets, and a
# redirect of each
MAX_AGENT_REQUESTS = 200
BUDGET_SECONDS = 120.0
JUDGE_SECONDS = 30.0  # for judging what one server sent, on the phase's clock
JUDGE_LEAST_SECONDS = 2.0  # what a server has of them however little `--time-limit` leaves; ordinary ones take milliseconds
REFUSALS = ("private_address", "not_https")
# The refusal of a server for its address or its type, before any request (`refusal_of`), and what its notice says to do
ADDRESS_REFUSALS = {TOO_LONG: "address_too_long", TWO_HOSTS: "address_names_two_hosts", TWO_NAMES: "host_read_two_ways"}
ADDRESS_UNREADABLE = "address_unreadable"  # 1.49.0: `urlsplit` cannot read it, or its port is none
UNKNOWN_TYPE = "unknown_type"  # 1.49.0
REFUSAL_ADVICE = {
    **{code: ADVICE[problem] for problem, code in ADDRESS_REFUSALS.items() if problem in ADVICE},
    ADDRESS_UNREADABLE: "The address cannot be read as an https URL. Check its host and its port.",
    UNKNOWN_TYPE: "The type of the server is none the probe knows. Write http or sse.",
}
MAX_TEXT = prober.MAX_DESCRIPTION
MAX_ITEMS = prober.MAX_TOOLS
MAX_KEYS = 200
MAX_TOOL_NAMES = 200  # the tool names one probed server keeps for the CycloneDX document (phase 3 batch 2a spec 7.3)
MAX_DEPTH = 8


@dataclass(frozen=True)
class ProbeTarget:
    item: str      # "<file>#<server name>", the mcp-server item
    path: str      # the configuration file
    line: int      # the server entry's line
    url: str
    transport: str = "http"  # as declared: `http`, `sse` or `unknown`
    added: bool = False  # 2.3.0: only the setting `dependency_folders` lists the file; asked after all others


def is_https(url: str) -> bool:
    """Whether the scheme of a configured address is `https`, as URL parsers read it (`hosts.as_parsed`), also when the rest of
    the address does not parse."""
    return as_parsed(url).lower().startswith("https:")


def refusal_of(target: ProbeTarget) -> str | None:
    """Why no request is made for a server, by its entry alone; None when it is probed."""
    if target.transport not in ("http", "sse"):
        return UNKNOWN_TYPE
    if (problem := address_problem(target.url)) is not None:
        return ADDRESS_REFUSALS[problem]
    try:
        urlsplit(target.url).port  # noqa: B018 - raises ValueError for a port that is not a number in range
    except ValueError:
        return ADDRESS_UNREADABLE
    return None


def probe_targets(found: Discovery) -> tuple[list[ProbeTarget], list[ProbeReport]]:
    """The servers to probe, sorted by item, and the `unresolved` skips. Every `https` server is one or the other. One that cannot
    be asked (`refusal_of`) is one of the first: its task refuses it (`_probe_one`), so it is reported with that reason. A server
    that is started by a command is none, whatever `url` its entry holds."""
    targets: list[ProbeTarget] = []
    skipped: list[ProbeReport] = []
    for document in (*found.documents, *found.code_documents):  # 1.31.0 (spec 6.5): servers declared in framework code too
        if document.error not in (None, "truncated"):
            continue
        for server in document.servers:
            if server.transport not in ("http", "sse", "unknown") or not server.url:
                continue
            if server.transport == "unknown" and not is_https(server.url):
                continue
            item = f"{document.path}#{server.name}"
            if "${" in server.url:
                skipped.append(ProbeReport(item, "skipped", "unresolved", None))
                continue
            if is_https(server.url):
                targets.append(ProbeTarget(item, document.path, server.line, server.url, server.transport,
                                           document.path in found.added))
    targets.sort(key=lambda target: target.item)
    skipped.sort(key=lambda report: report.item)
    return targets, skipped


class _Budget:
    """The whole phase's allowance: `take()` is True while connections and seconds are left; once it returns
    False it always does. `judging` is held by the worker whose server is being judged (`_probe_one`); nothing takes a connection
    while it holds it."""

    def __init__(self, clock: Callable[[], float], *, seconds: float, requests: int) -> None:
        self._clock = clock
        self._deadline = clock() + seconds
        self._left = requests
        self._lock = threading.Lock()
        self.judging = threading.Lock()
        self.spent = False

    @property
    def clock(self) -> Callable[[], float]:
        return self._clock

    def take(self) -> bool:
        with self._lock:
            if not self.spent and (self._left <= 0 or self._clock() >= self._deadline):
                self.spent = True
            if self.spent:
                return False
            self._left -= 1
            return True


def _text(value: object) -> object:
    return value[:MAX_TEXT] if isinstance(value, str) else value


def _bounded(value: object, depth: int = 0) -> object:
    if isinstance(value, str):
        return value[:MAX_TEXT]
    if isinstance(value, list):
        return [] if depth >= MAX_DEPTH else [_bounded(item, depth + 1) for item in value[:MAX_ITEMS]]
    if isinstance(value, dict):
        if depth >= MAX_DEPTH:
            return {}
        return {str(key)[:MAX_TEXT]: _bounded(item, depth + 1) for key, item in list(value.items())[:MAX_KEYS]}
    return value


def bounded_result(result: ProbeResult) -> ProbeResult:
    """`result` with every answer-supplied value cut to the caps of the module docstring."""
    def most(name: str) -> int:  # 1.40.0: of several readings the probe keeps MAX_TOOLS of the first and as many others
        return 2 * MAX_ITEMS if name in result.lists_doubtful else MAX_ITEMS

    metadata = result.auth_server_metadata
    if metadata is not None:
        metadata = dataclasses.replace(
            metadata, issuer=_text(metadata.issuer), registration_endpoint=_text(metadata.registration_endpoint),
            grant_types_supported=tuple(str(grant)[:MAX_TEXT] for grant in metadata.grant_types_supported[:MAX_ITEMS]))
    return dataclasses.replace(
        result, discover=_bounded(result.discover), initialize=_bounded(result.initialize),
        negotiated_version=_text(result.negotiated_version), www_authenticate=_text(result.www_authenticate),
        post_content_type=_text(result.post_content_type), get_content_type=_text(result.get_content_type),
        resource_metadata=_bounded(result.resource_metadata), auth_server_metadata=metadata,
        tools=tuple(dataclasses.replace(tool, name=tool.name[:MAX_TEXT], description=tool.description[:MAX_TEXT],
                                        annotations=_bounded(tool.annotations)) for tool in result.tools[:most("tools")]),
        list_result_meta=_bounded(result.list_result_meta), capabilities=_bounded(result.capabilities) or {},
        instructions=None if result.instructions is None else result.instructions[:prober.MAX_INSTRUCTIONS],
        other_instructions=tuple(text[:prober.MAX_INSTRUCTIONS] for text in result.other_instructions),
        prompts=result.prompts[:most("prompts")], resources=result.resources[:most("resources")],
        resource_templates=result.resource_templates[:most("resource_templates")],
        schemas_dropped=tuple(name[:MAX_TEXT] for name in result.schemas_dropped[:most("tools")]),
        schemas_unreadable=tuple(name[:MAX_TEXT] for name in result.schemas_unreadable[:most("tools")]))


def event_logger(log: Callable[[str], None]) -> Callable[[str, dict], None]:
    """`--verbose`: one line per connection (host, method, status, time) and per failed probe."""
    def on_event(name: str, fields: dict) -> None:
        if name == "net_request":
            log(escape.terminal(f"net: {fields.get('method')} {fields.get('host')} {fields.get('status')} "
                                f"({fields.get('ms')} ms)"))
        elif name == "probe_failed":
            log(escape.terminal(f"probe: failed ({fields.get('error_class')})"))
    return on_event


def gated_fetcher(fetcher_factory: Callable[[], Fetcher], budget: _Budget,
                  paging: threading.Event | None = None) -> tuple[Fetcher, threading.Event]:
    """A fetcher whose every connection first takes one from the phase's `budget`; `refused` is set when it was refused
    one (the task then keeps nothing and is `budget`). A refusal while `paging` is set (an MCP probe's request for a later
    page of a list, 1.16.1) is not: it only ends that list, read in part, and the probe keeps what it read."""
    refused = threading.Event()

    def gate() -> None:
        if not budget.take():
            if paging is None or not paging.is_set():
                refused.set()
            raise FetchError("budget")

    fetcher = fetcher_factory()
    fetcher._gate = gate
    return fetcher, refused


def judge_seconds(deadline: Deadline | None) -> tuple[float, str]:
    """How long the server whose turn it is may be judged, and whose limit that is: `server` (`JUDGE_SECONDS`) or, when the scan
    has less than that left until its `deadline`, `scan`. The result is a number of seconds and no reading of a clock, because the
    scan's clock need not be the phase's."""
    if deadline is None:
        return JUDGE_SECONDS, "server"
    seconds = min(JUDGE_SECONDS, max(JUDGE_LEAST_SECONDS, deadline.at - deadline.clock()))
    return seconds, "scan" if seconds < JUDGE_SECONDS else "server"


def _probe_one(target: ProbeTarget, rules: RuleSet, budget: _Budget, fetcher_factory: Callable[[], Fetcher],
               now_iso: str, org_budget: Callable[[], OrgRuleBudget] | None = None, deadline: Deadline | None = None
               ) -> tuple[ProbeReport, list[ReportFinding], str | None]:
    if budget.spent:
        return ProbeReport(target.item, "skipped", "budget", None), [], None
    if (refusal := refusal_of(target)) is not None:
        return ProbeReport(target.item, "skipped", "refused", None), [], refusal
    paging = threading.Event()
    fetcher, refused = gated_fetcher(fetcher_factory, budget, paging)
    result = prober.probe(fetcher, target.url, release=__version__, now_iso=now_iso, clock=budget.clock, paging=paging)
    if refused.is_set():  # the budget ran out during this probe: nothing of it is kept
        return ProbeReport(target.item, "skipped", "budget", None), [], None
    if result.error in REFUSALS and not result.reachable:
        return ProbeReport(target.item, "skipped", "refused", None), [], result.error
    bounded = bounded_result(result)
    with budget.judging:  # every clock of the judging starts in here, so the wait for other servers costs this one nothing
        seconds, limit = judge_seconds(deadline)
        given = {"org_rule_budget": org_budget()} if org_budget is not None else {}
        evaluated = evaluate_probe(bounded, rules, deadline=Deadline.after(seconds, budget.clock), **given)
        listing = toolhash.listing_of(bounded)  # also when the time was over: a limit takes no pinned list out of a comparison
    findings = [ReportFinding(dataclasses.replace(finding, location=Location(target.path, target.line)), target.item)
                for finding in evaluated.findings]
    # The server decides how much it sends, so a list longer than the probe reads is shown, never a failed scan (README
    # "Limits"); SW-MCP-011 judged what was read. Tools keep their 1.9.0 rule: a list not read whole keeps SW-MCP-001 high.
    incomplete = tuple(name for name in result.lists_read if not getattr(result, f"{name}_complete"))
    tools = tuple(tool.name for tool in result.tools)[:MAX_TOOL_NAMES]
    return ProbeReport(target.item, "probed", None, evaluated, incomplete, tools, listing,
                       _not_read(result), result.tools_partial, result.capabilities_unread, result.lists_doubtful,
                       result.lists_cut, schemas_dropped=bounded.schemas_dropped,
                       schemas_unreadable=bounded.schemas_unreadable,
                       judge_limit=limit if evaluated.not_judged is not None else None), findings, None


def _not_read(result: ProbeResult) -> tuple[str, ...]:
    """1.37.0 (P6-7): `ProbeReport.not_read`. `tools` whenever `tools/list` gave no list (refused without a credential, say); the
    other lists when the server declared the capability. Nothing for a server that never answered: the probe did not reach it."""
    declared = {"prompts": "prompts", "resources": "resources", "resource_templates": "resources"}
    lists = {name for name, capability in declared.items()
             if isinstance(result.capabilities.get(capability), dict) and name not in result.lists_read}
    if result.tools_source != "probe" or (result.tools_partial is not None and not result.tools):
        lists.add("tools")  # 1.40.0: also a tool list that came to nothing because the answer was not read whole
    return tuple(sorted({*lists, *result.members_not_read})) if result.reachable else ()


class ProbeTask(Protocol):
    """One unit of the probe phase (O4 spec 6.5): `item` names it, `kind` is `mcp`, `agent` or `keyset`, `run` does it under the
    phase's `budget` with a fetcher the task gates itself (`gated_fetcher`: the gate is per task), `skipped` is what the task
    is when the phase never ran it (over its cap). The outcome type is the kind's own."""

    item: str
    kind: ClassVar[str]

    def run(self, fetcher_factory: Callable[[], Fetcher], budget: _Budget) -> Any: ...

    def skipped(self) -> Any: ...


@dataclass(frozen=True)
class McpTask:
    """The probe of one MCP server: `_probe_one`, unchanged."""
    target: ProbeTarget
    rules: RuleSet
    now_iso: str
    org_budget: Callable[[], OrgRuleBudget] | None = None
    deadline: Deadline | None = None
    kind: ClassVar[str] = "mcp"

    @property
    def item(self) -> str:
        return self.target.item

    def run(self, fetcher_factory: Callable[[], Fetcher], budget: _Budget) -> tuple[ProbeReport, list[ReportFinding], str | None]:
        return _probe_one(self.target, self.rules, budget, fetcher_factory, self.now_iso, self.org_budget, self.deadline)

    def skipped(self) -> tuple[ProbeReport, list[ReportFinding], str | None]:
        return ProbeReport(self.target.item, "skipped", "limit", None), [], None


DOUBTFUL = "the answer can be read in more than one way or did not end, so a client may be shown others"
# 1.40.0: the words of the notices for an answer that was not read whole, by the reason `ProbeResult.tools_partial` holds
UNREAD_REASONS = {
    "too_large": "its answer was larger than the probe reads (1 MiB)",
    "not_received": "its answer did not arrive whole within the probe's size and time limits",
    "unreadable": ("its answer is in a form the probe does not read (text that is not valid JSON, JSON nested too deep, a number "
                   "too long, a batch, a compression, or another content type)"),
    "other_status": "its answer came under a success status other than 200, which the probe does not read",
    "redirected": "the server redirects the request, and the probe does not follow it",
    "ambiguous": "its answer can be read in more than one way or did not end, so a client may be shown other tools",
}
CAPABILITIES_UNREAD = ("the server's answer to server/discover or initialize was not read: {reason}. The prompts, resources and "
                       "instructions it gives were not checked")


CAPABILITIES_AMBIGUOUS = ("the server's answer to server/discover or initialize can be read in more than one way or did not "
                          "end: the prompts, resources and instructions the probe could read were checked, and a client may be "
                          "shown others")


def unread_notices(report: ProbeReport) -> list[Notice]:
    """1.40.0: the notices `probe_list_incomplete` of a probed server whose tool list, or whose answer to
    `server/discover` or `initialize`, did not arrive whole. A tool list read in part (a later page failed) says so; one
    that came to nothing says no tool was checked. Shown in every output, and never an error: the server decides how much
    it sends (docs/limits.md)."""
    found: list[Notice] = []
    if report.tools_partial in UNREAD_REASONS:
        reason = UNREAD_REASONS[report.tools_partial]
        if report.tools_partial == "redirected":
            text = (f"the server's tools were not read: {reason}. No tool was checked. Write the address it redirects to in the "
                    "configuration")
        elif report.tools and report.tools_partial == "ambiguous":
            text = (f"the server's tools were not read for certain: {reason}. Every tool the probe could read was checked, "
                    "and SW-MCP-001 stays high")
        elif report.tools:
            text = (f"the server's tools were read only in part: {reason}. The tools after it were not checked, and SW-MCP-001 "
                    "stays high")
        else:
            text = f"the server's tools were not read: {reason}. No tool was checked, and SW-MCP-001 stays high"
        found.append(Notice("probe_list_incomplete", report.item, text))
    if report.capabilities_unread in UNREAD_REASONS:
        found.append(Notice("probe_list_incomplete", report.item,
                            CAPABILITIES_AMBIGUOUS if report.capabilities_unread == "ambiguous"
                            else CAPABILITIES_UNREAD.format(reason=UNREAD_REASONS[report.capabilities_unread])))
    return found


SCHEMAS_NAMED = 5  # tools a notice names; the rest are a number, or a server could fill a report with its names
_TOOL_NAME_SHOWN = 64  # characters of each


def _named(tools: tuple[str, ...]) -> str:
    """The names of `tools` as a notice shows them, each masked and cleaned before it is cut."""
    shown = ", ".join(shown_name(name)[:_TOOL_NAME_SHOWN] for name in tools[:SCHEMAS_NAMED])
    return shown + (f" and {len(tools) - SCHEMAS_NAMED} more" if len(tools) > SCHEMAS_NAMED else "")


def schema_notices(report: ProbeReport) -> list[Notice]:
    """1.46.0: the notices of a probed server whose tools have an input schema the probe did not keep, with the names of the tools
    last, and of one with more findings than a scan keeps. Like every limit on what a server sends, each is said and none is an
    error (docs/limits.md)."""
    found: list[Notice] = []
    if tools := report.schemas_dropped:
        size = f"larger than the probe keeps ({prober.MAX_SCHEMA_BYTES // 1024} KiB)"
        said = (f"the input schema of 1 tool was {size} and was not read; its description was checked" if len(tools) == 1
                else f"the input schemas of {len(tools)} tools were {size} and were not read; their descriptions were checked")
        found.append(Notice("probe_list_incomplete", report.item, f"{said}: {_named(tools)}"))
    if tools := report.schemas_unreadable:
        why = "could not be read (not a JSON object, a value JSON does not allow, or nested too deep)"
        said = (f"the input schema of 1 tool {why}; its description was checked" if len(tools) == 1
                else f"the input schemas of {len(tools)} tools {why}; their descriptions were checked")
        found.append(Notice("probe_list_incomplete", report.item, f"{said}: {_named(tools)}"))
    if report.result is not None and report.result.truncated:
        found.append(Notice("findings_truncated", report.item, f"{report.result.truncated} more findings were not kept"))
    return found


RULES_NAMED = 3  # rules a notice names; the rest are a number, so that the longest message is still uploaded whole


def limit_passed(report: ProbeReport) -> str:
    """Which limit ended the judging of a server, as the notice and the error for an organisation's rule say it."""
    return "the scan's --time-limit passed" if report.judge_limit == "scan" else (
        f"the {JUDGE_SECONDS:g} seconds for judging one server passed")


def judging_notices(report: ProbeReport) -> list[Notice]:
    """The notice of a probed server that was judged only in part: which limit passed, the rules that did not finish and how many
    texts SW-MCP-011 did not read to the end. Shown in every output and never an error, because the server decides how much there
    is to judge (docs/limits.md). A rule of the organisation that did not finish is an error besides (`run.py`), as it is when
    its own budget ends: an organisation's policy that was not applied whole passes no gate. It holds nothing the server wrote."""
    missing = report.result.not_judged if report.result is not None else None
    if missing is None:
        return []
    rules = ", ".join(missing.rules[:RULES_NAMED])
    if (more := len(missing.rules) - RULES_NAMED) > 0:
        rules += " and 1 more rule" if more == 1 else f" and {more} more rules"
    texts = ((missing.tools, "tool"), (missing.prompts, "prompt"), (missing.resources, "resource"),
             (missing.resource_templates, "resource template"), (missing.instructions, "instruction text"))
    unread = ", ".join(f"{count} {text}" if count == 1 else f"{count} {text}s" for count, text in texts if count)
    said = [f"{limit_passed(report)} before this server was judged in full", f"Not finished: {rules}",
            *([f"Not read to the end: {unread}"] if unread else []), "The findings until then are kept"]
    return [Notice("probe_not_judged", report.item, ". ".join(said))]


@dataclass
class PhaseResult:
    """What the phase made. `reports` and `findings` are the MCP servers' (reports in item order); `agents` and `keysets` are
    the outcomes of the agent and key-set tasks, in the order the tasks were given, the ones over their caps as `skipped()`."""
    reports: list[ProbeReport]
    findings: list[ReportFinding]
    agents: list[Any] = field(default_factory=list)
    keysets: list[Any] = field(default_factory=list)


def run_combined(targets: Sequence[ProbeTarget], rules: RuleSet, *, agent_tasks: Sequence[ProbeTask] = (),
                 keyset_tasks: Sequence[ProbeTask] = (), fetcher_factory: Callable[[], Fetcher],
                 clock: Callable[[], float] = time.monotonic, now_iso: str, notices: list[Notice] | None = None,
                 org_budget: Callable[[], OrgRuleBudget] | None = None, deadline: Deadline | None = None,
                 agents_apart: bool = False) -> PhaseResult:
    """Runs the MCP probes, then the agent tasks, then the key-set tasks under one budget (300 connections, 120 s, four at a
    time). Reports are in item order, whatever order the workers finished in; every MCP skip is also a `probe_skipped` notice
    in `notices` (a refusal names its code and nothing else). With `org_budget` (connected mode, O3 spec 6.5) each probed
    server's org rules run under a budget of their own. `deadline` is the scan's, when it has one: it shortens the judging of a
    server (`judge_seconds`) and stops no connection. With `agents_apart` (1.47.0) the agent tasks and then the key-set tasks run
    beside the servers and not after them, on workers and connections of their own; the results are in the same order either
    way."""
    ordered = sorted(targets, key=lambda target: (target.added, target.item))
    chosen, over = ordered[:MAX_SERVERS], ordered[MAX_SERVERS:]
    agents, agents_over = list(agent_tasks[:MAX_AGENTS]), list(agent_tasks[MAX_AGENTS:])
    keysets, keysets_over = list(keyset_tasks[:MAX_CARD_KEYSETS]), list(keyset_tasks[MAX_CARD_KEYSETS:])
    servers: list[ProbeTask] = [McpTask(target, rules, now_iso, org_budget, deadline) for target in chosen]
    budget = _Budget(clock, seconds=BUDGET_SECONDS, requests=MAX_REQUESTS)
    own = _Budget(clock, seconds=BUDGET_SECONDS, requests=MAX_AGENT_REQUESTS) if agents_apart else budget
    with (ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="spellwarden-probe") as pool,
          ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="spellwarden-agent") as beside):  # no task, no thread
        others = [*agents, *keysets]
        apart = beside.map(lambda task: task.run(fetcher_factory, own), others if agents_apart else [])
        shared = servers if agents_apart else [*servers, *others]
        outcomes = [*pool.map(lambda task: task.run(fetcher_factory, budget), shared), *apart]
    mcp = outcomes[:len(chosen)]
    reports = [report for report, _, _ in mcp] + [ProbeReport(t.item, "skipped", "limit", None) for t in over]
    findings = [finding for _, found, _ in mcp for finding in found]
    if notices is not None:
        refusals = {report.item: code for report, _, code in mcp if code is not None}
        for report in reports:
            if report.status == "skipped":
                reason = f"{report.skip_reason}: {refusals[report.item]}" if report.item in refusals else report.skip_reason
                advice = REFUSAL_ADVICE.get(refusals.get(report.item, ""))
                notices.append(Notice("probe_skipped", report.item, f"not probed ({reason}){f'. {advice}' if advice else ''}"))
            notices.extend(unread_notices(report))
            for name in report.incomplete_lists:
                if name in report.lists_doubtful:
                    notices.append(Notice("probe_list_incomplete", report.item, f"the server's {name.replace('_', ' ')} were not "
                                          f"read for certain: {DOUBTFUL}. Every one the probe could read was checked"))
                    continue
                notices.append(Notice("probe_list_incomplete", report.item,
                                      f"the server's {name.replace('_', ' ')} were not read whole (the probe reads at most "
                                      f"{prober.MAX_LISTED} entries over at most {prober.MAX_PAGES} pages, and stops at a page "
                                      "it cannot read, a repeated cursor or page, or its time limit); only those read were "
                                      "checked"))
            notices.extend(schema_notices(report))
            notices.extend(judging_notices(report))
    reports.sort(key=lambda report: report.item)
    agent_outcomes = outcomes[len(chosen):len(chosen) + len(agents)] + [task.skipped() for task in agents_over]
    keyset_outcomes = outcomes[len(chosen) + len(agents):] + [task.skipped() for task in keysets_over]
    return PhaseResult(reports, findings, agent_outcomes, keyset_outcomes)


def run_phase(targets: Sequence[ProbeTarget], rules: RuleSet, *, fetcher_factory: Callable[[], Fetcher],
              clock: Callable[[], float] = time.monotonic, now_iso: str, notices: list[Notice] | None = None,
              org_budget: Callable[[], OrgRuleBudget] | None = None,
              deadline: Deadline | None = None) -> tuple[list[ProbeReport], list[ReportFinding]]:
    """Probes `targets` under the budget: the MCP-only form of `run_combined`, which every caller before 1.3.0 used."""
    result = run_combined(targets, rules, fetcher_factory=fetcher_factory, clock=clock, now_iso=now_iso, notices=notices,
                          org_budget=org_budget, deadline=deadline)
    return result.reports, result.findings
