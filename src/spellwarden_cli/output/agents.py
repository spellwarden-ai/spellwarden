"""What the text, Markdown and HTML reports say about each A2A agent (O4 spec 6.10): one description they all render, so that they
cannot disagree. Plain strings, not yet escaped: every string from a card is cut to 300 characters here and escaped by the
caller (`escape.terminal`, `escape.markdown`, `escape.html`)."""
from __future__ import annotations

from dataclasses import dataclass

from spellwarden_cli.report import AgentReport, Report

CUT = 300
KEY_SOURCES = {"keys_file": "the trusted key file", "jku": "the key set the card names"}
HOW_TO_VERIFY = "set a2a.keys to a key file of the repository, or run with --probe to fetch the key set the card names"
REMOTE_NOTE = "Findings on remote agents do not fail a pull or merge request; they fail the default-branch run."
# 1.47.0: the note on the agents a pull or merge request adds, whose findings count, unlike those `REMOTE_NOTE` is about
ADDED_NOTE = "Agents this request adds to a2a.agents are judged on this request, and a finding on one fails it."
# 1.47.0: the skip reasons said in words; any other is shown as the JSON report has it
SKIP_WORDS = {"from_request": "added by this request, so not fetched"}
# 1.47.0: what the delegation policy says of an agent, for each of `rules.a2a.DELEGATION_VALUES`
DELEGATION_WORDS = {
    "allowed": "allowed", "allowed_unchecked": "allowed, card not checked", "not_allowed": "not allowed",
    "not_judged": "not checked", "governed": "in the policy", "not_governed": "not in the policy",
}
# 1.47.0: an agent the private registry does not admit; the finding's item is `a2a-agent:` and the agent's address
AGENT_NOT_ADMITTED = "SW-REG-004"
REMOTE_NOTE_GATE = "SW-REG-004 is the exception: it counts on a pull or merge request too."
NOT_ADMITTED = "A2A agent not admitted in the private registry: {url}. Ask a registry administrator to add it"
SOURCES = {"repository": "repository", "remote": "remote agent"}


def short(text: object) -> str:
    text = str(text)
    return text if len(text) <= CUT else text[:CUT - 3] + "..."


@dataclass(frozen=True)
class AgentView:
    item: str
    origin: str
    summary: str
    signature: str | None
    unsigned: tuple[str, ...]
    checklist: tuple[str, ...]
    delegation: str | None = None  # 1.47.0: in words; None without a policy


def signature_text(agent: AgentReport) -> str | None:
    """The signature status with the key source next to it (6.6 step 5); when unverified, how to verify."""
    result = agent.result
    if result is None:
        return None
    outcomes = result.signatures
    status = result.signature_status
    if status == "unsigned":
        return "not signed"
    if status == "verified":
        verified = next(o for o in outcomes if o.outcome == "verified")
        return f"signature verified with {KEY_SOURCES.get(verified.key_source or '', 'a key')}"
    if status == "invalid":
        failed = {o.outcome.replace("_", " ") for o in outcomes if o.outcome not in ("no_key", "key_unavailable")}
        return f"signature invalid ({short(', '.join(sorted(failed)))})"
    if status == "refused":
        return "signature refused: " + short("; ".join(o.detail or o.outcome.replace("_", " ") for o in outcomes if o.outcome in (
            "malformed", "refused_alg")))
    reasons = sorted({o.detail or o.outcome.replace("_", " ") for o in outcomes})
    how = f"; to verify it, {HOW_TO_VERIFY}" if any(o.detail == "no_key_source" for o in outcomes) else ""
    return f"signature not verified ({short(', '.join(reasons))}){how}"


def view_of(agent: AgentReport) -> AgentView:
    origin = SOURCES[agent.source] + (f", {agent.path_form}" if agent.path_form else "")
    delegation = DELEGATION_WORDS[agent.delegation] if agent.delegation is not None else None
    result = agent.result
    if result is None:
        why = SKIP_WORDS.get(agent.skip_reason or "", agent.skip_reason) if agent.status == "skipped" else agent.fail_reason
        extra = f" {agent.fetch['http_status']}" if agent.fetch and agent.fetch.get("http_status") else ""
        return AgentView(agent.item, origin, f"{agent.status} ({why}{extra})", None, (), (), delegation)
    unsigned = tuple(short(pointer) for outcome in result.signatures for pointer in outcome.unsigned_members)
    versions = ", ".join(result.protocol_versions) or "none declared"
    summary = f"format {result.card_format}, protocol {versions}, migration {result.migration_status}"
    checklist = tuple(f"{item.order}. {short(item.text)}" for item in result.checklist)
    return AgentView(agent.item, origin, summary, signature_text(agent), unsigned, checklist, delegation)


def views(report: Report) -> list[AgentView]:
    return [view_of(agent) for agent in report.agents]


def remote_note_applies(report: Report) -> bool:
    return any(not agent.counts_toward_exit for agent in report.agents)


def added_note_applies(report: Report) -> bool:
    """1.47.0: whether the report has an agent the pull or merge request adds."""
    return any(agent.skip_reason == "from_request" for agent in report.agents)


def remote_note(report: Report) -> str:
    """The note to print when `remote_note_applies`: with an open SW-REG-004 it says that this finding counts all the same."""
    refused = any(rf.finding.rule_id == AGENT_NOT_ADMITTED for rf in report.unsuppressed())
    return f"{REMOTE_NOTE} {REMOTE_NOTE_GATE}" if refused else REMOTE_NOTE


def request_link(report: Report, name: str) -> str | None:
    """The link that asks for the admission of the agent `name`: that of the first refused agent of this name in the registry
    block. Two addresses that differ only in their query share a name, so an admitted or unjudged one is passed over."""
    registry = (report.connected or {}).get("registry") or {}
    for item in registry.get("items") or ():
        if item.get("kind") == "agent" and item.get("name") == name and item.get("in_scope") and item.get("admitted") is False:
            url = item.get("request_url")
            return url if isinstance(url, str) and url else None
    return None
