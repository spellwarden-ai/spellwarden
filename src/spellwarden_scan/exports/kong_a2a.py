"""The second file of the Kong export (1.47.0), for a pack with a delegation policy: a decK file with one service and one route
per agent that has an endpoint, and one more of each for its agent card. On the route of an agent, `acl` lets in the groups of the
callers the policy names (SW-DG-009) and `ai-a2a-proxy` writes the call statistics (SW-DG-013); the route of a card has no `acl`,
because a caller reads the card before it signs in. `log_payloads` is never set: what agents say to each other stays out of the
gateway's logs.

A route takes every path that starts with its own, the longest one first, and Kong appends the rest to the address of the service.
`ai-a2a-proxy` rewrites the addresses in a card, so the route of an agent also takes the path its card will name
(`advertised_path`). A card gets no route when it would name a path outside `/a2a/<id>`, or when its address is at or above an
endpoint, which every caller could then reach past the `acl`.

Text of the pack reaches the YAML only through the serialiser, a comment or the README only through `comment_safe`, and never at
the start of a line, a list entry or a table row."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass

import yaml

from spellwarden_scan.agentconfig import url_parts
from spellwarden_scan.exports import TEXT_MAX, VENDOR_LINE, coverage
from spellwarden_scan.identity import WELL_KNOWN_CARD, normalise_url, resolved_card_url
from spellwarden_scan.packs import DelegationPolicy, PackDocument, PolicyAgent
from spellwarden_scan.text import comment_safe

RULE_PREFIX = "SW-DG-"  # the rules on agent-to-agent calls, which this file and not the first one speaks of
_CALLERS, _RECORD = "SW-DG-009", "SW-DG-013"  # the two Kong enforces
_ANY = "*"
_CELL_MAX = 1000  # a table row stays under TEXT_MAX, so that its last `|` is never cut off
_LINE_MAX = 10_000  # above the longest step or limit a pack can give (99 route paths)

_VERSIONS = (
    "Needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering for ai-a2a-proxy.",
    "For A2A 1.0 agents use 3.14.0.16, 3.15.0.9, 3.16.0.1 or later; for agent cards read through the gateway use 3.16.0.5 or "
    "later.",
    "Kong accepts HTTPS only on a route that names no protocols (since 3.14).",
)
_NO_ENDPOINT_PACK = "This pack names no agent with an endpoint, so it has nothing to configure in Kong for agent-to-agent calls."
_NO_ENDPOINT = "no endpoint in the pack"
_QUERY = "its card address has a query, which a Kong service cannot hold"
_OTHER_ADDRESS = "the gateway's copy of its card would name another address; give callers https://<gateway>{path}"
_ABOVE_ENDPOINT = ("its card address is that of an endpoint of this pack or lies above one, and a route to a card has no caller "
                   "limit; give callers https://<gateway>{path}")
_ANY_CALLER = ("Any caller that passes the authentication plugin you attach may reach {name}, and anyone if you attach none: its "
               "callers are not limited in this pack. Kong cannot tell the agents of this pack from other callers here; CI "
               "checks that no agent of this pack calls it unless the pack names that agent.")
# The authentication plugins of Kong for each way to sign in that a policy may accept.
_AUTH_PLUGINS = {
    "api_key": "key-auth",
    "http_bearer": "jwt or openid-connect",
    "http_other": "the plugin for your scheme, such as basic-auth or hmac-auth",
    "oauth2": "openid-connect",
    "openid_connect": "openid-connect",
    "mtls": "mtls-auth: Kong's plugin for client certificates; Spellwarden has not run it with this file",
}
# What an open address of an agent means when the file limits no caller, so holds no `acl` and no group.
_PAST_IT = "a caller can reach the agent without passing it."
_ENCODED = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = re.compile(r"[A-Za-z0-9._~-]")


@dataclass(frozen=True, slots=True)
class A2AExport:
    """What agent-to-agent calls add to the Kong export: the file by its path (empty when there is nothing to configure), the
    numbered steps and the limits of the README, which it prints as they are, and its lines after the limits, which it passes
    through `comment_safe`."""

    files: dict[str, bytes]
    install: tuple[str, ...]
    limits: tuple[str, ...]
    extra: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Routed:
    """An agent with an endpoint: the paths of its route, and the address of its card or, when the card gets no route, why."""

    agent: PolicyAgent
    paths: tuple[str, ...]
    card_url: str
    no_card: str | None


def a2a_yaml_path(doc: PackDocument) -> str:
    return f"kong/spellwarden-{doc.pack_id}-{doc.version}-a2a.yaml"


# --- addresses ------------------------------------------------------------------------------------------------------

def _agent_path(agent_id: str) -> str:
    return f"/a2a/{agent_id}"


def _card_path(agent_id: str) -> str:
    return f"{_agent_path(agent_id)}/{WELL_KNOWN_CARD}"


def advertised_path(agent_id: str, card_path: str, endpoint_path: str) -> str | None:
    """The path of the address `ai-a2a-proxy` writes into the card of an agent that is read through the gateway, as it was seen on
    3.16.0.5 and 3.17.0.0. A card is asked for at `/a2a/<id>/.well-known/agent-card.json`: when that ends with the path of the
    card at the agent (`card_path`), what is before it is followed by the path of the endpoint; otherwise it is `/a2a/<id>`. None
    for a `card_path` that is no absolute path."""
    if not card_path.startswith("/"):
        return None
    asked = _card_path(agent_id)
    return asked.removesuffix(card_path) + endpoint_path if asked.endswith(card_path) else _agent_path(agent_id)


def _path(url: str) -> str:
    parts = url_parts(url)
    return parts.path if parts is not None else ""


def _decoded(text: str) -> str:
    """`text` with each letter, digit, `-`, `.`, `_` and `~` that is percent-encoded written as itself, and any other escape in
    upper case: the form in which a gateway compares paths."""
    def plain(match: re.Match) -> str:
        char = chr(int(match.group(1), 16))
        return char if _UNRESERVED.fullmatch(char) else match.group().upper()

    return _ENCODED.sub(plain, text)


def _within(path: str, agent_id: str) -> bool:
    """True when a call to `path` is a call to `/a2a/<id>` or below it, also after the gateway has joined `//` and followed `.`
    and `..`: a path with one of those could be the route of another agent, so it is not."""
    own = _agent_path(agent_id)
    plain = _decoded(path)
    return (path == own or path.startswith(own + "/")) and "//" not in plain and not {".", ".."} & set(plain.split("/"))


def _below(url: str) -> str:
    """An address as the start of every address at or below it, in one spelling: that of `normalise_url`, with `//`, `.` and `..`
    read out of the path."""
    address = normalise_url(_decoded(url)) or ""
    path = _path(address)
    segments: list[str] = []
    for segment in path.split("/"):
        if segment == "..":
            del segments[-1:]
        elif segment not in ("", "."):
            segments.append(segment)
    return "/".join([address.removesuffix(path), *segments]) + "/"


def _routed(agents: Sequence[PolicyAgent]) -> list[_Routed]:
    """The agents with an endpoint, in the order of the policy."""
    served = [agent for agent in agents if agent.endpoint is not None]
    endpoints = [_below(agent.endpoint) for agent in served]
    found = []
    for agent in served:
        own = _agent_path(agent.id)
        card_url = resolved_card_url(agent.card_url)
        named = advertised_path(agent.id, _path(card_url), _path(agent.endpoint))
        within = named is not None and _within(named, agent.id)
        paths = (own,)
        if within and len(named) > len(own + "/") and _decoded(named) != _card_path(agent.id):
            paths += (named,)
        card, no_card = _below(card_url), None
        if "?" in card_url:
            no_card = _QUERY
        elif not within:
            no_card = _OTHER_ADDRESS.format(path=own)
        elif any(endpoint.startswith(card) for endpoint in endpoints):
            no_card = _ABOVE_ENDPOINT.format(path=own)
        found.append(_Routed(agent, paths, card_url, no_card))
    return found


# --- the file -------------------------------------------------------------------------------------------------------

def _group(caller: str) -> str:
    """The Kong group of a caller the policy names: `sw-agent-<id>`, or `sw-repo-` and the start of the SHA-256 of the repository
    identity as the pack writes it."""
    kind, _, name = caller.partition(":")
    return f"sw-agent-{name}" if kind == "agent" else "sw-repo-" + hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]


def _limited(agent: PolicyAgent, on: Sequence[str]) -> bool:
    """True when the route of the agent lets in only the groups of its callers."""
    return _CALLERS in on and _ANY not in agent.callers


def _service(name: str, url: str, paths: Sequence[str], plugins: list[dict]) -> dict:
    route: dict = {"name": name, "paths": list(paths)}
    if plugins:
        route["plugins"] = plugins
    return {"name": name, "url": url, "routes": [route]}


def _statistics(on: Sequence[str]) -> list[dict]:
    """A new value for each route: one used twice would be written as a YAML anchor and an alias."""
    return [{"name": "ai-a2a-proxy", "config": {"logging": {"log_statistics": True}}}] if _RECORD in on else []


def _services(routed: Sequence[_Routed], on: Sequence[str]) -> list[dict]:
    ids = {entry.agent.id for entry in routed}
    services = []
    for entry in routed:
        agent = entry.agent
        plugins = _statistics(on)
        if _limited(agent, on):
            plugins.append({"name": "acl", "config": {"allow": [_group(caller) for caller in agent.callers],
                                                      "include_consumer_groups": True}})
        services.append(_service(f"sw-a2a-{agent.id}", agent.endpoint, entry.paths, plugins))
        if entry.no_card is None:
            # the agent `<id>-card` may have a service of that name; an id holds no dot, so the other name is free
            ending = ".card" if f"{agent.id}-card" in ids else "-card"
            services.append(_service(f"sw-a2a-{agent.id}{ending}", entry.card_url, (_card_path(agent.id),), _statistics(on)))
    return services


def _file(doc: PackDocument, routed: Sequence[_Routed], callers: Sequence[str], on: Sequence[str], built_at: str) -> bytes:
    enforced, cannot, _ = coverage(doc, "kong")
    enforced = [label for label in enforced if label.startswith(RULE_PREFIX)]
    reasons = [f"{rule_id} ({reason})" for rule_id, reason in cannot if rule_id.startswith(RULE_PREFIX)]
    header = [
        f'Spellwarden policy export: pack "{comment_safe(doc.name, TEXT_MAX)}" {comment_safe(doc.version)}, '
        f"built {comment_safe(built_at)}. Agent-to-agent calls.",
        f"Enforced here: {', '.join(enforced) or 'nothing'}.",
        f"Not enforced by this target: {', '.join(reasons) or 'none'}.",
        "Kong limits only the calls that pass through it. Close each agent's own address to everything but this gateway, or "
        + ("a caller this file refuses can call the agent directly." if callers else _PAST_IT),
        *_VERSIONS,
        VENDOR_LINE,
    ]
    document: dict = {"_format_version": "3.0"}
    if callers:
        document["consumer_groups"] = [{"name": name} for name in dict.fromkeys(map(_group, callers))]
    document["services"] = _services(routed, on)
    body = yaml.safe_dump(document, sort_keys=False, width=4096)
    return ("".join(f"# {line}\n" for line in header) + body).encode("utf-8")


# --- the README -----------------------------------------------------------------------------------------------------

def _install(doc: PackDocument, policy: DelegationPolicy, callers: Sequence[str]) -> list[str]:
    identities = ", ".join(f"{kind} ({_AUTH_PLUGINS[kind]})" for kind in policy.accept_identities)
    steps = [
        f"Merge {a2a_yaml_path(doc)} into your decK state with deck file merge. Never sync this file alone: deck gateway sync "
        "removes every entity that is not in the files it is given.",
        "Attach an authentication plugin to each sw-a2a-* service or route that is not a card's. This pack accepts these "
        f"identities and no other, each with the plugin to use: {identities}.",
    ]
    if callers:
        steps.append("Put each caller's consumer in its group: write the name of the group as an ACL group on the consumer "
                     f"(decK: acls: [{{group: {_group(callers[0])}}}]). The table under Callers and groups names the caller of "
                     "each group.")
    return [
        *steps,
        f"Attach an authentication plugin to a card route (its path ends in /{WELL_KNOWN_CARD}) only if the card must stay "
        "private.",
        "Run deck gateway diff, check the changes, then run deck gateway sync. Attach the authentication plugins before you "
        f"sync: until then {'a route without an acl plugin' if callers else 'each route'} is open to anyone.",
    ]


def _also_reached(routed: Sequence[_Routed], on: Sequence[str]) -> list[str]:
    """A line for each agent whose caller limit the route of another agent passes by: an endpoint at or below that agent's own is
    reached through its route too. One file cannot close that, so the README says it."""
    addresses = [(entry.agent, _below(entry.agent.endpoint), set(entry.agent.callers)) for entry in routed]
    lines = []
    for agent, address, callers in addresses:
        if not _limited(agent, on):
            continue
        others = [_agent_path(other.id) for other, above, theirs in addresses
                  if other.id != agent.id and address.startswith(above) and not theirs <= callers]
        if others:
            lines.append(f"Agent {agent.id} is also reached through {', '.join(others)}: its endpoint is at or below the "
                         "endpoint of those agents, so whoever may call them reaches it too, past its own callers. Give it an "
                         "address outside theirs to keep it apart.")
    return lines


def _limits(doc: PackDocument, routed: Sequence[_Routed], callers: Sequence[str], on: Sequence[str]) -> list[str]:
    limits = [
        "Kong limits only the calls that pass through it. Each agent still answers at its own address: its agent card names that "
        "address, and so does this pack's card address, which is the one your repositories list and CI checks. Close the agent's "
        "own address to everything but the gateway (a network rule, or mutual TLS whose client certificate only the gateway "
        "holds), or " + ("a caller that the acl plugin refuses can call the agent directly." if callers else _PAST_IT),
    ]
    limits += [f"{rule_id}: {reason}." for rule_id, reason in coverage(doc, "kong")[1] if rule_id.startswith(RULE_PREFIX)]
    if _CALLERS not in on:
        limits.append(f"{_CALLERS} is off in this pack, so no route of this file limits its callers.")
    needs = ["ai-a2a-proxy needs Kong Gateway 3.14 or later with the AI Gateway Enterprise offering."]
    if callers:
        needs.append("Consumer groups need a Kong licence as well.")
    if callers or _RECORD in on:  # else the file holds services and routes only
        needs.append("This file does not load into Kong's open-source gateway, which ends at 3.9: the image kong:3.9.5 refuses "
                     "it.")
    limits += [*_VERSIONS, " ".join(needs)]
    if _RECORD in on:
        limits += [
            "On a gateway before 3.16.0.5 a card read through the gateway names an address without the route's prefix: give "
            "clients https://<gateway>/a2a/<id> by hand.",
            "ai-a2a-proxy rewrites every interface of a card. The ones other than the endpoint in this pack are rewritten too, "
            "and this file does not serve them.",
        ]
    else:
        limits.append(f"{_RECORD} is off in this pack, so this file holds no ai-a2a-proxy plugin and a card read through the "
                      "gateway names the agent's own address: give clients https://<gateway>/a2a/<id> by hand.")
    own = _agent_path(routed[0].agent.id)
    limits += [
        f"The path of a route is a prefix: {own} also takes {own}X, behind the same plugins. No agent the pack does not name "
        "becomes reachable, unless it answers below an endpoint of this pack.",
        *_also_reached(routed, on),
        ("A route with an acl plugin and no authentication plugin refuses every call with 401. A route without an acl plugin "
         "lets anyone in until you attach an authentication plugin.") if callers else
        "A route of this file lets anyone in until you attach an authentication plugin.",
        "The route of a card has no caller limit, because a caller reads the card before it signs in.",
        f"Spellwarden ran {'this configuration' if callers else 'a file of this kind'} on Kong Gateway 3.16.0.5 and 3.17.0.0 "
        f"with key-auth{', ACL groups and consumer groups' if callers else ''}. It has not run it on a licensed production data "
        "plane.",
    ]
    if callers:
        group = _group(callers[0])
        limits += [
            "The file also names the groups under consumer_groups, and the acl plugin lets in the members of such a group too. "
            "Use the ACL group on the consumer, or name the members.",
            "For a gateway without a database, name the members under consumer_group_consumers, either at the top level of the "
            f"file (consumer_group_consumers: [{{consumer: orders, consumer_group: {group}}}]) or inside the group "
            "(consumer_group_consumers: [{consumer: orders}]). Never write groups inside a consumer, or consumers inside a "
            "group: such a gateway stops when it reads either.",
        ]
    limits.append("The address in the card and a call to that address were checked one after the other, not with one A2A client "
                  "that does both.")
    return limits


def _not_configured(policy: DelegationPolicy, routed: Sequence[_Routed]) -> list[str]:
    no_card = {entry.agent.id: entry.no_card for entry in routed}
    rows = []
    for agent in policy.agents:
        if agent.id not in no_card:
            rows.append(f"- Agent {agent.id} ({agent.name}): {_NO_ENDPOINT}")
        elif no_card[agent.id] is not None:
            rows.append(f"- The card of agent {agent.id} ({agent.name}): {no_card[agent.id]}")
    return ["", "## Not configured", "", *rows] if rows else []


def _cell(text: str) -> str:
    """Text of the pack in a table: a backslash is escaped as well as a `|`, or one before it would undo its escape."""
    return comment_safe(text.replace("\\", "\\\\").replace("|", "\\|"), _CELL_MAX)


def _callers_and_groups(policy: DelegationPolicy, routed: Sequence[_Routed], callers: Sequence[str]) -> list[str]:
    names = {f"agent:{agent.id}": agent.name for agent in policy.agents}
    lines = []
    if callers:
        lines += ["", "| Group | Caller |", "| --- | --- |"]
        lines += [f"| {_group(caller)} | {_cell(names.get(caller, caller.partition(':')[2]))} |" for caller in callers]
    anyone = [entry.agent for entry in routed if _ANY in entry.agent.callers]
    if anyone:
        lines += ["", *(f"- {_ANY_CALLER.format(name=agent.name)}" for agent in anyone)]
    return ["", "## Callers and groups" if callers else "## Callers", *lines] if lines else []


def a2a_export(doc: PackDocument, *, built_at: str) -> A2AExport:
    """What the delegation policy of `doc` adds to its Kong export; nothing for a pack without one, and for a pack that turns off
    both rules Kong enforces. A pack whose agents have no endpoint gets no file, and a README that says so."""
    policy, on = doc.delegation, doc.enabled()
    if policy is None or not {_CALLERS, _RECORD} & set(on):
        return A2AExport({}, (), (), ())
    routed = _routed(policy.agents)
    if not routed:
        return A2AExport({}, (), (_NO_ENDPOINT_PACK,), tuple(_not_configured(policy, routed)))
    # the callers some route lets in, each once, in the order of their first use
    callers = list(dict.fromkeys(caller for entry in routed if _limited(entry.agent, on) for caller in entry.agent.callers))
    return A2AExport(
        {a2a_yaml_path(doc): _file(doc, routed, callers, on, built_at)},
        tuple(comment_safe(step, _LINE_MAX) for step in _install(doc, policy, callers)),
        tuple(comment_safe(limit, _LINE_MAX) for limit in _limits(doc, routed, callers, on)),
        tuple(_not_configured(policy, routed) + _callers_and_groups(policy, routed, callers)),
    )


__all__ = ["RULE_PREFIX", "A2AExport", "a2a_export", "a2a_yaml_path", "advertised_path"]
