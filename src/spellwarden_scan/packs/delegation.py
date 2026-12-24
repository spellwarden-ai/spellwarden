"""The delegation policy of a pack document of schema 2 (1.47.0): which agents an organisation's agents may call over A2A,
who may call each, which skills may be handed over, how callers sign in and how long a chain of calls may grow.
`validate_delegation` reads the `delegation` member and refuses what is not exactly of its form, with a message that repeats
no text it has refused; `delegation_chain` finds the longest chain of calls the policy allows. Pure.

A caller of an agent is `*` (any caller outside the policy: a person's client, or an agent the policy does not list; never
another agent of the policy, which must be named), `agent:<id>` (that agent of the policy) or `repo:<repository identity>`
(the agent built from that repository)."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from spellwarden_scan.agentconfig import url_parts
from spellwarden_scan.identity import agent_identity, server_identity
from spellwarden_scan.packs.errors import PackError
from spellwarden_scan.text import valid_line

# How a caller signs in, by the security schemes of an agent card: an API key; HTTP authentication with the scheme `bearer`,
# or with any other; OAuth 2.0; OpenID Connect; a client certificate. A policy lists them in this order.
IDENTITY_KINDS: tuple[str, ...] = ("api_key", "http_bearer", "http_other", "oauth2", "openid_connect", "mtls")
# A repository as a CI run names it: the forge, its host (with a port when it has one of its own) and the path of the
# repository. Used with `fullmatch`, as every pattern here: `$` alone accepts a line break at the end of the text.
REPO_IDENTITY_RE = re.compile(r"^(github|gitlab|other):[a-z0-9.-]+(:[0-9]{2,5})?(/[A-Za-z0-9._-]+){1,64}$")
MAX_AGENTS = 100
MAX_CALLERS = 50
MAX_SKILLS = 100
MAX_CHAIN = 5
MAX_NAME = 80
MAX_ADDRESS = 1000
MAX_SKILL = 128
MAX_SERVICE = 128
ANY = "*"
_AGENT = "agent:"
_REPO = "repo:"
OUTSIDE = "outside"  # how a chain names its first caller; an agent of the policy may have the same word as its id
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
# A host name in lower case: of ASCII, only the characters a host is written with, so no `*`, `%`, quote or backslash.
_HOST = re.compile(r"[a-z0-9._\-\u0080-\U0010ffff]+")
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
_POLICY_KEYS = frozenset({"max_chain", "accept_identities", "agents"})
_AGENT_KEYS = frozenset({"id", "name", "card_url", "endpoint", "signing_key", "callers", "skills", "runtime_service",
                         "repository"})


@dataclass(frozen=True, slots=True)
class PolicyAgent:
    """An agent the organisation's agents may call. `card_url` is where its card is read, as `a2a.agents` of a repository's
    settings names an agent; `endpoint` the address a gateway forwards calls to; `signing_key` the RFC 7638 thumbprint of the
    key that signs the card; `runtime_service` the name this agent has in runtime traces as a caller; `repository` the
    repository it is built from, which makes a scan of that repository the caller `agent:<id>`."""

    id: str
    name: str
    card_url: str
    endpoint: str | None
    signing_key: str | None
    callers: tuple[str, ...]
    skills: tuple[str, ...]
    runtime_service: str | None
    repository: str | None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "card_url": self.card_url, "endpoint": self.endpoint,
            "signing_key": self.signing_key, "callers": list(self.callers), "skills": list(self.skills),
            "runtime_service": self.runtime_service, "repository": self.repository,
        }


@dataclass(frozen=True, slots=True)
class DelegationPolicy:
    max_chain: int | None  # None: no limit is checked
    accept_identities: tuple[str, ...]
    agents: tuple[PolicyAgent, ...]

    def to_dict(self) -> dict:
        """The `delegation` member of the pack document (a fresh copy every call)."""
        return {"max_chain": self.max_chain, "accept_identities": list(self.accept_identities),
                "agents": [agent.to_dict() for agent in self.agents]}


@dataclass(frozen=True, slots=True)
class ChainResult:
    """What `delegation_chain` found. `longest` is the number of calls of the longest chain, None when a loop makes it
    endless. `path` is that chain: `outside`, then the ids of the agents in the order they are called; empty when `longest`
    is 0 or None. `loop` holds the ids of one loop, each once, from its smallest id in the order of the calls; empty without
    a loop."""

    longest: int | None
    path: tuple[str, ...]
    loop: tuple[str, ...]


# --- reading the member -------------------------------------------------------------------------------------------

def _refuse(message: str) -> PackError:
    return PackError("bad_delegation", message)


def _address(value: object, *, query: bool) -> bool:
    """An `https://` address the scanner can read and compare (`server_identity`), of at most 1000 characters, without white
    space, a user name, a fragment or `${`, and without a query unless `query`. A wildcard or another text that is no host
    is refused, and port 0 as in `a2a.agents`: a stored policy with one would name an agent that no address ever matches."""
    if not isinstance(value, str) or not value.startswith("https://") or not valid_line(value, MAX_ADDRESS):
        return False
    if "#" in value or ("?" in value and not query):
        return False
    parts = url_parts(value)  # None for an address with white space or without a host
    if parts is None or parts.userinfo is not None or (parts.port is not None and int(parts.port) == 0):
        return False
    # `server_identity` is None for `${`, for a port over 65535 and for a host in brackets (it holds `:`) that is no IPv6 address
    return (":" in parts.host or _HOST.fullmatch(parts.host) is not None) and server_identity(value) is not None


def _distinct_texts(value: object, limit: int) -> bool:
    """A list of 1 to `limit` texts, each once."""
    return (isinstance(value, list) and 1 <= len(value) <= limit and all(isinstance(entry, str) for entry in value)
            and len(set(value)) == len(value))


def _is_caller(entry: str) -> bool:
    if entry.startswith(_AGENT):
        return _ID.fullmatch(entry[len(_AGENT):]) is not None
    return entry.startswith(_REPO) and REPO_IDENTITY_RE.fullmatch(entry[len(_REPO):]) is not None


def _is_skill(entry: str) -> bool:
    return entry != ANY and len(entry) <= MAX_SKILL and valid_line(entry, MAX_SKILL)


def _agent(value: object, position: int, previous: str) -> PolicyAgent:
    """The agent at `position` (from 1), after the one with the id `previous`."""
    agent_id = value.get("id") if isinstance(value, dict) else None
    good_id = isinstance(agent_id, str) and _ID.fullmatch(agent_id) is not None
    label = f"Agent {agent_id}" if good_id else f"Agent number {position}"
    if not isinstance(value, dict) or set(value) != _AGENT_KEYS:
        raise _refuse(f"{label}: an agent is an object with exactly the keys id, name, card_url, endpoint, signing_key, callers, "
                      "skills, runtime_service and repository.")
    if not good_id:
        raise _refuse(f"{label}: the id is 1 to 40 lower-case letters, digits or hyphens and starts with a letter or a digit.")
    if agent_id <= previous:
        raise _refuse(f"{label}: agents have distinct ids, in id order.")
    if not valid_line(value["name"], MAX_NAME):
        raise _refuse(f"{label}: the name is 1 to 80 characters on one line, without control or format characters.")
    if not _address(value["card_url"], query=True):
        raise _refuse(f"{label}: the card address is an https:// address of at most 1000 characters without a user name, a "
                      "fragment or ${.")
    if value["endpoint"] is not None and not _address(value["endpoint"], query=False):
        raise _refuse(f"{label}: the endpoint is null or an https:// address of at most 1000 characters without a user name, a "
                      "query, a fragment or ${.")
    key = value["signing_key"]
    if key is not None and (not isinstance(key, str) or _THUMBPRINT.fullmatch(key) is None):
        raise _refuse(f"{label}: the signing key is null or an RFC 7638 SHA-256 thumbprint of 43 characters.")
    callers = value["callers"]
    if callers != [ANY] and not (_distinct_texts(callers, MAX_CALLERS) and all(map(_is_caller, callers))):
        raise _refuse(f"{label}: the callers are * alone, or 1 to 50 distinct entries of the form agent:<id> or repo:<repository "
                      "identity>.")
    skills = value["skills"]
    if skills != [ANY] and not (_distinct_texts(skills, MAX_SKILLS) and all(map(_is_skill, skills))):
        raise _refuse(f"{label}: the skills are * alone, or 1 to 100 distinct skill ids of 1 to 128 characters.")
    if value["runtime_service"] is not None and not valid_line(value["runtime_service"], MAX_SERVICE):
        raise _refuse(f"{label}: the name in runtime traces is null or 1 to 128 characters on one line.")
    repository = value["repository"]
    if repository is not None and (not isinstance(repository, str) or REPO_IDENTITY_RE.fullmatch(repository) is None):
        raise _refuse(f"{label}: the repository is null or a repository identity such as "
                      "github:github.com/example/billing-service.")
    return PolicyAgent(**{**value, "callers": tuple(callers), "skills": tuple(skills)})


def _agents(value: object) -> tuple[PolicyAgent, ...]:
    if not isinstance(value, list) or len(value) > MAX_AGENTS:
        raise _refuse("The delegation block names at most 100 agents, as a list.")
    agents: list[PolicyAgent] = []
    for position, entry in enumerate(value, start=1):
        agents.append(_agent(entry, position, agents[-1].id if agents else ""))
    seen: dict[str | None, str] = {}
    for agent in agents:
        first = seen.setdefault(agent_identity(agent.card_url), agent.id)
        if first != agent.id:
            raise _refuse(f"Agents {first} and {agent.id} have the same card address.")
    ids = {agent.id for agent in agents}
    for agent in agents:
        for caller in agent.callers:
            if caller.startswith(_AGENT) and (caller == _AGENT + agent.id or caller[len(_AGENT):] not in ids):
                raise _refuse(f"Agent {agent.id}: the caller {caller} names no other agent of this pack.")
    return tuple(agents)


def validate_delegation(value: object) -> DelegationPolicy:
    """The `delegation` member of a pack document of schema 2, read and checked: its fields, that no two agents have one card
    address, that each caller `agent:<id>` is another agent of the policy, and, when `max_chain` is set, that the calls it
    allows end within that limit (`delegation_chain`). Raises `PackError` with the code `bad_delegation`."""
    if not isinstance(value, dict) or set(value) != _POLICY_KEYS:
        raise _refuse("The delegation block is an object with exactly the keys max_chain, accept_identities and agents.")
    limit = value["max_chain"]
    if limit is not None and (type(limit) is not int or not 1 <= limit <= MAX_CHAIN):
        raise _refuse("The chain limit is null or a whole number from 1 to 5.")
    kinds = value["accept_identities"]
    if not isinstance(kinds, list) or not kinds or kinds != [kind for kind in IDENTITY_KINDS if kind in kinds]:
        raise _refuse("The accepted identities are one or more of api_key, http_bearer, http_other, oauth2, openid_connect and "
                      "mtls, each once, in that order.")
    policy = DelegationPolicy(limit, tuple(kinds), _agents(value["agents"]))
    if limit is not None:
        _check_chain(policy, limit)
    return policy


def _check_chain(policy: DelegationPolicy, limit: int) -> None:
    found = delegation_chain(policy)
    if found.loop:
        ids = ", ".join((*found.loop, found.loop[0]))
        raise _refuse(f"The agents this pack allows can call each other in a loop: {ids}. Remove a caller to break it.")
    if found.longest is not None and found.longest > limit:
        raise _refuse(f"The agents this pack allows can form a chain of {found.longest} calls ({', '.join(found.path)}), "
                      f"longer than the limit of {limit}. Remove a caller or raise the limit.")


# --- the chain check ----------------------------------------------------------------------------------------------

def delegation_chain(policy: DelegationPolicy) -> ChainResult:
    """The longest chain of calls the policy allows, or a loop. The first call of a chain comes from outside: `*` and `repo:`
    let a caller from outside call an agent, and `agent:<id>` lets that agent call it. Agents that no call from outside
    reaches, and a loop among them, are left out. Of several longest chains it is the one whose ids come first in id order;
    of several loops the one with the smallest id, and of the shortest loops through that id the first in id order.

    Each agent and each caller is looked at a fixed number of times, so the time does not grow with the number of chains,
    which doubles with every agent of a dense policy."""
    agents = sorted(policy.agents, key=lambda agent: agent.id)
    calls: dict[str, list[str]] = {agent.id: [] for agent in agents}  # the agents each agent may call, in id order
    entered: list[str] = []  # the agents a caller from outside may call, in id order
    for agent in agents:
        for caller in agent.callers:
            if caller.startswith(_AGENT) and caller[len(_AGENT):] in calls:
                calls[caller[len(_AGENT):]].append(agent.id)
        if any(caller == ANY or caller.startswith(_REPO) for caller in agent.callers):
            entered.append(agent.id)
    finished = _finished(entered, calls)
    loop = _first_loop(finished, calls)
    if loop:
        return ChainResult(None, (), loop)
    # without a loop an agent is finished after every agent it calls, so their numbers are there when its own is counted
    after: dict[str, int] = {}  # the longest chain of calls that starts at each agent
    for name in finished:
        after[name] = max((after[called] + 1 for called in calls[name]), default=0)
    longest = left = max((after[name] + 1 for name in entered), default=0)
    path = [OUTSIDE] if longest else []
    choices = entered
    while left:
        left -= 1
        path.append(next(name for name in choices if after[name] == left))
        choices = calls[path[-1]]
    return ChainResult(longest, tuple(path), ())


def _finished(starts: Iterable[str], follow: Mapping[str, Sequence[str]]) -> list[str]:
    """Every agent reached from `starts` along `follow`, in the order a depth-first walk leaves them. The walk keeps its own
    stack: a chain may be as long as the policy."""
    done: list[str] = []
    seen: set[str] = set()
    for start in starts:
        if start in seen:
            continue
        seen.add(start)
        stack = [(start, iter(follow[start]))]
        while stack:
            name, following = stack[-1]
            for other in following:
                if other not in seen:
                    seen.add(other)
                    stack.append((other, iter(follow[other])))
                    break
            else:
                stack.pop()
                done.append(name)
    return done


def _first_loop(finished: Sequence[str], calls: Mapping[str, Sequence[str]]) -> tuple[str, ...]:
    """The loop `delegation_chain` names, empty when the agents of `finished` form none."""
    callers: dict[str, list[str]] = {name: [] for name in finished}
    for name in finished:
        for called in calls[name]:
            callers[called].append(name)
    # Agents that can reach each other form a group (Kosaraju): walked against the calls, from the agent finished last, a
    # walk leaves its group only for agents that already have one. A group of two or more holds a loop through each of its
    # agents.
    group: dict[str, str] = {}
    for root in reversed(finished):
        if root in group:
            continue
        group[root] = root
        pending = [root]
        while pending:
            for name in callers[pending.pop()]:
                if name not in group:
                    group[name] = root
                    pending.append(name)
    looped = [name for name in finished if any(group[called] == group[name] for called in calls[name])]
    if not looped:
        return ()
    first = min(looped)
    # how many calls lead from each agent back to `first`
    back = {first: 0}
    level = [first]
    while level:
        reached = []
        for name in level:
            for caller in callers[name]:
                if caller not in back:
                    back[caller] = back[name] + 1
                    reached.append(caller)
        level = reached
    loop = [first]
    left = min(back[called] for called in calls[first] if called in back)
    while left:
        loop.append(next(called for called in calls[loop[-1]] if back.get(called) == left))
        left -= 1
    return tuple(loop)


__all__ = [
    "IDENTITY_KINDS", "REPO_IDENTITY_RE", "ChainResult", "DelegationPolicy", "PolicyAgent", "delegation_chain",
    "validate_delegation",
]
