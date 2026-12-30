"""The twenty-four A2A rules: nineteen on an agent card alone, SW-A2A-020 to 023 on a delegation policy and SW-A2A-024 on an
approved card (last paragraphs). The card rules (O4 spec 5.4; SW-A2A-019 since 1.4.0; 0.x snake_case members since 1.5.0): each `detect(subject)` is a generator of
`Finding`s over a `CardSubject`: the parsed card, where it came from, what the command found out about its signatures and
the path findings point at. None is a malicious indicator and none has an export target. The engine never verifies a signature: SW-A2A-010,
011, 012, 013 and 017 read the `SignatureOutcome`s the command recorded, as `evaluate_probe` reads a recorded probe.

A finding's location is `location_path` with the line of the JSON value it is about for a repository card, and no line for
a remote card. Its fingerprint is `evidence.fingerprint(rule_id, location_path, matched)` where `matched` is the member's
stable identity (`a2a.owner_identity`), the member name and the reason, plus the requested URL for a remote card; never a
line number or an array index, so moving a member or inserting a skill keeps every fingerprint (claim R2). Evidence is the
RFC 6901 pointer, a colon and a short reason or the offending value, masked and at most 300 characters; URLs in it lose
userinfo, query and fragment.

Rules judge the card as a protobuf client reads it (`AgentCardDocument.view`): a member spelled with its proto field name
(`security_requirements`) is checked as the member it names, and pointers into it use the JSON names. Where that spelling
sits is SW-A2A-001 (`proto_field_name`) when it is the only one, SW-A2A-019 when the card spells the member both ways. A member
A2A 1.0 removed, spelled in snake_case, is read as `a2a-sdk` 0.3 reads it (1.5.0): SW-A2A-001 `legacy_field_name` alone,
SW-A2A-019 `name_kept` with its camelCase spelling.
SW-A2A-015 reads every value as served, so a credential under a spelling the reader drops is still found.

1.47.0: `evaluate_delegation` is a second pass, over the agents a scan has already read and a delegation policy: the calls a
repository declares (SW-A2A-020), and the skills, the ways to sign in and the signing key of the policy's agents (SW-A2A-021 to
SW-A2A-023). These four need a policy and who the repository is, which no single card holds, so no card alone raises them.

SW-A2A-024 judges no card alone: it compares one with the card the caller approved (`CardSubject.baseline`), and is silent
without it."""
from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import islice
from typing import TYPE_CHECKING, NamedTuple

from spellwarden_scan._json import Arr, Obj
from spellwarden_scan.a2a import (
    CAPS, DEPRECATED_FLOWS, EVIDENCE_STRING_MAX, AgentCardDocument, capped, is_legacy_pointer, legacy_members, legacy_version_issues,
    owner_identity, pointer_of, read_as_client, signature_identity, skill_identity, validate_1_0,
)
from spellwarden_scan.a2a_cardhash import CardParts, card_diff, card_parts, skill_ids
from spellwarden_scan.a2a_proto import PROTO_NAMES
from spellwarden_scan.agentconfig import url_parts
from spellwarden_scan.evidence import (
    EVIDENCE_MAX, bounded_evidence, code_point_names, fingerprint, mask_credentials, two_host_address,
)
from spellwarden_scan.hosts import as_parsed, names_two_hosts
from spellwarden_scan.identity import agent_identity, normalise_url
from spellwarden_scan.model import CardOrigin, Finding, Location, SignatureOutcome
from spellwarden_scan.normalise import DECODED_TAGS, decode_tags
from spellwarden_scan.rules import Rule, make_rule
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.fix_lines import A2A_PKCE
from spellwarden_scan.rules.mcp import TOOL_INJECTION_SECRET, TOOL_INJECTION_TAG
from spellwarden_scan.rules.mcp import _redacted as redacted_url
from spellwarden_scan.rules.skill import classify_hidden, has_credential, visible

if TYPE_CHECKING:  # `packs` imports the rules through the organisation rules, so an import that runs would be a circle
    from spellwarden_scan.packs.delegation import DelegationPolicy, PolicyAgent

TITLES = {
    "SW-A2A-001": "Agent card does not follow A2A 1.0",
    "SW-A2A-002": "Agent card uses a format older than A2A 1.0",
    "SW-A2A-003": "Agent card at the path used before A2A 0.3",
    "SW-A2A-004": "Agent endpoint or authentication URL not served over HTTPS",
    "SW-A2A-005": "OAuth implicit or password flow declared (deprecated in A2A 1.0)",
    "SW-A2A-006": "OAuth authorization code flow without PKCE required",
    "SW-A2A-007": "Agent declares no authentication",
    "SW-A2A-008": "API key sent in the URL query",
    "SW-A2A-009": "Skill inherits every scope of the agent",
    "SW-A2A-010": "Agent card signature does not verify",
    "SW-A2A-011": "Agent card signature is malformed or uses a refused algorithm",
    "SW-A2A-012": "Agent card is not signed",
    "SW-A2A-013": "Signing key not bound to the card's host",
    "SW-A2A-014": "Agent card text contains injected instructions or hidden characters",
    "SW-A2A-015": "Credential in the agent card",
    "SW-A2A-016": "Agent card fetched through a redirect to another host",
    "SW-A2A-017": "Agent card signed with a shared secret that only the agent can check",
    "SW-A2A-018": "Agent card cannot be read",
    "SW-A2A-019": "Agent card member spelled two ways",
    "SW-A2A-020": "Repository calls an agent the delegation policy does not allow",
    "SW-A2A-021": "Agent offers skills the delegation policy does not allow to be delegated to it",
    "SW-A2A-022": "Agent accepts a caller identity the delegation policy does not accept",
    "SW-A2A-023": "Agent card not signed by the key the delegation policy names",
    "SW-A2A-024": "Agent card changed since it was approved",
}
# 1.21.0 (P6-15 spec 5, 6.2): each rule's fix sentence, beside its title, the table the owner approved on 2026-11-23
FIXES = {
    "SW-A2A-001": "Add the missing members, correct the wrong types and write each protocolVersion as 1.0, then scan again.",
    "SW-A2A-002": "Move the card to the A2A 1.0 format, with supportedInterfaces and securityRequirements in place of the old members, then sign it again.",
    "SW-A2A-003": "Serve the card at /.well-known/agent-card.json, and keep a copy at the old path only until a date you set.",
    "SW-A2A-004": "Serve the agent endpoint and every authentication address over https, and write the final https addresses in the card.",
    "SW-A2A-005": "Replace the implicit or password flow with authorizationCode and pkceRequired, clientCredentials or deviceCode, and switch the old flow off at the identity provider.",
    "SW-A2A-006": "Set pkceRequired to true in the authorization code flow, and turn on the matching setting at the identity provider.",
    "SW-A2A-007": "Define a scheme in securitySchemes and name it in securityRequirements, or accept the finding with a note if the agent is meant to be open.",
    "SW-A2A-008": "Send the API key in a header instead of the URL query, and rotate every key that has already been sent in an address.",
    "SW-A2A-009": "Give each skill its own securityRequirements that name only the scopes that skill needs.",
    "SW-A2A-010": "Sign the final card again after the last edit, or add the signing key to the key file that a2a.keys names, as the evidence says.",
    "SW-A2A-011": "Fix the signer so it writes a compact JWS with an allowed algorithm and a kid in the protected header, then sign the card again.",
    "SW-A2A-012": "Sign the card as the last step of each release, and list the public key in the file that a2a.keys names.",
    "SW-A2A-013": "Publish the signing key on the card's own host or list it in the file that a2a.keys names, then sign the card again.",
    "SW-A2A-014": "Delete the injected sentence or the hidden characters and describe the agent in plain words, and fix the source if the card is generated.",
    "SW-A2A-015": "Revoke the credential at its provider first, then remove it from the card, which describes how to authenticate and never holds a key.",
    "SW-A2A-016": "Remove the redirect, or point the a2a.agents entry at the final address of the card.",
    "SW-A2A-017": "Sign the card with a public-key algorithm such as ES256, publish the public key, and remove the HMAC signature.",
    "SW-A2A-018": "Make the card strict JSON in UTF-8, without comments, trailing commas or repeated keys, and keep it under the size limit.",
    "SW-A2A-019": "Keep only the camelCase JSON name of each member and delete the other spelling, then sign the card again if it is signed.",
    "SW-A2A-020": "Remove the agent from a2a.agents, or ask the owner of the delegation policy to add the agent or this caller to it.",
    "SW-A2A-021": "Remove the skill from the agent's card, or add its id to the skills the delegation policy allows for that agent.",
    "SW-A2A-022": "Change the card so that every way to sign in uses a kind the delegation policy accepts, or accept that kind in the policy.",
    "SW-A2A-023": "Sign the agent's card with the key the delegation policy names, or update the key's thumbprint in the policy after checking the new key.",
    "SW-A2A-024": "Read each changed part of the card on the agent's page and follow what it says, or remove the agent from your agents if you did not expect the change.",
}
SEVERITY = {"SW-A2A-001": "medium", "SW-A2A-002": "medium", "SW-A2A-003": "medium", "SW-A2A-004": "high",
            "SW-A2A-005": "high", "SW-A2A-006": "medium", "SW-A2A-007": "medium", "SW-A2A-008": "medium",
            "SW-A2A-009": "low", "SW-A2A-010": "high", "SW-A2A-011": "high", "SW-A2A-012": "low", "SW-A2A-013": "medium",
            "SW-A2A-014": "high", "SW-A2A-015": "critical", "SW-A2A-016": "medium", "SW-A2A-017": "medium",
            "SW-A2A-018": "high", "SW-A2A-019": "high", "SW-A2A-020": "high", "SW-A2A-021": "medium", "SW-A2A-022": "high",
            "SW-A2A-023": "high",
            "SW-A2A-024": "high"}  # its worst case: `_a2a_024` gives medium for an agent that is not pinned (`graded`)
_KIND_OF_WRAPPER = {"apiKeySecurityScheme": "apiKey", "httpAuthSecurityScheme": "http", "oauth2SecurityScheme": "oauth2",
                    "openIdConnectSecurityScheme": "openIdConnect", "mtlsSecurityScheme": "mtls"}
_KIND_OF_TYPE = {"apiKey": "apiKey", "http": "http", "oauth2": "oauth2", "openIdConnect": "openIdConnect", "mutualTLS": "mtls"}
_AUTH_URLS = ("authorizationUrl", "tokenUrl", "refreshUrl", "deviceAuthorizationUrl")
_BOM_REASON = "a byte-order mark, which A2A clients reject"
# The member names of A2A 1.0 and of the older cards: a pointer segment from this list is shown as it is. Every other
# segment (a security scheme's name, a vendor member) is card text and goes through `mask_credentials`.
_PROTOCOL_NAMES = frozenset("""
    name description version supportedInterfaces provider iconUrl documentationUrl capabilities securitySchemes
    securityRequirements defaultInputModes defaultOutputModes skills signatures url protocolBinding protocolVersion tenant
    organization streaming pushNotifications extendedAgentCard extensions uri required params id tags examples inputModes
    outputModes protected signature header schemes list apiKeySecurityScheme httpAuthSecurityScheme oauth2SecurityScheme
    openIdConnectSecurityScheme mtlsSecurityScheme location scheme bearerFormat openIdConnectUrl oauth2MetadataUrl flows
    authorizationCode clientCredentials deviceCode implicit password authorizationUrl tokenUrl refreshUrl
    deviceAuthorizationUrl scopes pkceRequired preferredTransport additionalInterfaces supportsAuthenticatedExtendedCard
    supportsExtendedAgentCard security stateTransitionHistory transport type in
""".split()) | {alias for names in PROTO_NAMES.values() for alias in names}


@dataclass(frozen=True)
class CardSubject:
    """What a rule sees. `signatures` has one outcome per entry of the card's `signatures` (at most 5), in order; the
    command makes them (`spellwarden_cli.agents`), a test builds them by hand. `baseline` (1.47.0) is the parts of the card the
    caller approved, None when it holds none, and `pinned` says that it relies on the agent: SW-A2A-024 reads both, no other rule."""
    document: AgentCardDocument
    origin: CardOrigin
    signatures: tuple[SignatureOutcome, ...]
    location_path: str
    baseline: CardParts | None = None
    pinned: bool = False


def _root(subject: CardSubject) -> Obj | None:
    """The card as a protobuf client reads it when it parsed and has the card shape; every rule but 018 and the
    `not_a_card` half of 001 stops at a document that is not a card, and 024 reads one (what stands there now is the change)."""
    document = subject.document
    return read_as_client(document) if document.root is not None and document.card_shape else None


class _Ours(str):
    """Evidence detail the scanner writes from its own tables (member names, no card text): shown unmasked, since
    `mask_credentials` would take `oauth2SecurityScheme` for a token. As the pointer: a label its rule has masked itself."""


def _at(pointer: str, detail: str) -> tuple[str, str]:
    """Evidence about the member at `pointer`: the pointer and a short reason or the offending value."""
    return pointer, detail


def _evidence(evidence: str | tuple[str, str]) -> str:
    """Evidence is masked and at most 300 characters (spec 5.10). A pointer is masked one segment at a time, and a segment
    that is a member name of the protocol or an index is not masked: `mask_credentials` takes a run of 20 or more path-like
    characters for a token and would hide `/skills/0/examples/0` and `.../oauth2SecurityScheme/...` whole. A member name
    chosen by the card (a scheme's name, a vendor member) is masked like the value. A whole text that is `_Ours` (`_between`)
    is shown as it is."""
    if isinstance(evidence, _Ours):
        return str(evidence)
    if isinstance(evidence, str):
        return bounded_evidence(evidence)
    pointer, detail = evidence
    shown = pointer if isinstance(pointer, _Ours) else "/".join(
        segment if segment in _PROTOCOL_NAMES or segment.isdigit() else mask_credentials(segment) for segment in pointer.split("/"))
    said = ' '.join(str(detail).split())
    text = f"{' '.join(shown.split())}: {said if isinstance(detail, _Ours) else mask_credentials(said)}"
    return text if len(text) <= EVIDENCE_MAX else text[:EVIDENCE_MAX - 3] + "..."


def _between(before: str, text: str, after: str) -> _Ours:
    """`text`, which the caller has masked, between two texts of the scanner's own, and cut so that they always fit the 300
    characters: the reason stays, however long the text. It is not masked again as a whole: `skills[token]: not among ...` reads
    as a secret given to the name `token`, and the reason would be hidden."""
    text = " ".join(text.split())
    room = EVIDENCE_MAX - len(before) - len(after)
    return _Ours(before + (text if len(text) <= room else text[:room - 3] + "...") + after)


def _finding(rule_id: str, subject: CardSubject, identity: str, member: str, reason: str,
             evidence: str | tuple[str, str], line: int | None) -> Finding:
    remote = subject.origin.source == "remote"
    matched = f"{identity}\x00{member}\x00{reason}" + (f"\x00{subject.origin.requested_url}" if remote else "")
    where = Location(subject.location_path, None if remote else line)
    return Finding(rule_id, SEVERITY[rule_id], TITLES[rule_id], where, _evidence(evidence),
                   fingerprint(rule_id, subject.location_path, matched), False)


def _line(node: object, key: object) -> int | None:
    if isinstance(node, Obj):
        return node.lines.get(key, node.line) if isinstance(key, str) else node.line
    if isinstance(node, Arr):
        return node.lines[key] if isinstance(key, int) and 0 <= key < len(node.lines) else node.line
    return None


def _scalar_leaves(node: object, pointer: str = "", member: str = "") -> Iterator[tuple[str, str, int | None, object]]:
    """`(pointer, member, line, value)` of every scalar under `node`; the member of an array item is its array's name."""
    if isinstance(node, Obj):
        for key, value in node.items():
            if isinstance(value, (Obj, Arr)):
                yield from _scalar_leaves(value, pointer + pointer_of(key), key)
            else:
                yield pointer + pointer_of(key), key, node.lines.get(key), value
    elif isinstance(node, Arr):
        for index, value in enumerate(node):
            if isinstance(value, (Obj, Arr)):
                yield from _scalar_leaves(value, pointer + pointer_of(index), member)
            else:
                yield pointer + pointer_of(index), member, _line(node, index), value


def _schemes(root: Obj) -> Iterator[tuple[str, str, Obj, str, int | None]]:
    """`(name, kind, body, body pointer, line)` of every security scheme: the 1.0 wrapper form and the 0.x `type` form,
    `kind` one of `apiKey`, `http`, `oauth2`, `openIdConnect`, `mtls`."""
    schemes = root.get("securitySchemes")
    if not isinstance(schemes, Obj):
        return
    for name in list(schemes)[:50]:
        read = _scheme(schemes, name)
        if read is not None:
            yield name, *read


def _scheme(schemes: Obj, name: str) -> tuple[str, Obj, str, int | None] | None:
    """`(kind, body, body pointer, line)` of the scheme `name`, None when the card declares none of that name or one of a kind
    the scanner does not know."""
    scheme = schemes.get(name)
    if not isinstance(scheme, Obj):
        return None
    base = f"/securitySchemes/{pointer_of(name)[1:]}"
    wrapper = next((key for key in _KIND_OF_WRAPPER if isinstance(scheme.get(key), Obj)), None)
    if wrapper is not None:
        return _KIND_OF_WRAPPER[wrapper], scheme[wrapper], f"{base}/{wrapper}", scheme.lines.get(wrapper)
    if isinstance(scheme.get("type"), str) and scheme["type"] in _KIND_OF_TYPE:
        return _KIND_OF_TYPE[scheme["type"]], scheme, base, _line(schemes, name)
    return None


def _flows(body: Obj, pointer: str) -> Iterator[tuple[str, Obj, str]]:
    flows = body.get("flows")
    if isinstance(flows, Obj):
        for flow, entry in flows.items():
            if isinstance(entry, Obj):
                yield flow, entry, f"{pointer}/flows/{flow}"


def _interface_urls(root: Obj, card_format: str) -> list[tuple[str, int | None, str]]:
    """`(pointer, line, url)` of every endpoint the card declares: `supportedInterfaces[].url` of a 1.0 card, the `url` and
    `additionalInterfaces[].url` of an older one."""
    found: list[tuple[str, int | None, str]] = []
    if card_format == "1.0":
        entries = [(f"/supportedInterfaces/{i}", item) for i, item in enumerate(capped(root.get("supportedInterfaces"), "interfaces"))]
    else:
        entries = [(f"/additionalInterfaces/{i}", item) for i, item in enumerate(capped(root.get("additionalInterfaces"), "interfaces"))]
        if isinstance(root.get("url"), str):
            found.append(("/url", root.lines.get("url"), root["url"]))
    for pointer, item in entries:
        if isinstance(item, Obj) and isinstance(item.get("url"), str):
            found.append((f"{pointer}/url", item.lines.get("url"), item["url"]))
    return found


def is_loopback_host(host: str) -> bool:
    """`localhost`, `127.0.0.0/8` and `::1` (the hosts a development card may use over plain HTTP)."""
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback


def _loopback(url: object) -> bool:
    """`url` is on a loopback host. One that names two hosts is not (1.49.0): for some clients it is the other host."""
    parts = url_parts(url)
    return parts is not None and is_loopback_host(parts.host) and not names_two_hosts(str(url))


def _plain_http(url: object) -> bool:
    """`url` is plain `http://` to a host that is not loopback, or since 1.49.0 to two hosts, whichever they are."""
    if isinstance(url, str) and names_two_hosts(url):
        return as_parsed(url.strip()).lower().startswith("http:")
    parts = url_parts(url)
    return parts is not None and parts.scheme == "http" and not is_loopback_host(parts.host)


def _shown(url: str) -> str:
    """`url` as evidence shows it."""
    return two_host_address(url) if names_two_hosts(url) else redacted_url(url)


def _host_shown(url: str | None) -> str:
    """The host of `url` as evidence names it, or the whole address when it names two (1.49.0)."""
    if url and names_two_hosts(url):
        return two_host_address(url)
    parts = url_parts(url)
    return parts.host if parts is not None else "?"


# --- SW-A2A-018, 001, 002, 003 ---------------------------------------------------------------------------------------

def _a2a_018(subject: CardSubject) -> Iterator[Finding]:
    document, origin = subject.document, subject.origin
    if document.error is None or origin.source != "repository" or origin.path_form not in ("well_known", "listed"):
        return
    reason = _BOM_REASON if document.error == "bom" else document.error
    yield _finding("SW-A2A-018", subject, "card", "card", document.error, f"{document.error}: {reason}", None)


def _a2a_001(subject: CardSubject) -> Iterator[Finding]:
    document, origin = subject.document, subject.origin
    if document.root is None:
        return
    if not document.card_shape:
        if origin.source == "remote" or origin.path_form in ("well_known", "listed"):
            yield _finding("SW-A2A-001", subject, "card", "card", "not_a_card", _at("/", "not_a_card (no name, or neither supportedInterfaces nor url)"), document.root.line)
        return
    for issue in (*validate_1_0(document), *legacy_version_issues(document)):
        yield _finding("SW-A2A-001", subject, issue.identity, issue.member, issue.reason, _at(issue.pointer or "/", issue.reason),
                       issue.line)
    view = read_as_client(document)
    for alias in document.aliases:
        if alias.outcome == "alias_only" and alias.legacy:  # 1.5.0: a2a-sdk 0.3 reads it, a2a-sdk 1.x and the JS SDK do not
            yield _finding("SW-A2A-001", subject, owner_identity(view, alias.view_pointer), alias.alias, "legacy_field_name",
                           _at(alias.pointer, _Ours(f"the snake_case spelling of {alias.name}, which not every A2A client reads")),
                           alias.line)
        elif alias.outcome == "alias_only":
            yield _finding("SW-A2A-001", subject, owner_identity(view, alias.view_pointer), alias.alias, "proto_field_name",
                           _at(alias.pointer, _Ours(f"the proto field name of {alias.name}")), alias.line)


def _a2a_002(subject: CardSubject) -> Iterator[Finding]:
    root, document = _root(subject), subject.document
    if root is None:
        return
    if document.card_format in ("0.3", "0.2"):
        yield _finding("SW-A2A-002", subject, "card", "card", document.card_format,
                       _at("/", f"card format {document.card_format}"), root.line)
        return
    for pointer, member, line in legacy_members(document):
        yield _finding("SW-A2A-002", subject, owner_identity(root, pointer), member, "legacy_member",
                       _at(pointer, "removed or renamed in A2A 1.0"), line)


def _a2a_003(subject: CardSubject) -> Iterator[Finding]:
    root, origin = _root(subject), subject.origin
    if root is not None and origin.path_form == "legacy_path":
        yield _finding("SW-A2A-003", subject, "card", "card", "legacy_path", _at("/", "served at /.well-known/agent.json"), root.line)


_TWICE = {
    "alias_wins": "spelled twice; a protobuf reader keeps this later spelling, a reader of JSON names keeps {name}",
    "name_wins": "spelled twice; a protobuf reader keeps the later {name}",
    "refused": "spelled twice as {name}; a protobuf reader refuses the card",
    "name_kept": "spelled twice; a2a-sdk 0.3 keeps {name} whatever the order, other readers may keep this one",
}


def _a2a_019(subject: CardSubject) -> Iterator[Finding]:
    """Both spellings of one member: readers disagree on which one is the card. Reported at the proto field name, the
    identity and member those of the JSON name, the reason the `ProtoAlias` outcome."""
    root = _root(subject)
    if root is None:
        return
    for alias in subject.document.aliases:
        if alias.outcome in _TWICE:
            yield _finding("SW-A2A-019", subject, owner_identity(root, alias.view_pointer), alias.name, alias.outcome,
                           _at(alias.pointer, _Ours(_TWICE[alias.outcome].format(name=alias.name))), alias.line)


# --- SW-A2A-004 to 009 -----------------------------------------------------------------------------------------------

def _a2a_004(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    interface_pointers = set()
    for pointer, line, url in _interface_urls(root, subject.document.card_format):
        interface_pointers.add(pointer)
        parts = url_parts(url)  # None: a GRPC `host:port` cannot be judged statically; the validator reports a malformed URL
        reason = ("http" if _plain_http(url)
                  else "scheme" if parts is not None and parts.scheme not in ("http", "https", "grpcs") else None)
        if reason is not None:
            yield _finding("SW-A2A-004", subject, owner_identity(root, pointer), "url", reason, _at(pointer, _shown(url)), line)
    for _name, kind, body, base, _where in _schemes(root):
        owner = owner_identity(root, base)
        urls = [(f"{base}/{key}", key, body.get(key), body.lines.get(key)) for key in ("oauth2MetadataUrl", "openIdConnectUrl")]
        if kind == "oauth2":
            for _flow, entry, flow_pointer in _flows(body, base):
                urls += [(f"{flow_pointer}/{key}", key, entry.get(key), entry.lines.get(key)) for key in _AUTH_URLS]
        for pointer, key, url, line in urls:
            if _plain_http(url):
                yield _finding("SW-A2A-004", subject, owner, key, "http", _at(pointer, _shown(url)), line)
    for outcome in subject.signatures:
        if _plain_http(outcome.jku):
            yield _finding("SW-A2A-004", subject, _signature_owner(root, outcome), "jku", "http",
                           _at(f"/signatures/{outcome.index}", f"jku {_shown(outcome.jku or '')}"), _signature_line(root, outcome))


def _entry_subject(url: str, location_path: str) -> CardSubject:
    """The subject of a finding about an `a2a.agents` entry itself: no card, and the address as listed, query included."""
    return CardSubject(AgentCardDocument("", None, None, False, "unknown", (), ""), CardOrigin("remote", "direct", url), (),
                       location_path)


def http_agent_finding(url: str, location_path: str) -> Finding:
    """SW-A2A-004 for an `a2a.agents` entry that is plain `http://` on a public host (6.2): at the settings file, no line,
    the identity `agent:<url>`. Made here so the rule's id, title and severity have one source."""
    return _finding("SW-A2A-004", _entry_subject(url, location_path), f"agent:{url}", "url", "http",
                    _at("a2a.agents", redacted_url(url)), None)


def _signature_owner(root: Obj, outcome: SignatureOutcome) -> str:
    entries = root.get("signatures")
    index = outcome.index
    return signature_identity(entries[index], index) if isinstance(entries, list) and 0 <= index < len(entries) else f"signature:#{index}"


def _signature_line(root: Obj, outcome: SignatureOutcome) -> int | None:
    entries = root.get("signatures")
    return _line(entries, outcome.index) if isinstance(entries, Arr) else None


def _a2a_005(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    for name, kind, body, base, _where in _schemes(root):
        if kind != "oauth2":
            continue
        for flow, _entry, pointer in _flows(body, base):
            if flow in DEPRECATED_FLOWS:
                yield _finding("SW-A2A-005", subject, f"scheme:{name}", flow, "deprecated_flow",
                               _at(pointer, "deprecated in A2A 1.0"), _line(body.get("flows"), flow))


def _a2a_006(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None or subject.document.card_format != "1.0":
        return
    for name, kind, body, base, _where in _schemes(root):
        if kind != "oauth2":
            continue
        for flow, entry, pointer in _flows(body, base):
            if flow == "authorizationCode" and entry.get("pkceRequired") is not True:
                finding = _finding("SW-A2A-006", subject, f"scheme:{name}", "pkceRequired", "not_required",
                                   _at(pointer, "pkceRequired is not true"), _line(body.get("flows"), flow))
                yield replace(finding, fix_lines=A2A_PKCE)  # 1.21.0 (P6-15 spec 4.4)


def _requirements(node: Obj, *, legacy: str = "security") -> list:
    """The requirements of a card or a skill: `securityRequirements`, or the 0.x `security` when that is absent."""
    value = node.get("securityRequirements") if "securityRequirements" in node else node.get(legacy)
    return [item for item in capped(value, "requirements") if isinstance(item, Obj)]


def _required_scopes(requirement: Obj) -> Iterator[tuple[str, object]]:
    """`(scheme name, scope list)` of one requirement in either shape: 1.0 `{"schemes": {"name": {"list": [...]}}}`, 0.x
    `{"name": [...]}`. `{"schemes": null}` names no scheme: a 1.0 reader takes null for a member that is absent."""
    entries = requirement.get("schemes")
    if isinstance(entries, Obj):
        for name, entry in entries.items():
            yield name, entry.get("list") if isinstance(entry, Obj) else None
    elif entries is not None or "schemes" not in requirement:
        yield from requirement.items()


def _open_reason(root: Obj) -> str | None:
    """Why the card declares no authentication at all: `no_scheme`, or `no_requirement` when neither the card nor a skill of it
    asks for one of its schemes. None for a card that declares some."""
    schemes = root.get("securitySchemes")
    if not isinstance(schemes, Obj) or not schemes:
        return "no_scheme"
    skills = [skill for skill in capped(root.get("skills"), "skills") if isinstance(skill, Obj)]
    return None if _requirements(root) or any(_requirements(skill) for skill in skills) else "no_requirement"


def _empty_requirement(root: Obj) -> tuple[str, int | None] | None:
    """The pointer and line of the first requirement of a card whose every requirement names no scheme, on the card and on its
    skills; None for a card that has none, or one that names a scheme anywhere. A2A 1.0 takes an empty alternative as "no
    sign-in needed", so such a card asks for nothing. The lists are read to their end: a cut would hide the one that names a
    scheme. An entry in the older form in the list of 1.0 (`securityRequirements: [{"oauth": []}]`) counts as one that names a
    scheme: SW-A2A-001 reports it."""
    first = None
    for _skill, pointer, line, requirement in _ways_in(root, whole=True):
        # in the older list each member is the name of a scheme, so one beside an empty `schemes` is a scheme too
        older = pointer.split("/")[-2] == "security"
        if (older and requirement.keys() - {"schemes"}) or any(True for _name in _required_scopes(requirement)):
            return None
        first = first or (pointer, line)
    return first


def _a2a_007(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    urls = [url for _pointer, _where, url in _interface_urls(root, subject.document.card_format)]
    if urls and all(_loopback(url) for url in urls):
        return  # a local development card (P15)
    reason = _open_reason(root)
    if reason is not None:
        yield _finding("SW-A2A-007", subject, "card", "securitySchemes", reason, _at("/", reason), root.line)
    elif (empty := _empty_requirement(root)) is not None:  # since 1.48.0
        pointer, line = empty
        yield _finding("SW-A2A-007", subject, "card", "securitySchemes", "empty_requirement",
                       _at(pointer, _Ours("empty requirement, which asks for no sign-in")), line)


def _a2a_008(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    for name, kind, body, base, line in _schemes(root):
        member = "location" if "location" in body else "in"
        if kind == "apiKey" and body.get(member) == "query":
            yield _finding("SW-A2A-008", subject, f"scheme:{name}", member, "query_key", _at(f"{base}/{member}", "query"),
                           body.lines.get(member, line))


def _a2a_009(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    oauth = {name for name, kind, _body, _base, _where in _schemes(root) if kind in ("oauth2", "openIdConnect")}
    scopes: set[str] = set()
    for requirement in _requirements(root):
        for name, listed in _required_scopes(requirement):
            if name in oauth:
                scopes.update(item for item in capped(listed, "strings") if isinstance(item, str))
    if len(scopes) < 2:
        return
    skills = root.get("skills")
    for index, skill in enumerate(capped(skills, "skills")):
        if isinstance(skill, Obj) and not _requirements(skill):
            yield _finding("SW-A2A-009", subject, skill_identity(skills, index), "securityRequirements", "inherits_scopes",
                           _at(f"/skills/{index}", f"inherits {len(scopes)} scopes"), _line(skills, index))


# --- SW-A2A-010 to 013, 016, 017 -------------------------------------------------------------------------------------

def signature_status_of(outcomes: Sequence[SignatureOutcome], *, signed: bool) -> str:
    """The card's signature status (5.2): `unsigned` without signatures; `verified` when any outcome is; else `invalid` when
    any is `bad_signature`, `untrusted_key` or `unsigned_legacy`; else `refused` when any is `malformed` or `refused_alg`;
    else `unverified`."""
    if not signed:
        return "unsigned"
    kinds = {outcome.outcome for outcome in outcomes}
    if "verified" in kinds:
        return "verified"
    if kinds & {"bad_signature", "untrusted_key", "unsigned_legacy"}:
        return "invalid"
    if kinds & {"malformed", "refused_alg"}:
        return "refused"
    return "unverified"


def _signed(root: Obj) -> bool:
    return isinstance(root.get("signatures"), list) and bool(root["signatures"])


def _by_outcome(subject: CardSubject, rule_id: str, outcomes: tuple[str, ...], evidence) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    for outcome in subject.signatures:
        if outcome.outcome in outcomes:
            yield _finding(rule_id, subject, _signature_owner(root, outcome), "signature", outcome.outcome,
                           _at(f"/signatures/{outcome.index}", evidence(outcome)), _signature_line(root, outcome))


def _bad_evidence(outcome: SignatureOutcome) -> str:
    if outcome.outcome == "untrusted_key":
        return "the signing key is not in the trusted key file"
    if outcome.outcome == "unsigned_legacy":
        legacy = [pointer for pointer in outcome.unsigned_members if is_legacy_pointer(pointer)]
        return f"signed without members clients read: {', '.join(legacy)}"
    return "the signature does not verify over any payload form"


def _a2a_010(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is not None and signature_status_of(subject.signatures, signed=_signed(root)) == "invalid":
        yield from _by_outcome(subject, "SW-A2A-010", ("bad_signature", "untrusted_key", "unsigned_legacy"), _bad_evidence)


def _refused_evidence(outcome: SignatureOutcome) -> str:
    if outcome.detail:
        return outcome.detail
    return f"algorithm {outcome.alg} is refused" if outcome.outcome == "refused_alg" else "the signature is malformed"


def _a2a_011(subject: CardSubject) -> Iterator[Finding]:
    yield from _by_outcome(subject, "SW-A2A-011", ("malformed", "refused_alg"), _refused_evidence)


def _a2a_012(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is not None and not _signed(root):
        yield _finding("SW-A2A-012", subject, "card", "signatures", "unsigned", _at("/", "the card carries no signature"), root.line)


def _card_hosts(subject: CardSubject, root: Obj) -> list[str]:
    """The hosts a `jku` may sit on: the host the card was fetched from (remote), else the host of every interface URL.
    An address that names two hosts gives none (1.49.0)."""
    if subject.origin.source == "remote":
        urls = [subject.origin.final_url or subject.origin.requested_url]
    else:
        urls = [url for _pointer, _where, url in _interface_urls(root, subject.document.card_format)]
    found = [url_parts(url) for url in urls if url and not names_two_hosts(url)]
    return [parts.host for parts in found if parts is not None]


def _a2a_013(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    hosts = _card_hosts(subject, root)
    for outcome in subject.signatures:
        owner, line = _signature_owner(root, outcome), _signature_line(root, outcome)
        if outcome.outcome == "embedded_key_only":
            yield _finding("SW-A2A-013", subject, owner, "signature", "embedded_key",
                           _at(f"/signatures/{outcome.index}", "key carried in the signature header; self-asserted"), line)
        parts = url_parts(outcome.jku) if outcome.jku else None
        two = bool(outcome.jku) and names_two_hosts(outcome.jku)  # 1.49.0: on another host for some clients, whichever hosts they are
        if two or parts is not None and not any(parts.host == host or parts.host.endswith("." + host) for host in hosts):
            yield _finding("SW-A2A-013", subject, owner, "jku", "off_host",
                           _at(f"/signatures/{outcome.index}", f"key set on another host: {_host_shown(outcome.jku)}"), line)


def _a2a_016(subject: CardSubject) -> Iterator[Finding]:
    root, origin = _root(subject), subject.origin
    if root is not None and origin.cross_origin_redirect:
        shown = f"{_host_shown(origin.requested_url)} to {_host_shown(origin.final_url)}"
        yield _finding("SW-A2A-016", subject, "card", "redirect", "cross_origin", _at("/", f"redirected {shown}"), root.line)


def _a2a_017(subject: CardSubject) -> Iterator[Finding]:
    yield from _by_outcome(subject, "SW-A2A-017", ("unverifiable_alg",),
                           lambda outcome: outcome.detail or f"algorithm {outcome.alg} needs a secret only the agent holds")


# --- SW-A2A-014 and 015 ----------------------------------------------------------------------------------------------

def _model_texts(root: Obj) -> Iterator[tuple[str, str, int | None, str]]:
    """`(pointer, member, line, text)` of the card's text a client's model reads to choose an agent and a skill."""
    for key in ("name", "description"):
        if isinstance(root.get(key), str):
            yield f"/{key}", key, root.lines.get(key), root[key]
    provider = root.get("provider")
    if isinstance(provider, Obj) and isinstance(provider.get("organization"), str):
        yield "/provider/organization", "organization", provider.lines.get("organization"), provider["organization"]
    for index, skill in enumerate(capped(root.get("skills"), "skills")):
        if not isinstance(skill, Obj):
            continue
        for key in ("name", "description"):
            if isinstance(skill.get(key), str):
                yield f"/skills/{index}/{key}", key, skill.lines.get(key), skill[key]
        for key in ("tags", "examples"):
            for item_index, item in enumerate(capped(skill.get(key), "strings")):
                if isinstance(item, str):
                    yield f"/skills/{index}/{key}/{item_index}", key, _line(skill.get(key), item_index), item
    capabilities = root.get("capabilities")
    for index, extension in enumerate(capped(capabilities.get("extensions") if isinstance(capabilities, Obj) else None, "extensions")):
        if isinstance(extension, Obj) and isinstance(extension.get("description"), str):
            yield f"/capabilities/extensions/{index}/description", "description", extension.lines.get("description"), extension["description"]
    for _name, _kind, body, base, _where in _schemes(root):
        if isinstance(body.get("description"), str):
            yield f"{base}/description", "description", body.lines.get("description"), body["description"]


def _card_injection(seen: str) -> bool:
    """SW-A2A-014's injection test of a model text read as `seen`."""
    return (any(pattern.search(seen) for pattern in P.INJECTION) or TOOL_INJECTION_TAG.search(seen) is not None
            or TOOL_INJECTION_SECRET.search(seen) is not None)


def _a2a_014(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    for pointer, member, line, text in _model_texts(root):
        seen = visible(text)  # invisible characters do not break a phrase up
        if _card_injection(seen):
            yield _finding("SW-A2A-014", subject, owner_identity(root, pointer), member, "injection", _at(pointer, text), line)
        elif (decoded := decode_tags(text)) is not None and _card_injection(decoded):
            # 1.30.1 (engine 1.30.1 spec 5.3.4, C4): an instruction written in tag characters, decoded and read the same way
            yield _finding("SW-A2A-014", subject, owner_identity(root, pointer), member, "injection",
                           _at(pointer, DECODED_TAGS + decoded), line)
        # A joiner between letters it shapes is spelling (Persian, Hindi) and a visible sign hides nothing: SW-SKL-002 leaves both out too.
        hidden = [char for char, kind in classify_hidden(text) if kind not in ("shapes", "visible_sign")]
        if hidden:
            names = code_point_names("".join(hidden))
            yield _finding("SW-A2A-014", subject, owner_identity(root, pointer), member, "hidden", _at(pointer, names), line)


def _a2a_015(subject: CardSubject) -> Iterator[Finding]:
    root = _root(subject)
    if root is None:
        return
    for pointer, member, line, value in _scalar_leaves(subject.document.root):
        if not isinstance(value, str):
            continue
        parts = url_parts(value)
        password = parts is not None and parts.userinfo is not None and ":" in parts.userinfo
        if password or any(has_credential(text) for text in value.splitlines() or [value]):
            yield _finding("SW-A2A-015", subject, owner_identity(root, pointer), member, "credential", _at(pointer, value), line)


# --- SW-A2A-020 to 023: a delegation policy (1.47.0) ------------------------------------------------------------------

DELEGATION_RULE_IDS: tuple[str, ...] = ("SW-A2A-020", "SW-A2A-021", "SW-A2A-022", "SW-A2A-023")
# What the pass says of an agent. An entry of `a2a.agents` is `allowed` (the call is allowed and the agent's card was read in
# full), `allowed_unchecked` (the call is allowed; the card was not read, or not all of it) or `not_allowed`. A card of the
# repository is `governed` (an agent of the policy has its endpoint) or `not_governed`. Either is `not_judged` when what decides
# is not known, and `not_governed` under a policy that names no agent.
DELEGATION_VALUES: tuple[str, ...] = ("allowed", "allowed_unchecked", "not_allowed", "not_judged", "governed", "not_governed")
# The number of `scan.A2A_MAX_PER_RULE` and the order of `packs.IDENTITY_KINDS`, written again because both modules import the
# rules; tests/test_rules_a2a_delegation.py compares them.
DELEGATION_MAX_PER_RULE = 20
IDENTITY_KIND_ORDER: tuple[str, ...] = ("api_key", "http_bearer", "http_other", "oauth2", "openid_connect", "mtls")
_IDENTITY_KIND = {"apiKey": "api_key", "oauth2": "oauth2", "openIdConnect": "openid_connect", "mtls": "mtls"}
_CALL_REFUSED = {
    "not_listed": "not in the delegation policy",
    "not_https": "the policy names agents by https address only",
    "caller_not_named": "the policy does not name this repository among its callers",
}
# The details of a `key_unavailable` outcome. A key set that was not read says nothing about the signature: it is content of the
# agent's side. A check this machine cannot make, or a key file that is no key set, is an error of the scan already. Any other
# detail (`keys_file_missing`) is a signature that did not verify.
_KEY_SET_UNREAD = frozenset({"network", "timeout", "http_status", "not_json", "limit", "budget", "no_key_source"})
_CHECK_NOT_MADE = frozenset({"signature_check_unavailable", "keys_file_invalid"})
_NOT_JUDGED = "not_judged"
_OPEN = "accepts a caller without authentication"


@dataclass(frozen=True)
class DelegationAgent:
    """An agent as the scan read it. `source` is `remote`, an entry of `a2a.agents` (`url`, as listed), or `repository`, a card
    file (`url` None). `location_path` is where its findings point: the settings file, or the card's path. `document` and `origin`
    are None when no card was read; `signatures` are the outcomes the command recorded for the card."""
    source: str
    url: str | None
    location_path: str
    document: AgentCardDocument | None
    origin: CardOrigin | None
    signatures: tuple[SignatureOutcome, ...] = ()


@dataclass(frozen=True)
class DelegationVerdict:
    """What the policy says of one agent. `delegation` is one of `DELEGATION_VALUES`; `truncated` counts the findings past the
    limit of a rule; `agents` are the ids of the policy's agents it was judged as; `caller_unknown` says that whether the policy
    allows the call depends on which repository this is, and the scan does not know it. `address_unread` (1.48.0) says that a card of
    the repository has an address that names no one host, so it was compared with no endpoint of the policy."""
    delegation: str
    findings: tuple[Finding, ...] = ()
    truncated: int = 0
    agents: tuple[str, ...] = ()
    caller_unknown: bool = False
    address_unread: bool = False


class _SignIn(NamedTuple):
    """One way to sign in that the policy does not accept: the index of the skill it is for (None: the card), its pointer and
    line, or those of a skill or a card that asks for nothing, and what the finding says of it."""
    skill: int | None
    pointer: str
    line: int | None
    said: str


def evaluate_delegation(agents: Sequence[DelegationAgent], policy: DelegationPolicy,
                        caller_names: frozenset[str] | None) -> tuple[DelegationVerdict, ...]:
    """One verdict for each of `agents`, in their order. `caller_names` are the names the repository has as a caller:
    `repo:<its identity, in lower case>` and `agent:<id>` for each agent of the policy that is built from it; None when the
    repository is not known. They come from the CI run and the policy, never from a card: a card is the repository's own text.

    The addresses of the policy are read once and looked up, so the time grows with the agents and their addresses plus the
    policy's agents, never with their product."""
    if not policy.agents:
        return tuple(DelegationVerdict("not_governed") for _ in agents)
    by_card: dict[str, PolicyAgent] = {}
    by_endpoint: dict[str, list[PolicyAgent]] = {}
    for agent in policy.agents:
        card = agent_identity(agent.card_url)
        if card is not None:  # an entry without an identity must find nothing
            by_card[card] = agent
        endpoint = normalise_url(agent.endpoint) if agent.endpoint is not None else None
        if endpoint is not None:
            by_endpoint.setdefault(endpoint, []).append(agent)
    accepted = frozenset(policy.accept_identities)
    bound = any(agent.repository is not None for agent in policy.agents)
    return tuple(_judge_call(agent, by_card, accepted, caller_names, bound) if agent.source == "remote"
                 else _judge_own_card(agent, by_endpoint, accepted) for agent in agents)


def _card_of(agent: DelegationAgent) -> tuple[CardSubject, Obj] | None:
    """The card to judge and its object, None when none was read or what was read is no card."""
    if agent.document is None or agent.document.error is not None or agent.origin is None:
        return None
    subject = CardSubject(agent.document, agent.origin, tuple(agent.signatures), agent.location_path)
    root = _root(subject)
    return None if root is None else (subject, root)


def _judge_call(agent: DelegationAgent, by_card: Mapping[str, PolicyAgent], accepted: frozenset[str],
                caller_names: frozenset[str] | None, bound: bool) -> DelegationVerdict:
    """An entry of `a2a.agents`: whether the repository may call it, and its card, whatever becomes of the call. `bound` says that
    the policy names the repository of one of its agents."""
    url = agent.url or ""
    matched, may_call = None, None
    if url.strip().lower().startswith("http://"):
        reason = "not_https"
    else:
        identity = agent_identity(url)
        matched = by_card.get(identity) if identity is not None else None
        may_call = _may_call(matched, caller_names, bound) if matched is not None else None
        reason = "not_listed" if matched is None else "caller_not_named" if may_call is False else None
    findings: list[Finding] = []
    if reason is not None:
        findings.append(_finding("SW-A2A-020", _entry_subject(url, agent.location_path), f"agent:{url}", "delegation", reason,
                                 _between("a2a.agents: ", redacted_url(url), f": {_CALL_REFUSED[reason]}"), None))
    card = _card_of(agent) if matched is not None else None
    of_the_card, left_out, judged = _judge_card(*card, [matched], accepted) if card is not None else ([], 0, True)
    caller_unknown = matched is not None and may_call is None
    if reason is not None:
        value = "not_allowed"
    elif caller_unknown or not judged:
        value = _NOT_JUDGED
    else:
        value = "allowed" if card is not None and not card[0].document.truncated else "allowed_unchecked"
    return DelegationVerdict(value, (*findings, *of_the_card), left_out, () if matched is None else (matched.id,), caller_unknown)


def _may_call(agent: PolicyAgent, caller_names: frozenset[str] | None, bound: bool) -> bool | None:
    """Whether a repository with these names may call `agent`; None when that depends on which repository it is and it is not
    known. `*` is any caller outside the policy: a repository that builds an agent of the policy is that agent, and must be
    named. So `*` covers a repository that is not known only when the policy binds no agent to a repository (`bound`)."""
    if caller_names is None:
        return True if "*" in agent.callers and not bound else None
    if "*" in agent.callers and not any(name.startswith("agent:") for name in caller_names):
        return True
    return any((caller.lower() if caller.startswith("repo:") else caller) in caller_names for caller in agent.callers)


def _judge_own_card(agent: DelegationAgent, by_endpoint: Mapping[str, Sequence[PolicyAgent]],
                    accepted: frozenset[str]) -> DelegationVerdict:
    """A card of the repository: judged for each agent of the policy whose endpoint is one of the card's addresses. A card that
    was not read is not judged, nor is one with an address that names no one host: it may be the card of such an agent."""
    card = _card_of(agent)
    if card is None:
        return DelegationVerdict(_NOT_JUDGED)
    subject, root = card
    matched: dict[str, PolicyAgent] = {}
    unread = False
    for _pointer, _where, url in _interface_urls(root, subject.document.card_format):
        address = normalise_url(url)  # None for a `host:port`; an `http://` address is no endpoint of a policy
        unread = unread or (bool(by_endpoint) and names_two_hosts(url))
        for found in by_endpoint.get(address, ()) if address is not None else ():
            matched[found.id] = found
    if not matched:
        unknown = unread or _addresses_cut(root, subject.document.card_format)
        return DelegationVerdict(_NOT_JUDGED if unknown else "not_governed", address_unread=unread)
    findings, left_out, judged = _judge_card(subject, root, [matched[key] for key in sorted(matched)], accepted)
    return DelegationVerdict("governed" if judged else _NOT_JUDGED, tuple(findings), left_out, tuple(sorted(matched)),
                             address_unread=unread)


def _addresses_cut(root: Obj, card_format: str) -> bool:
    """Whether the card declares more interfaces than `_interface_urls` gives."""
    entries = root.get("supportedInterfaces" if card_format == "1.0" else "additionalInterfaces")
    return isinstance(entries, list) and len(entries) > CAPS["interfaces"]


def _judge_card(subject: CardSubject, root: Obj, matched: Sequence[PolicyAgent],
                accepted: frozenset[str]) -> tuple[list[Finding], int, bool]:
    """SW-A2A-021 to 023 over one card, for each agent of the policy it belongs to: the findings kept, the number left out, and
    whether the signing key could be judged."""
    skills = capped(root.get("skills"), "skills")
    allowed = [(agent, _allowed_skills(agent, skills)) for agent in matched]
    refused = _refused_sign_ins(root, accepted)
    problems = [(agent, _signature_problem(subject, root, agent.signing_key)) for agent in matched
                if agent.signing_key is not None]
    findings: list[Finding] = []
    left_out = 0
    for build, hits in (
        (_skill_finding, ((agent, index) for agent, may in allowed for index in range(len(skills)) if index not in may)),
        (_sign_in_finding, ((agent, way) for agent, may in allowed for way in refused if way.skill is None or way.skill in may)),
        (_signature_finding, ((agent, reason) for agent, reason in problems if reason not in (None, _NOT_JUDGED))),
    ):
        kept, more = _kept(build, subject, root, hits)
        findings += kept
        left_out += more
    return findings, left_out, all(reason != _NOT_JUDGED for _agent, reason in problems)


def _kept(build: Callable[..., Finding], subject: CardSubject, root: Obj, hits: Iterable[tuple]) -> tuple[list[Finding], int]:
    """The findings of the first `DELEGATION_MAX_PER_RULE` hits, and how many hits came after them. Those are counted and never
    built: a card can hold 25,000 ways to sign in."""
    rest = iter(hits)
    kept = [build(subject, root, *hit) for hit in islice(rest, DELEGATION_MAX_PER_RULE)]
    return kept, sum(1 for _ in rest)


def _allowed_skills(agent: PolicyAgent, skills: Sequence[object]) -> frozenset[int]:
    """The indexes of the skills the policy lets a caller hand to `agent`. An entry without an id is among them only when every
    skill is."""
    if "*" in agent.skills:
        return frozenset(range(len(skills)))
    names = frozenset(agent.skills)
    return frozenset(index for index, skill in enumerate(skills)
                     if isinstance(skill, Obj) and isinstance(skill.get("id"), str) and skill["id"] in names)


def _skill_finding(subject: CardSubject, root: Obj, agent: PolicyAgent, index: int) -> Finding:
    skills = root["skills"]
    skill_id = skills[index].get("id") if isinstance(skills[index], Obj) else None
    name = mask_credentials(" ".join(skill_id.split())) if isinstance(skill_id, str) and skill_id.strip() else f"#{index}"
    return _finding("SW-A2A-021", subject, f"{agent.id}/{skill_identity(skills, index)}", "skills", "not_allowed",
                    _between("skills[", name, "]: not among the skills the policy allows"), _line(skills, index))


def _ways_in(root: Obj, *, whole: bool = False) -> Iterator[tuple[int | None, str, int | None, Obj]]:
    """`(skill index or None, pointer, line, requirement)` of each alternative of the card and of its skills, with the index it
    has in the card: an entry that is no object is passed over and still counts. `whole` reads past the entries the rules
    read of a list."""
    listed = root.get("skills")
    skills = enumerate(listed if whole and isinstance(listed, list) else capped(listed, "skills"))
    for skill, base, node in ((None, "", root), *((index, f"/skills/{index}", skill) for index, skill in skills)):
        if not isinstance(node, Obj):
            continue
        member = "securityRequirements" if "securityRequirements" in node else "security"
        entries = node.get(member)
        if not isinstance(entries, list):
            continue
        # `AgentCardDocument.truncated` does not count the older `security` of a skill, so that one is read to its end: a cut that
        # nothing marks would pass for a card read in full.
        to_the_end = whole or (skill is not None and member == "security")
        for index, requirement in enumerate(entries if to_the_end else capped(entries, "requirements")):
            if isinstance(requirement, Obj):
                yield skill, f"{base}/{member}/{index}", _line(entries, index), requirement


def _refused_sign_ins(root: Obj, accepted: frozenset[str]) -> list[_SignIn]:
    """Each alternative of the card and of its skills in which no scheme is of an accepted kind, then each skill without an
    alternative on a card that has none itself: anyone can call it, and SW-A2A-007 is silent because another skill has one.
    A card that declares no authentication at all is one way in, for the card as a whole: SW-A2A-007 reports it too, at a lower
    severity, and an agent that anyone can call must not pass a policy that an agent with an API key fails. That holds for a card
    whose security members are malformed as well. A scheme an alternative names is looked up wherever the card declares it, also
    past the ones the other rules read, so a long list hides no way in."""
    if _open_reason(root) is not None:
        return [_SignIn(None, "/", root.line, _OPEN)]
    declared = root["securitySchemes"]
    kinds: dict[str, str | None] = {}  # of each scheme named so far; None for one that is not declared or of an unknown kind
    refused = []
    asking = set()  # each skill that has an alternative, and None when the card has one, which holds for the skills without
    for skill, pointer, line, requirement in _ways_in(root):
        asking.add(skill)
        names = [name for name, _scopes in _required_scopes(requirement)]
        for name in names:
            if name not in kinds:
                read = _scheme(declared, name)
                kinds[name] = None if read is None else _identity_kind(*read[:2])
        found = {kinds[name] for name in names}
        if found & accepted:
            continue
        said = [kind for kind in IDENTITY_KIND_ORDER if kind in found]
        if any(name not in declared for name in names):
            said.append("an undeclared scheme")
        if any(name in declared and kinds[name] is None for name in names):
            said.append("a scheme of an unknown kind")
        refused.append(_SignIn(skill, pointer, line, f"accepts {', '.join(said)} only" if said else _OPEN))
    if None not in asking:
        skills = root["skills"]
        refused += [_SignIn(index, f"/skills/{index}", _line(skills, index), _OPEN)
                    for index, skill in enumerate(capped(skills, "skills")) if isinstance(skill, Obj) and index not in asking]
    return refused


def _identity_kind(kind: str, body: Obj) -> str:
    """The kind a policy knows a security scheme of `_schemes` by."""
    if kind == "http":
        scheme = body.get("scheme")
        return "http_bearer" if isinstance(scheme, str) and scheme.lower() == "bearer" else "http_other"
    return _IDENTITY_KIND[kind]


def _sign_in_finding(subject: CardSubject, root: Obj, agent: PolicyAgent, way: _SignIn) -> Finding:
    return _finding("SW-A2A-022", subject, f"{agent.id}/{owner_identity(root, way.pointer)}", "securityRequirements",
                    "not_accepted", _at(way.pointer, _Ours(way.said)), way.line)


def _signature_problem(subject: CardSubject, root: Obj, key: str) -> str | None:
    """Why the card is not signed by the key with the thumbprint `key`: `unsigned`, `other_key` or `not_verified`. None when it
    is, and `_NOT_JUDGED` when a signature that was not checked may be the one by that key.

    A key set that was not read never makes a finding by itself, and never takes back one: a signature that was checked and did
    not verify stays a finding beside it. The signatures the reader keeps decide, on a remote card too: the agent chooses how many
    it sends, so one more must not turn the finding off."""
    outcomes = subject.signatures
    verified = [outcome for outcome in outcomes if outcome.outcome == "verified"]
    if any(outcome.key_thumbprint == key for outcome in verified):
        return None
    details = [outcome.detail for outcome in outcomes if outcome.outcome == "key_unavailable"]
    if not _CHECK_NOT_MADE.isdisjoint(details):
        return _NOT_JUDGED
    if not _signed(root):
        return "unsigned"
    unread = sum(detail in _KEY_SET_UNREAD for detail in details)
    if unread and unread + len(verified) == len(outcomes):
        return _NOT_JUDGED
    return "other_key" if verified else "not_verified"


def _signature_finding(subject: CardSubject, root: Obj, agent: PolicyAgent, reason: str) -> Finding:
    return _finding("SW-A2A-023", subject, f"{agent.id}/card", "signatures", reason,
                    _at("signatures", _Ours(f"not signed by the named key ({reason})")), _line(root, "signatures"))


def _judged_against_a_policy(_subject: object) -> tuple:
    """The detector the baseline holds for SW-A2A-020 to 023. A card says nothing about them: `evaluate_delegation` raises them,
    with a policy, and no other entry point of the engine does. They are in the baseline so that `spellwarden rules`, the reports,
    the presets and the baseline file know their ids, titles and tags."""
    return ()


# --- SW-A2A-024 ------------------------------------------------------------------------------------------------------

_FIXED_PARTS = ("card", "interfaces", "security", "extensions", "signer", "skills_rest")  # in the order `card_diff` gives them
_SKILL_ID_SHOWN = 200


def _part_shown(part: str, ids: dict[str, str]) -> str:
    """How the evidence names the part `part`: the key, and for a skill whose key is a hash the id itself when the card holds it
    (`ids`), white space collapsed and cut. An id is card text, so credentials in it are masked: in the id as a whole, since one
    can hold a `/`, and before the cut, which could leave half of one. The masker reads at most `EVIDENCE_STRING_MAX`
    characters; the word that limit cuts through is left out, since half a credential is not one it knows."""
    if not part.startswith("skill:"):
        return part
    skill_id = ids.get(part) if part.startswith("skill:#") else part.removeprefix("skill:")
    if skill_id is None:
        return part
    shown = mask_credentials(" ".join(skill_id[:EVIDENCE_STRING_MAX].split()))
    if len(skill_id) > EVIDENCE_STRING_MAX and not shown.endswith("***"):
        shown = shown.rpartition(" ")[0]
    return f"skill:{shown[:_SKILL_ID_SHOWN]}" if shown else part


def _a2a_024(subject: CardSubject) -> Iterator[Finding]:
    """One finding for each part of the card that is not as in the approved one, the parts that are no skill first, so that the
    cap of findings per rule never leaves out a new endpoint for a thousand changed skills. The card as parsed is compared,
    whether it has the shape of a card or not: an agent that now serves another object has changed. The fingerprint is over the
    part and what it holds now, so a part that changes again is a new finding. The line is that of the card. A part that was not
    judged is no finding, since an outage is no change: `CardDiff.not_judged` tells the caller."""
    root = subject.document.root
    if subject.baseline is None or root is None:
        return
    current = card_parts(subject.document, subject.signatures)
    found = card_diff(subject.baseline, current)
    changes = {part: change for change, parts in (("changed", found.changed), ("added", found.added), ("removed", found.removed))
               for part in parts}
    ids = skill_ids(subject.document)
    for part in sorted(changes, key=lambda part: (_FIXED_PARTS.index(part) if part in _FIXED_PARTS else len(_FIXED_PARTS), part)):
        finding = _finding("SW-A2A-024", subject, part, "part", current.parts.get(part, "removed"),
                           (_Ours(_part_shown(part, ids)), _Ours(changes[part])), root.line)
        yield finding if subject.pinned else replace(finding, severity="medium")


RULES: tuple[Rule, ...] = (
    make_rule("SW-A2A-001", TITLES["SW-A2A-001"], "medium", "a2a", owasp=("ASI07",), nist=("SI-10",), atlas=(), detect=_a2a_001, fix=FIXES["SW-A2A-001"]),
    make_rule("SW-A2A-002", TITLES["SW-A2A-002"], "medium", "a2a", owasp=("ASI07",), nist=("SI-10",), atlas=(), detect=_a2a_002, fix=FIXES["SW-A2A-002"]),
    make_rule("SW-A2A-003", TITLES["SW-A2A-003"], "medium", "a2a", owasp=("ASI07",), nist=("SI-10",), atlas=(), detect=_a2a_003, fix=FIXES["SW-A2A-003"]),
    make_rule("SW-A2A-004", TITLES["SW-A2A-004"], "high", "a2a", owasp=("ASI07",), nist=("SC-8",), atlas=(), detect=_a2a_004, fix=FIXES["SW-A2A-004"]),
    make_rule("SW-A2A-005", TITLES["SW-A2A-005"], "high", "a2a", owasp=("ASI03",), nist=("IA-5",), atlas=(), detect=_a2a_005, fix=FIXES["SW-A2A-005"]),
    make_rule("SW-A2A-006", TITLES["SW-A2A-006"], "medium", "a2a", owasp=("ASI03",), nist=("IA-5",), atlas=(), detect=_a2a_006, fix=FIXES["SW-A2A-006"]),
    make_rule("SW-A2A-007", TITLES["SW-A2A-007"], "medium", "a2a", owasp=("ASI03",), nist=("AC-3",), atlas=("AML.T0132",), detect=_a2a_007, fix=FIXES["SW-A2A-007"]),
    make_rule("SW-A2A-008", TITLES["SW-A2A-008"], "medium", "a2a", owasp=("ASI03",), nist=("IA-5",), atlas=("AML.T0055",), detect=_a2a_008, fix=FIXES["SW-A2A-008"]),
    make_rule("SW-A2A-009", TITLES["SW-A2A-009"], "low", "a2a", owasp=("ASI03",), nist=("AC-6",), atlas=(), detect=_a2a_009, fix=FIXES["SW-A2A-009"]),
    make_rule("SW-A2A-010", TITLES["SW-A2A-010"], "high", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_a2a_010, fix=FIXES["SW-A2A-010"]),
    make_rule("SW-A2A-011", TITLES["SW-A2A-011"], "high", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_a2a_011, fix=FIXES["SW-A2A-011"]),
    make_rule("SW-A2A-012", TITLES["SW-A2A-012"], "low", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_a2a_012, fix=FIXES["SW-A2A-012"]),
    make_rule("SW-A2A-013", TITLES["SW-A2A-013"], "medium", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_a2a_013, fix=FIXES["SW-A2A-013"]),
    make_rule("SW-A2A-014", TITLES["SW-A2A-014"], "high", "a2a", owasp=("ASI01",), nist=("SI-10",), atlas=("AML.T0051.001", "AML.T0110.000"), detect=_a2a_014, fix=FIXES["SW-A2A-014"]),
    make_rule("SW-A2A-015", TITLES["SW-A2A-015"], "critical", "a2a", owasp=("ASI03",), nist=("IA-5",), atlas=("AML.T0055",), detect=_a2a_015, fix=FIXES["SW-A2A-015"]),
    make_rule("SW-A2A-016", TITLES["SW-A2A-016"], "medium", "a2a", owasp=("ASI07",), nist=("SC-8",), atlas=("AML.T0074",), detect=_a2a_016, fix=FIXES["SW-A2A-016"]),
    make_rule("SW-A2A-017", TITLES["SW-A2A-017"], "medium", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_a2a_017, fix=FIXES["SW-A2A-017"]),
    make_rule("SW-A2A-018", TITLES["SW-A2A-018"], "high", "a2a", owasp=("ASI07",), nist=("SI-10",), atlas=(), detect=_a2a_018, fix=FIXES["SW-A2A-018"]),
    make_rule("SW-A2A-019", TITLES["SW-A2A-019"], "high", "a2a", owasp=("ASI07",), nist=("SI-10",), atlas=(), detect=_a2a_019, fix=FIXES["SW-A2A-019"]),
    make_rule("SW-A2A-020", TITLES["SW-A2A-020"], "high", "a2a", owasp=("ASI07", "ASI03"), nist=("AC-3",), atlas=(), detect=_judged_against_a_policy, fix=FIXES["SW-A2A-020"]),
    make_rule("SW-A2A-021", TITLES["SW-A2A-021"], "medium", "a2a", owasp=("ASI03",), nist=("AC-6",), atlas=(), detect=_judged_against_a_policy, fix=FIXES["SW-A2A-021"]),
    make_rule("SW-A2A-022", TITLES["SW-A2A-022"], "high", "a2a", owasp=("ASI03",), nist=("IA-5",), atlas=(), detect=_judged_against_a_policy, fix=FIXES["SW-A2A-022"]),
    make_rule("SW-A2A-023", TITLES["SW-A2A-023"], "high", "a2a", owasp=("ASI07",), nist=("SI-7",), atlas=("AML.T0074",), detect=_judged_against_a_policy, fix=FIXES["SW-A2A-023"]),
    make_rule("SW-A2A-024", TITLES["SW-A2A-024"], "high", "a2a", owasp=("ASI07", "ASI03"), nist=("SI-7",), atlas=("AML.T0109", "AML.T0110.000"), detect=_a2a_024, fix=FIXES["SW-A2A-024"]),
)
assert all(SEVERITY[rule.id] == rule.severity_default for rule in RULES)  # one table of severities, checked at import
