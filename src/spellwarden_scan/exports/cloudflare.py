"""The Cloudflare sandbox egress export (1.41.0): SW-EG-005 as an outbound handler for Cloudflare Sandboxes and Containers.

The export is three TypeScript files and an example (`exports/cloudflare_proxy.py` holds the text of the two that never
change). `spellwarden-egress-policy.ts` holds the hosts: the addresses a private registry admitted when the export was built, read by the
caller (the engine opens no network and no file) and passed as an `EgressSnapshot`. Without a snapshot the policy holds no host and
the proxy allows only the hosts the user adds. Each address is an origin: `scheme://host[:port]`, in lower case, a default port
left out, where `egress_origin` reads it from a server address with the same reading `rules/mcp.py` uses, then refuses what the
export cannot name safely (an address with an IPv6 host, a host that is not a plain name or IPv4 address, a number written as
a host that is not four decimal parts, a port that is not 1 to 65535 in digits).

Cloudflare matches an outbound intercept by `host:port` for a port other than 443 (HTTPS) and 80 (HTTP), so `route_origins` sorts
the origins into those the broad handlers cover, at most `MAX_PORT_TARGETS` that need an intercept of their own, and those no
intercept can name, each with its reason, which the README lists. Pure: no network, no file."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from spellwarden_scan.exports import README_NAME, coverage, readme_text
from spellwarden_scan.exports.cloudflare_proxy import DECIDE_TS, EGRESS_TS, EXAMPLE_TS
from spellwarden_scan.packs import PackDocument
from spellwarden_scan.rules.mcp import _origin

TARGET = "cloudflare-egress"
PLATFORM_CHECKED = "20 December 2026"
WRANGLER_CHECKED = "4.176.0"
FILES_DIR = "cloudflare/"
EGRESS_PATH = FILES_DIR + "spellwarden-egress.ts"
DECIDE_PATH = FILES_DIR + "spellwarden-egress-decide.ts"
POLICY_PATH = FILES_DIR + "spellwarden-egress-policy.ts"
EXAMPLE_PATH = FILES_DIR + "example-sandbox.ts"
SUMS_NAME = "SHA256SUMS"
GUIDE = "https://spellwarden.ai/docs/export-cloudflare-egress?utm_source=export&utm_medium=cloudflare-egress&utm_campaign=policy-export"
MAX_EGRESS_ORIGINS = 1000
MAX_PORT_TARGETS = 40
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_NAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
_IPV4 = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")
_PORT = re.compile(r"[1-9][0-9]{0,4}")
_DEFAULT_PORTS = {"https": "443", "http": "80"}
POLICY_HEADER = (
    "// Spellwarden egress policy (SW-EG-005): the hosts the private registry admitted when this export was built.\n"
    "// Generated; the proxy in spellwarden-egress.ts and spellwarden-egress-decide.ts reads it and nothing else of the pack.\n"
)


def egress_origin(url: str | None) -> str | None:
    """The origin `scheme://host[:port]` the export admits for a server address, or None. Only http and https; the host a name
    (labels of letters, digits and hyphens, at most 253 characters in all) or four decimal parts with no leading zero; the port
    digits `1` to `65535`, written without a leading zero. A number written as a host that is not four decimal parts (`0x7f.1`,
    `2130706433`) is refused, because a resolver may read it as an address."""
    if not isinstance(url, str):
        return None
    origin = _origin(url)
    if origin is None:
        return None
    scheme, rest = origin.split("://", 1)
    if scheme not in _DEFAULT_PORTS:
        return None
    host, separator, port = rest.partition(":")
    if separator and (_PORT.fullmatch(port) is None or int(port) > 65535):
        return None
    if _IPV4.fullmatch(host):
        return origin
    if len(host) > 253 or _NAME.fullmatch(host) is None:
        return None
    last = host.rsplit(".", 1)[-1]
    if last.isdigit() or last.startswith("0x"):
        return None
    return origin


_READ_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,9})?)?(Z|[+-][0-9]{2}:[0-9]{2})?")


@dataclass(frozen=True, slots=True)
class EgressSnapshot:
    """The addresses a private registry admitted, read by the caller at `read_at` (an ISO time) from the registry at
    `registry_version`. `origins` are sorted, unique and each equal to `egress_origin` of itself, at most `MAX_EGRESS_ORIGINS`.
    `servers_without_host` counts admitted servers with no address the export can name (a stdio server, an address `egress_origin`
    refuses); `servers_denied` and `servers_unreachable` count servers the registry does not admit, which add no host."""

    origins: tuple[str, ...]
    registry_version: int
    read_at: str
    servers_without_host: int = 0
    servers_denied: int = 0
    servers_unreachable: int = 0

    def __post_init__(self) -> None:
        if len(self.origins) > MAX_EGRESS_ORIGINS:
            raise ValueError(f"an egress snapshot holds at most {MAX_EGRESS_ORIGINS} origins")
        if list(self.origins) != sorted(set(self.origins)) or any(egress_origin(origin) != origin for origin in self.origins):
            raise ValueError("the origins of an egress snapshot are sorted, unique and each one egress_origin reads as it is")
        if type(self.registry_version) is not int or self.registry_version < 0:
            raise ValueError("the registry version of an egress snapshot is a whole number, 0 or more")
        if not isinstance(self.read_at, str) or _READ_AT.fullmatch(self.read_at) is None:
            raise ValueError("the read time of an egress snapshot is an ISO time, such as 2026-12-20T10:00:00Z")
        for count in (self.servers_without_host, self.servers_denied, self.servers_unreachable):
            if type(count) is not int or count < 0:
                raise ValueError("the counts of an egress snapshot are whole numbers, 0 or more")


@dataclass(frozen=True, slots=True)
class PortTarget:
    """An origin on a port Cloudflare matches only by `host:port`: `method` is `https` or `http`, `target` the `host:port`."""

    origin: str
    method: str
    target: str


@dataclass(frozen=True, slots=True)
class Unroutable:
    """An origin no outbound intercept can name, and why."""

    origin: str
    reason: str


def route_origins(origins: tuple[str, ...]) -> tuple[tuple[str, ...], tuple[PortTarget, ...], tuple[Unroutable, ...]]:
    """`(broad, port_targets, unroutable)` for sorted origins. Broad: HTTPS to a name on 443 and HTTP on 80, which the two broad
    handlers cover. Port targets: HTTPS to a name on another port and HTTP to an IPv4 address on another port, in sorted order, the
    first `MAX_PORT_TARGETS`. Unroutable: HTTPS to an IP address (the sandbox's HTTPS intercept matches by host name), plain HTTP
    to a name on a port other than 80, and the origins beyond `MAX_PORT_TARGETS`."""
    broad: list[str] = []
    ports: list[PortTarget] = []
    unroutable: list[Unroutable] = []
    for origin in origins:
        scheme, rest = origin.split("://", 1)
        host, separator, port = rest.partition(":")
        ip = _IPV4.fullmatch(host) is not None
        if not separator:
            if scheme == "https" and ip:
                unroutable.append(Unroutable(origin, "HTTPS to an IP address"))
            else:
                broad.append(origin)
        elif scheme == "https" and ip:
            unroutable.append(Unroutable(origin, "HTTPS to an IP address"))
        elif scheme == "http" and not ip:
            unroutable.append(Unroutable(origin, "plain HTTP on a port other than 80"))
        elif len(ports) >= MAX_PORT_TARGETS:
            unroutable.append(Unroutable(origin, f"more than {MAX_PORT_TARGETS} servers on other ports"))
        else:
            ports.append(PortTarget(origin, scheme, rest))
    return tuple(broad), tuple(ports), tuple(unroutable)


def policy_document(pack_name: str, version: str, built_at: str, snapshot: EgressSnapshot | None) -> dict:
    """The value of `POLICY` in `spellwarden-egress-policy.ts`."""
    origins = snapshot.origins if snapshot is not None else ()
    _broad, ports, unroutable = route_origins(origins)
    return {
        "pack": pack_name,
        "version": version,
        "built": built_at,
        "registry_version": snapshot.registry_version if snapshot is not None else None,
        "origins": list(origins),
        "port_targets": [{"origin": p.origin, "method": p.method, "target": p.target} for p in ports],
        "unroutable": [{"origin": u.origin, "reason": u.reason} for u in unroutable],
    }


def policy_ts(pack_name: str, version: str, built_at: str, snapshot: EgressSnapshot | None) -> bytes:
    """`spellwarden-egress-policy.ts`: the header, the type import and `export const POLICY: Policy = <JSON>;`, ASCII only."""
    body = json.dumps(policy_document(pack_name, version, built_at, snapshot), ensure_ascii=True, sort_keys=True, indent=2)
    text = (POLICY_HEADER + 'import type { Policy } from "./spellwarden-egress-decide.ts";\n\n'
            + "export const POLICY: Policy = " + body + ";\n")
    return text.encode("ascii")


def _install(snapshot: EgressSnapshot | None) -> list[str]:
    held = (f"this file holds the server addresses admitted at version {snapshot.registry_version}, read at {snapshot.read_at}"
            if snapshot is not None else "this file holds no registry host")
    return [
        "Check the files against SHA256SUMS.",
        "Copy the four files of `cloudflare/` into your Worker project. Export the proxy from your Worker's main module: "
        '`export { SpellwardenEgress } from "./spellwarden/spellwarden-egress";`. Your compatibility date must be 2025-11-17 or later.',
        "In your Durable Object, before you start the container: `await registerSpellwardenEgress(this.ctx.container, "
        "this.ctx.exports, { extraHosts: [...] })`. Register no other outbound intercept before it: Cloudflare sends a host's "
        "requests to an intercept registered for that host before the broad ones, so one registered earlier bypasses SW-EG-005 for "
        "its host. Register before `start()`, so that Cloudflare's certificate file exists when the container's entrypoint runs. "
        "Register it again for every container you start: an intercept lasts until its container stops, and with "
        "`enableInternet: false` a container started without it reaches nothing. Then start the container with "
        "`enableInternet: false` (`SPELLWARDEN_START`). With the `durable_object` scheduling policy, `start()` also needs your "
        "image, as the example shows. With `enableInternet: true`, traffic the proxy does not see, such as other ports, reaches "
        "the Internet directly.",
        "Make the container trust Cloudflare's certificate authority at `/etc/cloudflare/certs/cloudflare-containers-ca.crt`, for "
        "example with `update-ca-certificates` in its entrypoint. Without it, HTTPS requests fail.",
        "Hosts you add in `extraHosts`, such as a package registry, are allowed by you, outside SW-EG-005, on ports 80 and 443 "
        "only. The proxy logs which list allowed each request.",
        "When your private registry changes, export again and deploy the new file: " + held + ", and it does not follow the "
        "registry. The surest way is to make the export a step of the pipeline that deploys your Worker.",
    ]


def _limits(snapshot: EgressSnapshot | None, rule_on: bool) -> list[str]:
    limits = []
    if not rule_on:
        limits.append("Nothing is enforced: SW-EG-005 is off in this pack. The proxy in this export holds no registry host and "
                      "allows only the hosts you add.")
    limits += [
        "Only HTTP and HTTPS requests reach the proxy, and it decides on those alone. Cloudflare documents that with "
        "`enableInternet: false` all other traffic is denied.",
        f"In Cloudflare's local runtime (wrangler dev {WRANGLER_CHECKED}, checked on {PLATFORM_CHECKED}), other TCP connections "
        "opened and carried nothing, but UDP packets to an IP address left the container and were answered. This export does not "
        "stop them, and we have not checked UDP on Cloudflare's network: test it on your own deployment if your sandbox must not "
        "send any.",
        "Every host name resolves to a placeholder address inside the container, and a TCP connection can open although nothing "
        "passes, so a name that resolves or a connection that opens is not one that is allowed.",
        "HTTPS requests to a bare IP address fail.",
        "An admitted server is allowed only at the scheme, host and port the registry admitted: plain HTTP to a server admitted "
        "with HTTPS is blocked.",
        "The addresses are the ones your private registry admitted when the export was built. A server admitted later is denied "
        "until you export again. A server the registry stops admitting later, because it was removed, could not be reached, was "
        "held for a tool change, got a new finding or was denied by an advisory, stays allowed by this file until you export "
        "again and deploy it.",
        "A server the registry did not admit at that moment is not in the file, also one that was only down when Spellwarden last "
        "scanned it. It stays blocked after it answers again, until you export again.",
        "The proxy decides by address: scheme, host and port, never the path. Every server at an admitted address can be reached, "
        "admitted or not. On a host that serves many MCP servers under different paths, admitting one opens the address for all "
        "of them, also for one an advisory denies.",
        "Only a server's own address is admitted. If its sign-in uses another host, such as an authorization server, add that host "
        "to `extraHosts`.",
        "Checked against Cloudflare's Durable Object container API (Sandbox SDK 1.0) as documented on "
        f"{PLATFORM_CHECKED}.",
    ]
    if snapshot is not None:
        if snapshot.servers_without_host:
            limits.append(f"{snapshot.servers_without_host} admitted servers have an address the proxy cannot match (for example "
                          "an IPv6 address) and add nothing.")
        if snapshot.servers_denied:
            limits.append(f"{snapshot.servers_denied} admitted servers are left out because a published advisory denies them.")
        if snapshot.servers_unreachable:
            limits.append(f"{snapshot.servers_unreachable} servers are out of your registry because the latest scan could not "
                          "reach them, so their addresses are not in this file. Export again when they are admitted again.")
    return limits


def _source(snapshot: EgressSnapshot | None, rule_on: bool) -> str:
    if snapshot is not None:
        return (f"the private registry at version {snapshot.registry_version}, read {snapshot.read_at} "
                f"({len(snapshot.origins)} server addresses)")
    return "none (this organisation has no private registry)" if rule_on else "none (SW-EG-005 is off in this pack)"


def _sums(files: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(files[path]).hexdigest()}  {path}\n" for path in sorted(files)).encode("ascii")


def cloudflare_files(doc: PackDocument, *, built_at: str, egress: EgressSnapshot | None = None) -> dict[str, bytes]:
    """The six files of the export of `doc` to Cloudflare sandbox egress, by archive path. `egress` is the registry snapshot of
    the organisation; None for an organisation with no private registry. Raises ValueError for a snapshot when SW-EG-005 is off in
    the pack: the file would hold the addresses of a rule the pack does not ask for."""
    rule_on = "SW-EG-005" in doc.enabled()
    if egress is not None and not rule_on:
        raise ValueError("an egress snapshot was given, but SW-EG-005 is off in this pack")
    held = egress if rule_on else None
    enforced, cannot, not_included = coverage(doc, TARGET) if held is None else coverage_with(doc, held)
    unroutable = route_origins(held.origins)[2] if held is not None else ()
    extra: list[str] = []
    if unroutable:
        extra += ["", "## Admitted but not reachable through this proxy", ""]
        extra += [f"- {item.origin}: {item.reason}" for item in unroutable]
        extra += ["", "Cloudflare blocks requests to these addresses; nothing outside your registry is allowed because of them."]
    readme = readme_text(doc, target=TARGET, mode=None, built_at=built_at, enforced=enforced, cannot_enforce=cannot,
                         not_included=not_included, install=_install(held), limits=_limits(held, rule_on),
                         guide=GUIDE, source=_source(held, rule_on), extra=extra)
    files = {
        EGRESS_PATH: EGRESS_TS.encode("ascii"),
        DECIDE_PATH: DECIDE_TS.encode("ascii"),
        POLICY_PATH: policy_ts(doc.name, doc.version, built_at, held),
        EXAMPLE_PATH: EXAMPLE_TS.encode("ascii"),
        README_NAME: readme,
    }
    files[SUMS_NAME] = _sums(files)
    return files


def coverage_with(doc: PackDocument, snapshot: EgressSnapshot) -> tuple[list[str], list[tuple[str, str]], list[str]]:
    """`coverage` for the Cloudflare target with a registry snapshot: SW-EG-005 is enforced."""
    from spellwarden_scan.exports import coverage_items

    items = coverage_items(doc, TARGET, egress=snapshot)
    return ([f"{rule_id} ({note})" if note else rule_id for rule_id, note in items.enforced], list(items.not_enforced),
            list(items.not_included))


__all__ = ["DECIDE_PATH", "EGRESS_PATH", "EXAMPLE_PATH", "GUIDE", "MAX_EGRESS_ORIGINS", "MAX_PORT_TARGETS", "PLATFORM_CHECKED",
           "POLICY_HEADER", "POLICY_PATH", "SUMS_NAME", "TARGET", "EgressSnapshot", "PortTarget", "Unroutable", "cloudflare_files",
           "coverage_with", "egress_origin", "policy_document", "policy_ts", "route_origins"]
