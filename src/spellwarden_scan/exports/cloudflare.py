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

import json
import re
from dataclasses import dataclass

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
        if not isinstance(self.read_at, str) or not self.read_at.isascii() or not 0 < len(self.read_at) <= 40:
            raise ValueError("the read time of an egress snapshot is an ASCII text of 1 to 40 characters")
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


__all__ = ["DECIDE_PATH", "EGRESS_PATH", "EXAMPLE_PATH", "GUIDE", "MAX_EGRESS_ORIGINS", "MAX_PORT_TARGETS", "PLATFORM_CHECKED",
           "POLICY_HEADER", "POLICY_PATH", "SUMS_NAME", "TARGET", "EgressSnapshot", "PortTarget", "Unroutable", "egress_origin",
           "policy_document", "policy_ts", "route_origins"]
