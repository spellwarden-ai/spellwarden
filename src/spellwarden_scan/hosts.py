"""The one check of a bracketed host and the one canonical text of an IPv6 address (engine 1.40.0).
`agentconfig.url_parts` splits a URL and gives a bracketed host without its brackets, so a host that holds `:` came bracketed.
What may stand there is a plain IPv6 address; `[abc:]` and an address with a zone (`[::1%25eth0]`) are no host every client
reads the same way, so they get no identity, no trace address and no agent-card address. The text of an address is written from
its 16 bytes, not from `ipaddress`'s own text, which prints `::ffff:1.2.3.4` with a dotted part on some Python versions and
without on others: the identity of a server must be the same on every version, and the hosted service calls this function so
that it gives the same one. Pure: standard library only."""
from __future__ import annotations

import ipaddress
import struct


def is_plain_ipv6(host: str) -> bool:
    """True when `host` (without brackets) is an IPv6 address `ipaddress.IPv6Address` accepts and that holds no zone: no `%`
    and no `scope_id`."""
    if "%" in host:
        return False
    try:
        address = ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return getattr(address, "scope_id", None) is None


def ipv6_text(host: str) -> str:
    """The canonical text of the plain IPv6 address `host`: eight groups of lower-case hexadecimal digits without leading zeros,
    the leftmost longest run of two or more zero groups written as `::`, never a dotted IPv4 part. `ValueError` for a host that
    is no IPv6 address."""
    groups = struct.unpack(">8H", ipaddress.IPv6Address(host).packed)
    start = length = index = 0
    while index < 8:
        if groups[index]:
            index += 1
            continue
        end = index
        while end < 8 and not groups[end]:
            end += 1
        if end - index > length:  # strictly longer: on a tie the leftmost run stays
            start, length = index, end - index
        index = end
    if length < 2:
        return ":".join(f"{group:x}" for group in groups)
    return ":".join(f"{group:x}" for group in groups[:start]) + "::" + ":".join(f"{group:x}" for group in groups[start + length:])


def bracketed_host(host: str) -> str | None:
    """`[canonical text]` for a plain IPv6 `host`, None for any other host that holds `:`."""
    return f"[{ipv6_text(host)}]" if is_plain_ipv6(host) else None
