"""The one check of a bracketed host, the one canonical text of an IPv6 address (engine 1.40.0) and the one check of an address
whose host readers disagree about (`names_two_hosts`, 1.48.0, and `name_read_two_ways`, 1.49.0).
`agentconfig.url_parts` splits a URL and gives a bracketed host without its brackets, so a host that holds `:` came bracketed.
What may stand there is a plain IPv6 address; `[abc:]` and an address with a zone (`[::1%25eth0]`) are no host every client
reads the same way, so they get no identity, no trace address and no agent-card address. The text of an address is written from
its 16 bytes, not from `ipaddress`'s own text, which prints `::ffff:1.2.3.4` with a dotted part on some Python versions and
without on others: the identity of a server must be the same on every version, and the hosted service calls this function so
that it gives the same one. Pure: standard library only."""
from __future__ import annotations

import ipaddress
import re
import struct

# What stands before the path, query or fragment: a scheme with the slashes and backslashes after it, however many, and the host
# with its userinfo and port. Without a scheme two of them start a host, and a single slash starts a path.
_BEFORE_PATH = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:[/\\]*|[/\\]{2,})?[^/?#]*")
_BEFORE_ADDRESS = "".join(map(chr, range(0x21)))  # what URL parsers drop in front of an address
_DROPPED_INSIDE = str.maketrans("", "", "\t\r\n")
# The sharp s (and its capital), the Greek final sigma, the zero-width non-joiner and the zero-width joiner. The 2003 version of
# the standard for international names, which Python follows, replaces or drops them; the 2008 version, which web clients follow,
# keeps them. So one host written with them is two names.
READ_TWO_WAYS = frozenset("\u00df\u1e9e\u03c2\u200c\u200d")


def as_parsed(address: str) -> str:
    """`address` without what URL parsers (`urlsplit` and web clients) drop before they read it: control characters and spaces
    in front, and every tab and line break. A check of an address must see the text its reader sees. What web clients also drop
    at the end stays: no answer about the host depends on it."""
    return address.lstrip(_BEFORE_ADDRESS).translate(_DROPPED_INSIDE)


def names_two_hosts(address: str) -> bool:
    """True for a backslash before the path, query or fragment of an address. Web clients read it as a slash, so the host ends
    there for them and not for other readers: `https://a.example\\@b.example/` is a.example for the first and b.example for the
    others. Such an address names no one host, so it has no identity, no record keeps it and the probe does not ask it. It is
    judged as parsers read it (`as_parsed`). A backslash in the path, the query or the fragment changes nothing."""
    return "\\" in _BEFORE_PATH.match(as_parsed(address.strip())).group()


def name_read_two_ways(address: str) -> bool:
    """True when the host of an address that names one holds a character of `READ_TWO_WAYS`: a web client and Python would then
    look up two different names. Asked only before a request, which would reach another server than the client's; the `xn--` form
    of the name says which one is meant. The host is judged as written: in lower case a capital sigma can become a final one, and
    both versions read that name alike."""
    before = _BEFORE_PATH.match(as_parsed(address.strip())).group()
    return not READ_TWO_WAYS.isdisjoint(before.rpartition("@")[2])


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
