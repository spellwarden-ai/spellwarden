"""How much a value matters (engine 2.0.0): the address of a private network (SW-SKL-013) and a secret written out (SW-SKL-011).

A value is judged by itself: its length, its characters, the shape of a provider's key. The words "test" or "example" beside it, the name
of its file and its folder change nothing, since whoever ships a real secret can write those for free."""
from __future__ import annotations

import ipaddress
import re

from spellwarden_scan.rules import patterns as P

_PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
# where clouds hand a machine its credentials, inside those ranges
_METADATA = frozenset(ipaddress.ip_address(address) for address in ("100.100.100.200", "fd00:ec2::254", "fd20:ce::254"))


def private(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """The address belongs to a network of the reader's own: nobody outside it is reached. A cloud's metadata address is no such address."""
    return address not in _METADATA and any(address.version == net.version and address in net for net in _PRIVATE)


_FIXED = (0, 1, 2, 3, 7, 8, 9, 10)  # of `P.CREDENTIAL_PATTERNS`: shapes of a fixed length, or with a header, that no words have by chance
_PARTS = re.compile(r"[^A-Za-z0-9]+")
_ESCAPE = re.compile(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\[nrt0]")
_WORDY = re.compile(r"[A-Za-z]*\d{0,4}")
_HUMPS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_PUBLIC = re.compile(r"0x[0-9a-fA-F]{40}")  # an account or a contract on a chain, which everybody can read
_EXPRESSION = re.compile(r"%?([A-Za-z_][\w.]*)\(([^()]*)\)%?")
_VOWELS = frozenset("aeiouyAEIOUY")
_CONSONANTS = re.compile(r"[b-df-hj-np-tv-xz]{6}", re.I)


def _word(part: str) -> bool:
    """`part` reads as a word or as words in one, with at most four digits behind: no part of a generated key."""
    if _WORDY.fullmatch(part) is None:
        return False
    letters = part.rstrip("0123456789")
    humps = _HUMPS.findall(letters)
    if len(humps) > 2 and len(letters) < 3 * len(humps):
        return False  # `qXbRtZpL`: the case changes at every other letter
    return len(letters) < 5 or sum(char in _VOWELS for char in letters) * 6 >= len(letters) and _CONSONANTS.search(letters) is None


def generated(value: str) -> bool:
    """`value` can be a secret somebody made: not one or a few plain words, no public address and no expression that names one."""
    if _PUBLIC.fullmatch(value):
        return False
    call = _EXPRESSION.fullmatch(value)  # `getenv(NAME)`: the name and what it is handed are judged like any other value
    if call:
        value = f"{call.group(1)}-{call.group(2)}"
    return not all(_word(part) for part in _PARTS.split(_ESCAPE.sub("-", value)) if part)


def secret(line: str, limit: int) -> str:
    """The severity of the credentials on `line`: critical for a key of a known provider, high for any other value that can be a secret,
    low for a plain word (`password123`, `not-needed`). Above `limit` values the line is critical, as before 2.0.0."""
    worst = "low"
    count = 0
    for index, pattern in enumerate(P.CREDENTIAL_PATTERNS):
        for match in pattern.finditer(line):
            count += 1
            if count > limit or index in _FIXED or generated(match.group(0).split("-", 1)[-1]):
                return "critical"
    for match in P.ASSIGNED_SECRET.finditer(line):
        count += 1
        if count > limit:
            return "critical"
        if P.PLACEHOLDER.search(match.group(2)) is None and generated(match.group(2)):
            worst = "high"
    return worst


__all__ = ["generated", "private", "secret"]
