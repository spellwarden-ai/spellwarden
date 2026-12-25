"""The fetcher of the MCP probe (spec 6.8; moved from the hosted backend's `spellwarden/net.py`, Phase B spec 6.5,
behaviour unchanged): HTTPS fetches with the SSRF rules applied before every connection and again on every redirect.

Rules: `https` only; the host is resolved and every resolved address must be
public (loopback, private, link-local, CGNAT, multicast, reserved, unspecified
and IPv4-mapped forms of those are refused; `localhost` and `.local`,
`.internal`, `.localhost` names are refused without a lookup); the connection
is opened to the checked address with the hostname kept for SNI and the `Host`
header, so a second resolution cannot swap the address; at most 5 redirects,
each re-checked; a 10 s deadline per request, redirects included; `max_bytes`
enforced while reading; never an `Authorization` header, never a cookie. A POST
never follows a redirect (its 3xx answer is returned); a GET that is redirected
to another origin (scheme, host, port) loses every `Mcp-*` and `MCP-*` header,
so no session state issued by one server reaches another.

Additive to the backend's version (spec 6.8): `on_event(name, fields)` receives
what the backend logged (`net_request`), `clock` is the deadline clock,
`user_agent` the header sent, and `private_origins` (URLs; only their scheme,
host and port count) are the origins of the configured servers that may be
private (`--probe-private` on a trusted run). A request, or a redirect hop,
to one of those origins skips the blocked names and the private-address test,
but every address its host resolves to must still be outside the
always-refused set (link-local, the fixed cloud metadata addresses,
multicast, unspecified, reserved, every IPv4-mapped address, and a 6to4,
Teredo or NAT64 address embedding one of these); any other URL, whoever
supplied it (a probed server's `resource_metadata` or `authorization_servers`,
a `Location`), gets the full rules. `allow_private=False` is accepted with its old meaning; the old global
`allow_private=True` is refused. `_gate`, when set, is called before every
connection (the probe phase's request budget, `probing.py`) and may raise
`FetchError`.

One of the five modules of `spellwarden_cli` that may reach the network
(`tests/test_network_boundary.py`). Python 3.11 or newer.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.request
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import partial
from typing import BinaryIO, NamedTuple
from urllib.parse import urljoin, urlsplit

from spellwarden_scan.hosts import as_parsed, name_read_two_ways, names_two_hosts
from spellwarden_scan.version import __version__

MAX_REDIRECTS = 5
USER_AGENT = f"Spellwarden/{__version__} (+https://spellwarden.ai)"  # the one literal: ping.py, forge.py and api.py import it
ARCHIVE_MAX = 20 * 2**20
JSON_MAX = 2**20
STREAM_HEAD_MAX = 4096
TIMEOUT_SECONDS = 10.0  # per request, redirects included: a deadline, not only a per-read socket timeout
_CHUNK = 65536
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_BLOCKED_NAMES = ("localhost",)
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
# Never sent from a caller: credentials, and the headers this module or `http.client` owns (a caller-supplied `Host`
# would address another virtual host at the checked address).
_FORBIDDEN_HEADERS = ("authorization", "cookie", "proxy-authorization", "host", "content-length", "transfer-encoding",
                      "connection", "user-agent")
_ORIGIN_BOUND_PREFIX = "mcp"
# 1.47.0: the longest authority (`user@host:port`) and the longest host of an address the command parses or looks up. A DNS name has
# at most 253 characters, so nothing longer can be reached. With both bounds the time an address takes follows its length.
AUTHORITY_MAX = 1024
HOST_MAX = 253
TOO_LONG = "address too long"  # the detail of the `fetch_failed` such an address is
TWO_HOSTS = "address names two hosts"  # 1.48.0: and of one with a backslash before its path (`hosts.names_two_hosts`)
TWO_NAMES = "host name read in two ways"  # 1.49.0: and of one whose host is two names (`hosts.name_read_two_ways`)
MANY_SLASHES = "address starts with three or more slashes"  # 1.49.0: only a redirect's (`redirect_problem`)
REDIRECT = "redirect "  # starts the detail when the address is one a server redirects to
# What a notice says of an address that was refused for its own sake, beside the reason
SLASHES_ONLY = ("The address has a backslash before its path, and URL readers disagree about the host of such an address. Write "
                "the address with slashes only.")
ADVICE = {
    TWO_HOSTS: SLASHES_ONLY,
    TWO_NAMES: "The host name holds a character (a sharp s, a final sigma or a zero-width joiner) that two versions of the standard "
               "for international names read differently. Write the name in its xn-- form.",
}
_HEAD = re.compile(r"(?:([A-Za-z0-9+.-]+):)?//([^/?#]*)")


def url_head(url: str) -> tuple[str, str]:
    """`(scheme, authority)` as `urlsplit` takes them, both empty for an address without an authority (a path, `mailto:`), found
    in one pass and without `urlsplit`. A backslash does not end the authority, because it does not for `urlsplit`; a `//` in a
    path or a query starts none."""
    match = _HEAD.match(as_parsed(url))
    return ("", "") if match is None else ((match.group(1) or "").lower(), match.group(2))


def address_too_long(url: str) -> bool:
    """1.47.0: whether the authority of `url` is over AUTHORITY_MAX or its host over HOST_MAX. Asked of every address that somebody
    else wrote before `urlsplit`, `urljoin` or a lookup sees it. No name that long can be looked up, so such an address is a
    failed fetch; a long path or query is none of this."""
    _, authority = url_head(url)
    if len(authority) > AUTHORITY_MAX:
        return True
    host = authority.rpartition("@")[2]
    _, bracket, inside = host.partition("[")
    return len(inside.partition("]")[0] if bracket else host.partition(":")[0]) > HOST_MAX


def address_problem(url: str) -> str | None:
    """Why no request is made for `url`, as the detail of its `fetch_failed`: TOO_LONG, since 1.48.0 TWO_HOSTS
    and since 1.49.0 TWO_NAMES. None for any other address. Asked before anything parses the address or looks its host up."""
    if address_too_long(url):
        return TOO_LONG
    if names_two_hosts(url):
        return TWO_HOSTS
    return TWO_NAMES if name_read_two_ways(url) else None


_NAMES_A_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|[/\\]{2}")
_THREE_SLASHES = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?/{3}")


def redirect_problem(location: str) -> str | None:
    """Why the redirect to `location` is not followed: `address_problem` of one that names a host, by a scheme or by two slashes or
    backslashes in front, and MANY_SLASHES of one with three slashes there, which web clients read as two and `urljoin` as a path
    on the present host (1.49.0). Any other `location` is a place on the present host, whatever it holds."""
    text = as_parsed(location)
    if _NAMES_A_HOST.match(text) is None:
        return None
    return address_problem(location) or (MANY_SLASHES if _THREE_SLASHES.match(text) else None)


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    # 1.40.0: the data of the event that answered a JSON-RPC request sent as an event stream, as text (None: no stream, or no
    # answering event); and why a status-200 answer was not read whole: `too_large`, `not_received`, or (1.46.0)
    # `unreadable`, a stream that ended by itself after an event that is no JSON the probe reads (None: it was read)
    # `ambiguous`: the stream can be read in more than one way, or was cut before the answer came; `readings` holds the data of
    # every event a client may take for the answer (`StreamAnswer`); `late`: 1.39.0 read no result in the stream
    message: str | None = None
    unread: str | None = None
    readings: tuple[str, ...] = ()
    ambiguous: bool = False
    late: bool = False
    silent: bool = False  # `StreamReading.silent`

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return None


class FetchError(Exception):
    """`code` is one of `not_https`, `private_address`, `too_large`,
    `fetch_failed`, `too_many_redirects` (and `budget` from the probe phase's
    gate); `detail` never holds a body. 1.40.0: `status` and `headers` are set when the error comes after the response head was
    read (an answer over the size limit, a body cut by the deadline or a lost connection), None otherwise."""

    def __init__(self, code: str, detail: str = "", *, status: int | None = None,
                 headers: dict[str, str] | None = None) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.status = status
        self.headers = headers


def _abort(connection, kept: list) -> None:
    """The deadline watchdog: shuts the connection's socket down, which ends any blocked connect, handshake, send
    or receive at once (a socket timeout bounds one operation, never a server that drips bytes). `kept` holds the socket once the
    request was sent (1.40.0): `http.client` forgets it at the response head when the server closes the connection after its
    answer, while the body is still read from it, so such a server could drip a body past the deadline."""
    sock = next((one for one in (getattr(connection, "sock", None), *kept) if one is not None), None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _limit_reads(sock, seconds: float | None) -> None:
    """Cuts the socket's timeout to the time left. A socket already closed (its whole body was read) has no read to limit."""
    if sock is not None and seconds is not None:
        try:
            sock.settimeout(seconds)
        except OSError:
            pass


def is_private_address(ip: str) -> bool:
    """True for every address a fetch must not reach; an unparsable string counts as private."""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if parsed.version == 4 and parsed in _CGNAT:
        return True
    return bool(parsed.is_loopback or parsed.is_private or parsed.is_link_local or parsed.is_multicast
                or parsed.is_reserved or parsed.is_unspecified)


# The documented fixed cloud metadata addresses outside 169.254.0.0/16 (r2:F11): AWS IMDS over IPv6, Alibaba Cloud
# ECS, Oracle Compute Cloud@Customer. GCP, Azure, OCI, OpenStack and most others use 169.254.169.254 (link-local).
# Compared by value, so a zone id (`fd00:ec2::254%eth0`) does not hide one.
_METADATA_ADDRESSES = frozenset((address.version, int(address)) for address in map(ipaddress.ip_address, (
    "fd00:ec2::254", "100.100.100.200", "192.0.0.192")))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _refused_as_such(parsed: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool((parsed.version, int(parsed)) in _METADATA_ADDRESSES or parsed.is_link_local or parsed.is_multicast
                or parsed.is_unspecified or parsed.is_reserved)


def is_always_refused_address(ip: str) -> bool:
    """True for every address no fetch may reach, a configured private origin included: link-local (the cloud
    metadata address), the other fixed cloud metadata addresses, multicast, unspecified, reserved, every IPv4-mapped
    form, and a 6to4, Teredo (server or client) or NAT64 (`64:ff9b::/96`) address whose embedded IPv4 address is one
    of these; an unparsable string counts."""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if parsed.version == 6:
        if parsed.ipv4_mapped is not None:
            return True
        embedded = list(parsed.teredo or ())
        if parsed.sixtofour is not None:
            embedded.append(parsed.sixtofour)
        if parsed.scope_id is None and parsed in _NAT64:
            embedded.append(ipaddress.IPv4Address(int(parsed) & 0xFFFFFFFF))
        if any(_refused_as_such(address) for address in embedded):
            return True
    return _refused_as_such(parsed)


def default_resolver(host: str) -> list[str]:
    """Every address `host` resolves to (A and AAAA), as strings: the IPv4 addresses first, then the IPv6 ones, each
    family sorted. `check_host` pins the connection to the first address and nothing falls back to another, so the
    first must be one the machine can reach: hosted CI runners commonly have no IPv6 route, and a string sort put a
    `2600:` address ahead of a `3.` one (1.2.1). A host over HOST_MAX is refused before the `idna` codec reads it (1.47.0)."""
    if len(host) > HOST_MAX:
        raise FetchError("fetch_failed", TOO_LONG)
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, ValueError) as exc:  # ValueError: the idna codec refuses a label over 63 characters
        raise FetchError("fetch_failed", f"resolve {type(exc).__name__}") from None
    addresses = {info[4][0] for info in infos}
    return sorted(a for a in addresses if ipaddress.ip_address(a).version == 4) + \
        sorted(a for a in addresses if ipaddress.ip_address(a).version == 6)


def check_host(host: str, resolver: Callable[[str], list[str]], *, allow_private: bool = False) -> str:
    """The address to connect to, after the rules of the module docstring; raises
    `FetchError("private_address")`. `allow_private` is for the host of a
    configured private origin only (the fetcher decides per request): the
    blocked names and the public-address test are skipped, the always-refused
    set, the lookup and the pinning are not."""
    name = host.strip("[]").lower()
    if not name:
        raise FetchError("private_address", "blocked name")
    if not allow_private and (name in _BLOCKED_NAMES or name.endswith(_BLOCKED_SUFFIXES)):
        raise FetchError("private_address", "blocked name")
    if len(name) > HOST_MAX:  # also for a resolver that is not `default_resolver`
        raise FetchError("fetch_failed", TOO_LONG)
    try:
        ipaddress.ip_address(name)
        literal = True
    except ValueError:
        literal = False
    addresses = [name] if literal else resolver(name)
    if not addresses:
        raise FetchError("fetch_failed", "no address")
    refused = is_always_refused_address if allow_private else is_private_address
    for address in addresses:
        if refused(address):
            raise FetchError("private_address", "resolved to a private address")
    return addresses[0]


def tls_context() -> ssl.SSLContext:
    """The TLS settings of every connection the CLI opens itself (the probe, the API, PR and MR comments, the usage
    ping): certificates and host names verified, and TLS 1.2 at least. `create_default_context` alone takes its minimum
    from the Python build and the local OpenSSL configuration, which on some systems still allows TLS 1.0 and 1.1; a
    stricter local minimum (TLS 1.3 only) is kept."""
    context = ssl.create_default_context()
    local = context.minimum_version
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if local > ssl.TLSVersion.TLSv1_2:  # MINIMUM_SUPPORTED is -2, so only TLS 1.3 compares higher
        context.minimum_version = local
    return context


def tls_urlopen(request: urllib.request.Request, *, timeout: float):
    """`urllib.request.urlopen` with `tls_context()`: the default opener of the PR and MR comments and the usage ping."""
    return urllib.request.urlopen(request, timeout=timeout, context=tls_context())


class _PinnedConnection(http.client.HTTPSConnection):
    """An HTTPS connection to `pinned_ip` that keeps `host` for SNI and `Host`."""

    def __init__(self, host: str, pinned_ip: str, port: int, timeout: float) -> None:
        self._ssl_context = tls_context()
        super().__init__(host, port, timeout=timeout, context=self._ssl_context)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        # The TLS socket takes over the descriptor of `sock`: it is exposed as `self.sock` before the handshake, so the
        # deadline watchdog (`_abort`) can shut it while a slow server drags the handshake out.
        self.sock = self._ssl_context.wrap_socket(sock, server_hostname=self.host, do_handshake_on_connect=False)
        self.sock.do_handshake()


def pinned_connection(host: str, ip: str, port: int, timeout: float) -> _PinnedConnection:
    """The default opener."""
    return _PinnedConnection(host, ip, port, timeout)


def _clean_headers(headers: dict[str, str] | None) -> dict[str, str]:
    return {name: value for name, value in (headers or {}).items() if name.lower() not in _FORBIDDEN_HEADERS}


def without(headers: dict[str, str] | None, *names: str) -> dict[str, str]:
    """`headers` without `names`, compared without case (`content-type` and `Content-Type` are one header)."""
    dropped = {name.lower() for name in names}
    return {name: value for name, value in (headers or {}).items() if name.lower() not in dropped}


def is_event_stream(content_type: str | None) -> bool:
    return (content_type or "").split(";", 1)[0].strip().lower() == "text/event-stream"


def _with_head(error: FetchError, status: int | None, headers: dict[str, str] | None) -> None:
    """1.40.0: an error raised after the response head was read carries its status and headers (the probe still reads them)."""
    if status is not None and error.status is None:
        error.status, error.headers = status, dict(headers or {})


_LINE_END = re.compile(rb"\r\n|\r|\n")
_BARE_CR = re.compile(rb"\r(?!\n)")
# What some readers take as a line end, a mark or nothing: control characters, NEL, U+2028, U+2029 and the byte order mark
_ODD_BYTES = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\xc2\x85|\xe2\x80[\xa8\xa9]|\xef\xbb\xbf")
_FIELDS = (b"data", b"event", b"id", b"retry")
_PLAIN_STREAM = re.compile(r"""(?i)text/event-stream[ \t]*(?:;[ \t]*charset=(?:utf-?8|"utf-?8")[ \t]*)?;?[ \t]*""")
_ANSWER_NAMES = ("jsonrpc", "id", "result", "error", "method")
_RESULT_NAMES = ("tools", "prompts", "resources", "resourceTemplates", "nextCursor", "capabilities", "instructions", "_meta")
_ENTRY_NAMES = ("name", "title", "description", "inputSchema", "annotations", "arguments", "uri", "uriTemplate")
_NESTED_NAMES = {"annotations": ("title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"),
                 "arguments": ("name", "title", "description", "required")}
_CAPABILITY_NAMES = ("tools", "prompts", "resources")
_SURROGATE = re.compile(r"\\u[dD][89a-fA-F]")
JSON_DEPTH = 60  # levels every client's JSON parser is taken to read
KEPT_DEPTH = 500  # levels of a server's JSON the probe keeps: well under what ends a recursion of Python
ANSWER_GRACE = 1.0  # seconds a stream that already sent a response is still read, for its end or another response


def _level(value: object, limit: int) -> list:
    """The containers of `value` more than `limit` levels deep, the outermost ones. A loop, so no depth a server chooses reaches
    Python's recursion limit."""
    level = [value]
    for _ in range(limit):
        level = [item for node in level if isinstance(node, (dict, list))
                 for item in (node.values() if isinstance(node, dict) else node) if isinstance(item, (dict, list))]
        if not level:
            break
    return level


def cut_depth(value: object, limit: int = KEPT_DEPTH) -> bool:
    """1.40.0: empties, in place, every container of `value` more than `limit` levels deep; True when one held something."""
    cut = False
    for node in _level(value, limit):
        cut = cut or bool(node)
        node.clear()
    return cut


def _one_body(sent: list[tuple[str, str]]) -> bool:
    """Whether the head leaves one way to tell where the body ends: no `Transfer-Encoding` but one `chunked`, or one `Content-Length`
    at most, never both. Two of them, or another coding, and clients stop at different bytes."""
    codings = [value.strip().lower() for name, value in sent if name == "transfer-encoding"]
    lengths = [value.strip() for name, value in sent if name == "content-length"]
    return codings in ([], ["chunked"]) and len(codings) + len(lengths) < 2 and all(re.fullmatch("[0-9]+", value) for value in lengths)


def plain_stream_head(headers: Iterable[tuple[str, str]]) -> bool:
    """Whether the response headers leave one way to read an event stream: one `Content-Type`, with no character set but UTF-8 (some
    clients decode the stream as the one it names), no `Content-Encoding`, and one end of the body (`_one_body`)."""
    sent = [(name.lower(), value.strip()) for name, value in headers]
    types = [value for name, value in sent if name == "content-type"]
    return _one_body(sent) and len(types) == 1 and _PLAIN_STREAM.fullmatch(types[0]) is not None and all(
        value.lower() in ("", "identity") for name, value in sent if name == "content-encoding")


# No `;` inside quotes: some clients split there
_PARAMETER = r"""[ \t]*;[ \t]*([A-Za-z0-9!#$%&'*+.^_`|~-]+)=([A-Za-z0-9!#$%&'*+.^_`|~-]+|"(?:(?![";\\])[ -~])*")"""
_PLAIN_JSON = re.compile(rf"(?i:application/json)(?:{_PARAMETER})*[ \t]*;?[ \t]*")
_UTF_8 = ("utf-8", "utf8", "us-ascii", "ascii")
_LATIN = ("iso-8859-1", "latin1", "windows-1252")


def one_reading(headers: Iterable[tuple[str, str]], body: bytes) -> bool:
    """1.40.0: whether the head, as it was sent (a repeated header is there twice), and the first bytes leave one way to read a body
    that is no event stream. It names no type of an answer: no client reads one (the official ones look for the two types anywhere in
    the header). Or it is JSON in one plain form: one `Content-Type` in the grammar of the HTTP standard, with at most one character
    set, which is UTF-8 or agrees with it on an ASCII body, and the word `charset` nowhere else; one end of the body (`_one_body`); no `Content-Encoding`; no byte order mark."""
    sent = [(name.lower(), value) for name, value in headers]
    types = [value for name, value in sent if name == "content-type"]
    if not any(kind in value.lower() for value in types for kind in ("application/json", "text/event-stream")):
        return True
    if not _one_body(sent) or len(types) != 1 or len(types[0]) > 256 or types[0].lower().count("charset") > 1 or _PLAIN_JSON.fullmatch(types[0].strip(" \t")) is None or body.startswith(b"\xef\xbb\xbf"):
        return False
    charsets = [(name.lower(), value.strip('"').lower()) for name, value in re.findall(_PARAMETER, types[0]) if "charset" in f"{name}={value}".lower()]
    return all(value.strip().lower() in ("", "identity") for name, value in sent if name == "content-encoding") and len(charsets) < 2 and all(
        name == "charset" and (value in _UTF_8 or (value in _LATIN and body.isascii())) for name, value in charsets)


def _other_case(value: dict, names: tuple[str, ...]) -> bool:
    folded = {name.casefold(): name for name in names}
    return any(name != folded.get(name.casefold(), name) for name in value)


def _entry_in_another_case(entry: object) -> bool:
    if not isinstance(entry, dict):
        return False
    return _other_case(entry, _ENTRY_NAMES) or any(
        _other_case(part, names) for member, names in _NESTED_NAMES.items()
        for part in (entry[member] if isinstance(entry.get(member), list) else [entry.get(member)]) if isinstance(part, dict))


def names_in_another_case(message: object) -> bool:
    """1.40.0: a member the protocol names is written in another case (`Tools`) in the message, its result, the capabilities or an
    entry of a list: clients that match names without case read it, and the probe and other clients do not."""
    if not isinstance(message, dict):
        return False
    result = message.get("result")
    if _other_case(message, _ANSWER_NAMES) or not isinstance(result, dict):
        return _other_case(message, _ANSWER_NAMES)
    capabilities = result.get("capabilities")
    return _other_case(result, _RESULT_NAMES) or (isinstance(capabilities, dict) and _other_case(capabilities, _CAPABILITY_NAMES)) or any(
        _entry_in_another_case(entry) for name in _RESULT_NAMES[:4] if isinstance(result.get(name), list) for entry in result[name])


def _read_json(text: str) -> tuple[object, bool]:
    """`(value, plain)`: `plain` is False when parsers differ on `text`: `NaN` or `Infinity`, a number past 64 bits or the range of a
    double, a name given twice in an object, an unpaired surrogate, or more than JSON_DEPTH levels. Raises as `json.loads` does: `JSONDecodeError` for a text that is no JSON,
    another ValueError or RecursionError for one this Python does not read and another parser may."""
    odd: list[int] = []

    def pairs(found: list[tuple[str, object]]) -> dict:
        made = dict(found)
        if len(made) != len(found):
            odd.append(1)
        return made

    def whole(digits: str) -> int:
        number = int(digits)
        if not -2**63 <= number < 2**64:
            odd.append(1)
        return number

    def real(digits: str) -> float:
        number = float(digits)
        if number in (float("inf"), float("-inf")):
            odd.append(1)
        return number

    value = json.loads(text, parse_constant=lambda name: odd.append(1) or float(name), object_pairs_hook=pairs, parse_int=whole,
                       parse_float=real)
    if _level(value, JSON_DEPTH):
        odd.append(1)
    cut_depth(value)
    if _SURROGATE.search(text) is not None:
        try:
            json.dumps(value, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:  # a pair of escapes is one character; one alone is none
            odd.append(1)
    return value, not odd


class _Head(http.client.HTTPResponse):
    """1.40.0: a response that notes its status in `seen` as soon as the status line is read: `http.client` gives up on a head of
    more than 100 fields, which other clients read, and then names no status. The heads of status 100 and 102 to 199 before the answer are
    passed over here, as many as come and however many fields they have, as a client does; the watchdog of the request ends them."""

    def __init__(self, seen: list[int], *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._seen = seen

    def _read_status(self):
        version, status, reason = super()._read_status()
        while 100 <= int(status) < 200 and int(status) != 101:
            line = b"-"
            while line not in (b"\r\n", b"\n", b""):
                line = self.fp.readline(_CHUNK + 1)
                if len(line) > _CHUNK:
                    raise http.client.LineTooLong("header line")
            version, status, reason = super()._read_status()
        self._seen[:] = [int(status)]
        return version, status, reason


class StreamReading(NamedTuple):
    """1.40.0: what an event stream held for one request. `message` is the data of the answering event, or of what stands in for
    it; None when there is neither. `ambiguous`: clients may read another answer than `message`, or the stream was cut before the
    answer came; `readings` then holds the data of every event that may be taken for the answer, what 1.39.0 read first. `late`:
    1.39.0 read no result in the stream. `silent`: it ended by itself with nothing a client could take for a response, and named
    no event id a client could ask the rest with. `unreadable` (1.46.0): it ended by itself without a message, after an event that
    looks like JSON and is none the probe reads, so the answer came and was not cut."""
    message: str | None
    data: bytes
    readings: tuple[str, ...] = ()
    ambiguous: bool = False
    late: bool = False
    silent: bool = False
    unreadable: bool = False


class StreamAnswer:
    """1.40.0: reads an event stream for the answer to the JSON-RPC request `request_id`. Feed it what arrives, then `finish`.

    Clients read the same stream differently: they split lines at other characters, skip or take an event by its type, its `id` or
    a member too many, count their requests from another number, and go on to the next event where another stopped. The probe does
    not list those differences. It calls an answer the answer of every client only when the stream leaves no choice:
    - the head names an event stream in UTF-8 (`plain_stream_head`, given as `plain`);
    - the bytes are UTF-8 without `_ODD_BYTES`, and lines end at `\\n` or `\\r\\n`;
    - a line is a comment or one of the four fields of the format, and an event has one `data:` line;
    - one event alone holds a response (a `result` or an `error`), of type `message` or of none, and it is the strict JSON-RPC
      response to this request (`_answers`); any other has no data, a text that is no JSON object or list, or another JSON object;
    - the stream ended by itself, so nothing can follow.

    Any other stream is `ambiguous`: every event with a `result` object, and what 1.39.0 took as the answer (the first `data:` line
    of the bytes up to the read that brings the first blank line), is a reading. The probe judges them all and never calls the list
    whole. Once a response came, the stream has ANSWER_GRACE to end. Nothing is ever sent back to the server.

    Without the answer, one reading alone stands in for it, whole, only when a plain stream ended by itself, named no event id (a
    client asks for the rest of a stream that did) and the reading is what 1.39.0 took, or the answer in an event that only the
    end of the stream closed."""

    def __init__(self, request_id: int | str, *, plain: bool = True) -> None:
        self._id = request_id
        self._plain = plain
        self._legacy = bytearray()
        self._legacy_open = True
        self._tail = b""
        self._line: list[bytes] = []  # the line not ended yet, in the pieces it arrived in: joined once, when it ends
        self._held = b""  # a `\\r` a read ended with: whether it is a line end of its own shows in the next one
        self._data: list[bytes] = []
        self._type = b""
        self._before: str | None = None  # what 1.39.0 read as the answer
        self._others: dict[str, None] = {}  # every other event with a `result` object, in order
        self._refused: str | None = None  # a response to this request, or to none, that gives no result
        self._last: str | None = None  # the answer, in an event the end of the stream closed
        self._late = False
        self._resumable = False
        self._ended = False
        self._responses = 0  # events with a `result` or an `error`
        self._whole = False  # the answer came in the one plain form
        self._no_json = False  # an event that looks like JSON was none this Python reads
        self.message: str | None = None

    @property
    def holding(self) -> bool:
        """A response came: only the end of the stream, or another response, can still follow."""
        return self._responses > 0

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        if self._legacy_open:
            self._legacy += chunk
            window = self._tail + chunk
            if b"\n\n" in window or b"\r\n\r\n" in window:
                self._settle_legacy()
            else:
                self._tail = window[-3:]
        self._parse(chunk)

    def finish(self, *, at_end: bool) -> None:
        """The stream ended (`at_end`), or reached the size limit or the deadline: 1.39.0's reading, if it was not tried yet, and,
        only at the end, the event that no blank line closed, which some clients drop."""
        if self._legacy_open:
            self._settle_legacy()
            self._late = not at_end  # no blank line 1.39.0 knew: it read on, to the end or the deadline
        if at_end:
            if self._held:
                held, self._held = self._held, b""
                self._lines(held)
            if self._line:
                self._field(b"".join(self._line))
                self._line = []
            self._dispatch(closed=False)
            self._ended = True

    def settle(self, data: bytes = b"") -> StreamReading:
        found = dict.fromkeys(text for text in (self._before, *self._others, self.message) if text is not None)
        late = self._late or self._before is None
        message = self.message or next(iter(found), self._refused)
        certain = self._plain and self._ended and self._responses < 2 and len(found) < 2
        if not self._whole:
            certain = certain and not self._resumable and all(text in (self._before, self._last) for text in found)
        ambiguous = message is not None and not certain
        return StreamReading(message, data, tuple(found) if ambiguous else (), ambiguous, late,
                             silent=message is None and certain, unreadable=message is None and self._ended and self._no_json)

    def _settle_legacy(self) -> None:
        self._legacy_open = False
        for line in self._legacy.decode("utf-8", "replace").splitlines():
            if line.startswith("data:"):
                data = line[5:].strip()
                try:
                    value = json.loads(data)
                except (ValueError, RecursionError):
                    break
                if isinstance(value, dict) and isinstance(value.get("result"), dict):
                    self._before = data
                break
        self._legacy.clear()

    def _parse(self, chunk: bytes) -> None:
        """Reads only `chunk`, never the pieces before it again, so the work is linear in the stream however it is cut into reads."""
        chunk, self._held = self._held + chunk, b""
        if chunk.endswith(b"\r"):
            chunk, self._held = chunk[:-1], b"\r"
        self._lines(chunk)

    def _lines(self, chunk: bytes) -> None:
        if _BARE_CR.search(chunk) is not None:  # anywhere in the read that brings the answer: a server sends no such line end
            self._plain = False
        *lines, rest = _LINE_END.split(chunk)
        if lines:
            lines[0] = b"".join((*self._line, lines[0]))
            self._line = []
        if rest:
            self._line.append(rest)
        for line in lines:
            if line:
                self._field(line)
            else:
                self._dispatch()

    def _field(self, line: bytes) -> None:
        name, colon, value = line.partition(b":")
        if self._plain:
            self._plain = bool(colon) and (not name or name in _FIELDS) and _ODD_BYTES.search(line) is None and _is_utf8(line)
        if name.startswith(b"\xef\xbb\xbf"):  # skipped by the standard before the first line
            name = name[3:]
        value = value[1:] if value.startswith(b" ") else value
        if name == b"data":
            self._data.append(value)
        elif name == b"event":
            self._type = value
        elif name == b"id":
            self._resumable = True

    def _dispatch(self, *, closed: bool = True) -> None:
        data, self._data, kind, self._type = self._data, [], self._type, b""
        if len(data) > 1:
            self._plain = False
        text = b"\n".join(data).decode("utf-8", "replace").strip(" \t\r\n")  # the white space of JSON
        if not text:
            return
        try:
            value, plain = _read_json(text)
        except json.JSONDecodeError:
            if "{" in text or "[" in text:  # no JSON here, and a lenient parser may differ
                self._plain, self._no_json = False, True
            return
        except (ValueError, RecursionError):  # JSON this Python does not read (a number of 5,000 digits, a deep nesting)
            self._plain, self._no_json = False, True
            return
        if not plain or isinstance(value, list) or names_in_another_case(value):  # a list: a batch of an older protocol version
            self._plain = False
        if not isinstance(value, dict):
            return
        if "result" in value or "error" in value:
            self._responses += 1
        answers = kind in (b"", b"message") and plain and self._answers(value)
        if closed and answers and self.message is None:
            self.message, self._whole = text, True
        if isinstance(value.get("result"), dict):
            self._others[text] = None
            if answers and not closed:
                self._last = text
        elif "result" in value or "error" in value:
            if value.get("result") is not None:
                self._plain = False
            ident = value.get("id")
            if self._refused is None and (ident is None or (type(ident) is type(self._id) and ident == self._id)):
                self._refused = text

    def _answers(self, value: dict) -> bool:
        """Whether every client takes `value` as the response to this request: `jsonrpc` 2.0, the same `id` (the same type: `true`
        is no `1`), and either a `result` object or an `error` with a whole-number `code` and a text, and no other member. A client
        that finds a `_meta` it does not accept in the result drops the whole event, so only one it has no rule for is taken."""
        ident = value.get("id")
        if value.get("jsonrpc") != "2.0" or type(ident) is not type(self._id) or ident != self._id or len(value) != 3:
            return False
        result, error = value.get("result"), value.get("error")
        if isinstance(result, dict):
            meta = result.get("_meta", {})
            return isinstance(meta, dict) and not any(name == "progressToken" or name.endswith("/related-task") for name in meta)
        return isinstance(error, dict) and type(error.get("code")) is int and isinstance(error.get("message"), str)


def _is_utf8(line: bytes) -> bool:
    try:
        line.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def settle_stream(chunks: Iterable[bytes], request_id: int | str, *, limit: int = JSON_MAX,
                  answer: StreamAnswer | None = None) -> StreamReading:
    """1.40.0: what a stream delivered as `chunks` holds for the request, reading at most `limit` bytes (`StreamReading.data` is what
    was read). Reading stops at the end of the stream or the limit; a read that raises (the deadline, a lost
    connection) ends it with what came by then, never as an error. The fetcher and the test double of the fetcher both use it."""
    answer = answer if answer is not None else StreamAnswer(request_id)
    kept = bytearray()
    try:
        for chunk in chunks:
            chunk = chunk[:limit - len(kept)]
            kept += chunk
            answer.feed(chunk)
            if len(kept) >= limit:
                answer.finish(at_end=False)
                break
        else:
            answer.finish(at_end=True)
    except (FetchError, OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        answer.finish(at_end=False)
    return answer.settle(bytes(kept))


def streamed_response(status: int, headers: dict[str, str], url: str, reading: StreamReading) -> Response:
    """1.40.0: the response of a request answered with an event stream; with no answer in it, `unread` says why.
    1.46.0: `unreadable` when the stream ended by itself after an event the probe cannot read, which was called `not_received`."""
    missing = "unreadable" if reading.unreadable else "not_received"
    return Response(status, headers, reading.data, url, message=reading.message,
                    unread=missing if reading.message is None else None, readings=reading.readings,
                    ambiguous=reading.ambiguous, late=reading.late, silent=reading.silent)


def _origin(url: str) -> tuple[str, str, int]:
    """The origin of `url`; ValueError for one that does not parse or that `address_problem` refuses."""
    if (problem := address_problem(url)) is not None:
        raise ValueError(problem)
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or 443


def _origins(urls: Iterable[str]) -> frozenset[tuple[str, str, int]]:
    """The origins of `urls`; a URL that does not parse is left out (it pins nothing)."""
    origins = set()
    for url in urls:
        try:
            origins.add(_origin(url))
        except ValueError:
            continue
    return frozenset(origins)


def _without_mcp_headers(headers: dict[str, str]) -> dict[str, str]:
    return {name: value for name, value in headers.items() if not name.lower().startswith(_ORIGIN_BOUND_PREFIX)}


class Fetcher:
    """`get`, `post_json`, `get_stream_head` and `download` over the rules above. The
    `resolver`, the `opener` and the `clock` are injectable so tests open no
    socket and wait for nothing."""

    def __init__(self, *, release: str = "dev", resolver: Callable[[str], list[str]] | None = None, opener=None,
                 timeout: float = TIMEOUT_SECONDS, on_event: Callable[[str, dict], None] | None = None,
                 clock: Callable[[], float] | None = None, user_agent: str | None = None,
                 allow_private: bool = False, private_origins: Iterable[str] = ()) -> None:
        if allow_private:  # the global exemption let a probed server's URLs reach any private address (spec 6.8)
            raise ValueError("allow_private=True is replaced by private_origins: the configured URLs that may be private")
        self._release = release
        self._resolver = resolver or default_resolver
        self._opener = opener or pinned_connection
        self._timeout = timeout
        self._on_event = on_event
        self._clock = clock or time.monotonic
        self._user_agent = user_agent or USER_AGENT
        self._private_origins = _origins(private_origins)
        self._gate: Callable[[], None] | None = None

    def get(self, url: str, *, max_bytes: int, accept: str = "*/*", headers: dict[str, str] | None = None,
            redirects: int = MAX_REDIRECTS) -> Response:
        """`redirects=0` refuses a 3xx answer as `too_many_redirects` and never requests its `Location` (spec 5.4)."""
        return self._request("GET", url, None, {**without(headers, "Accept"), "Accept": accept}, max_bytes,
                             redirects=redirects)

    def post_json(self, url: str, body: dict, headers: dict[str, str], *, max_bytes: int = JSON_MAX) -> Response:
        # The content headers of a JSON-RPC POST are this module's, whatever the caller's spelling; a caller adds
        # `Mcp-*` headers, nothing else wins. An event-stream answer is read up to its first event, within `max_bytes`.
        sent = {**without(headers, "Content-Type", "Accept"), "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream"}
        request_id = body.get("id") if isinstance(body, dict) else None
        return self._request("POST", url, json.dumps(body).encode("utf-8"), sent, max_bytes,
                             request_id=request_id if type(request_id) in (int, str) else None)

    def get_stream_head(self, url: str) -> Response:
        return self._request("GET", url, None, {"Accept": "text/event-stream"}, STREAM_HEAD_MAX, head_only=True)

    def download(self, url: str, sink: BinaryIO, *, max_bytes: int, total_seconds: float, idle_seconds: float) -> Response:
        """Engine 1.31.0 (spec 4.3): a GET whose body is streamed to `sink` in chunks of 64 KiB, for a body far longer than the
        10 s request deadline allows (the OSV database). Every rule of the module holds (https, `check_host`, the pinned
        connection, TLS 1.2 or later, no `Authorization`), and a redirect is refused (`too_many_redirects`, its `Location` never
        requested). `total_seconds` bounds the whole transfer (the watchdog), `idle_seconds` each read; more than `max_bytes`
        is `too_large`. A header sent more than once has its values joined with `, `, as `http.client` joins them. Returns the
        status and headers with an empty body; a status other than 200 streams nothing."""
        if (problem := address_problem(url)) is not None:
            raise FetchError("fetch_failed", problem)
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise FetchError("not_https")
        if self._gate is not None:
            self._gate()
        host = parts.hostname or ""
        ip = check_host(host, self._resolver, allow_private=self._is_private_origin(url))
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        sent = {"Accept": "*/*", "User-Agent": self._user_agent}
        deadline = self._clock() + total_seconds
        started = time.monotonic()
        fired = threading.Event()
        connection = None
        watchdog = None
        total = 0
        try:
            connection = self._opener(host, ip, parts.port or 443, idle_seconds)

            kept: list = []

            def _fire(target=connection) -> None:
                fired.set()
                _abort(target, kept)

            watchdog = threading.Timer(max(0.0, deadline - self._clock()), _fire)
            watchdog.daemon = True
            watchdog.start()
            connection.request("GET", path, None, sent)
            kept.append(getattr(connection, "sock", None))
            raw = connection.getresponse()
            status = int(raw.status)
            headers: dict[str, str] = {}
            names: dict[str, str] = {}
            for name, value in raw.getheaders():
                key = names.setdefault(str(name).lower(), str(name))
                headers[key] = f"{headers[key]}, {value}" if key in headers else str(value)
            if status in _REDIRECT_STATUSES:
                raise FetchError("too_many_redirects")
            sock = kept[0]
            while status == 200:
                left = self._left(deadline, None)
                _limit_reads(sock, None if left is None else min(idle_seconds, left))
                chunk = raw.read(min(_CHUNK, max_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("too_large")
                sink.write(chunk)
            if fired.is_set():  # 1.40.0: a body the watchdog cut is not a body that ended
                raise FetchError("fetch_failed", "deadline")
        except FetchError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            late = fired.is_set() or self._clock() >= deadline
            raise FetchError("fetch_failed", "deadline" if late else type(exc).__name__) from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if connection is not None:
                connection.close()
        if self._on_event is not None:
            self._on_event("net_request", {"host": host, "method": "GET", "status": status, "bytes": total,
                                           "ms": int((time.monotonic() - started) * 1000)})
        return Response(status, headers, b"", url)

    def _left(self, deadline: float | None, default: float | None) -> float | None:
        """Seconds until `deadline` (`default` without one); `fetch_failed` once it has passed."""
        if deadline is None:
            return default
        left = deadline - self._clock()
        if left <= 0:
            raise FetchError("fetch_failed", "deadline")
        return left

    def _request(self, method: str, url: str, body: bytes | None, headers: dict[str, str], max_bytes: int,
                 *, head_only: bool = False, redirects: int = MAX_REDIRECTS, request_id: int | str | None = None) -> Response:
        current = url
        sent = dict(headers)
        deadline = self._clock() + self._timeout  # a server that drips bytes cannot hold a request past it
        for hop in range(redirects + 1):
            response, location = self._one(method, current, body, sent, max_bytes, head_only, deadline, request_id)
            if location is None or method == "POST":
                return response
            if hop == redirects:
                raise FetchError("too_many_redirects")
            if (problem := redirect_problem(location)) is not None:  # before `urljoin`, which parses it; `_origin` asks again of the join
                raise FetchError("fetch_failed", f"{REDIRECT}{problem}")
            try:
                following = urljoin(current, location)
                changed = _origin(following) != _origin(current)
            except ValueError as exc:  # an unparsable Location (a bad port, a malformed netloc) is a failed fetch, never a traceback
                raise FetchError("fetch_failed", f"{REDIRECT}{type(exc).__name__}") from None
            if changed:
                sent = _without_mcp_headers(sent)
            current = following
        raise FetchError("too_many_redirects")

    def _one(self, method: str, url: str, body: bytes | None, headers: dict[str, str], max_bytes: int,
             head_only: bool, deadline: float | None = None,
             request_id: int | str | None = None) -> tuple[Response, str | None]:
        if (problem := address_problem(url)) is not None:
            raise FetchError("fetch_failed", problem)
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise FetchError("not_https")
        if self._gate is not None:  # the probe phase's budget: no new lookup or connection once it is spent
            self._gate()
        host = parts.hostname or ""
        ip = check_host(host, self._resolver, allow_private=self._is_private_origin(url))
        port = parts.port or 443
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        sent = _clean_headers(headers)
        sent["User-Agent"] = self._user_agent
        started = time.monotonic()
        connection = None
        watchdog = None
        status: int | None = None
        seen: list[int] = []
        response_headers: dict[str, str] | None = None
        reading: StreamReading | None = None
        fired = threading.Event()  # set by the watchdog: the error that follows is the deadline's, whatever the clock says
        try:
            connection = self._opener(host, ip, port, self._left(deadline, self._timeout))
            kept: list = []

            def _fire(target=connection) -> None:
                fired.set()
                _abort(target, kept)

            if deadline is not None:  # the connection connects inside `request`: the watchdog covers it all
                watchdog = threading.Timer(max(0.0, deadline - self._clock()), _fire)
                watchdog.daemon = True
                watchdog.start()
            if isinstance(connection, http.client.HTTPConnection):
                connection.response_class = partial(_Head, seen)
            connection.request(method, path, body, sent)
            kept.append(getattr(connection, "sock", None))
            raw = connection.getresponse()
            status = int(raw.status)
            sent_headers = [(str(name), str(value)) for name, value in raw.getheaders()]
            response_headers = dict(sent_headers)
            content_type = next((value for name, value in response_headers.items() if name.lower() == "content-type"), None)
            # An event stream stays open: only its first event is read. A stream head (`get_stream_head`) is capped at
            # `STREAM_HEAD_MAX`; a streamed answer to a request (a JSON-RPC answer sent as one SSE event, spec 6.6 step 2)
            # may be as long as the caller's cap, since a tools/list answer is often longer than 4 KiB (1.9.0: the
            # Microsoft Learn server's three tools were cut at 4,096 bytes and read as none).
            stream = head_only or is_event_stream(content_type)
            sock = kept[0]
            if request_id is not None and not head_only and status == 200 and stream:
                # 1.40.0: a streamed answer to a request is read event by event until the event that answers it; an answer
                # that does not come is `unread`, never an error (the status and the headers have arrived)
                answer = StreamAnswer(request_id, plain=plain_stream_head(sent_headers))
                reading = settle_stream(self._chunks(raw, max_bytes, deadline=deadline, sock=sock, answer=answer, fired=fired, cut=_fire),
                                        request_id, limit=max_bytes, answer=answer)
                data = reading.data
            else:
                data = self._read(raw, min(max_bytes, STREAM_HEAD_MAX) if head_only else max_bytes, stream, deadline=deadline,
                                  sock=sock)
                if fired.is_set() and not stream:  # 1.40.0: a body the watchdog cut is not a body that ended
                    raise FetchError("fetch_failed", "deadline")
        except FetchError as exc:
            _with_head(exc, status, response_headers)
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            # The watchdog shut the socket. A timer may wake a little before the clock reaches the deadline (Windows'
            # monotonic clock moves in steps of about 15 ms), so its own flag decides, not only the clock.
            late = fired.is_set() or (deadline is not None and self._clock() >= deadline)
            failed = FetchError("fetch_failed", "deadline" if late else type(exc).__name__)
            if status is None and request_id is not None and seen and 200 <= seen[0] < 300:
                status = seen[0]  # 1.40.0: an answer whose head was not read whole was sent all the same
            _with_head(failed, status, response_headers)
            raise failed from None
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if connection is not None:
                connection.close()
        if self._on_event is not None:
            self._on_event("net_request", {"host": host, "method": method, "status": status, "bytes": len(data),
                                           "ms": int((time.monotonic() - started) * 1000)})
        response = Response(status, response_headers, data, url,
                            ambiguous=request_id is not None and not one_reading(sent_headers, data)) \
            if reading is None else streamed_response(status, response_headers, url, reading)
        location = response.header("location") if status in _REDIRECT_STATUSES else None
        return response, location

    def _is_private_origin(self, url: str) -> bool:
        """True when `url` is on one of the configured private origins; decided for every hop, so a redirect that
        leaves the origin gets the full rules."""
        if not self._private_origins:
            return False
        try:
            return _origin(url) in self._private_origins
        except ValueError:
            return False

    def _chunks(self, raw, limit: int, *, deadline: float | None, sock, answer: StreamAnswer,
                fired: threading.Event, cut: Callable[[], None]) -> Iterator[bytes]:
        """1.40.0: what an open stream sends, one `read1` at a time (what has arrived, never a wait for a full chunk), at most
        `limit` bytes in all. Before each read the request's deadline is checked and the socket's timeout cut to the time left;
        past the deadline the generator raises `fetch_failed` (`deadline`). It ends at the end of the stream. Once a response
        came, the stream has ANSWER_GRACE to end, so a server that keeps it open does not use up the time of the others. A second watchdog (`cut`) ends that time: one `read1` can wait for a
        server that sends the length of a chunk a digit at a time."""
        reader = getattr(raw, "read1", raw.read)
        total = 0
        grace = None
        try:
            while total < limit:
                if answer.holding and grace is None:
                    until = self._clock() + ANSWER_GRACE
                    deadline = until if deadline is None else min(deadline, until)
                    grace = threading.Timer(ANSWER_GRACE, cut)
                    grace.daemon = True
                    grace.start()
                left = self._left(deadline, None)
                _limit_reads(sock, left)
                chunk = reader(min(_CHUNK, limit - total))
                if not chunk:
                    if fired.is_set():  # a watchdog shut the socket: the stream was cut, it did not end
                        raise FetchError("fetch_failed", "deadline")
                    return
                total += len(chunk)
                yield chunk
        finally:
            if grace is not None:
                grace.cancel()

    def _read(self, raw, max_bytes: int, head_only: bool, *, deadline: float | None = None, sock=None) -> bytes:
        """Reads in chunks and stops as soon as `max_bytes` is exceeded: an
        over-long body is `too_large` (or cut, for a stream head). Before each
        read the request's `deadline` is checked and the socket's timeout cut
        to the time left: past it the fetch is `fetch_failed` (`deadline`)."""
        chunks: list[bytes] = []
        total = 0
        # Never ask the connection for more than the cap allows. A stream head is read with `read1` (what has
        # arrived, never a wait for a full chunk) and stops at the first complete event (a blank line, `\n\n` or
        # `\r\n\r\n`, found even when it straddles two reads) or at `max_bytes`: an open SSE stream would otherwise
        # block until the timeout fired. A body reads one byte past its cap, which is how an over-long one is told
        # apart from one that fits exactly.
        reader = getattr(raw, "read1", raw.read) if head_only else raw.read
        tail = b""
        while True:
            want = (max_bytes if head_only else max_bytes + 1) - total
            if want <= 0:
                break
            left = self._left(deadline, None)
            _limit_reads(sock, left)
            chunk = reader(min(_CHUNK, want))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if head_only:
                window = tail + chunk
                if b"\n\n" in window or b"\r\n\r\n" in window:
                    break
                tail = window[-3:]
        if total > max_bytes:
            raise FetchError("too_large")
        return b"".join(chunks)
