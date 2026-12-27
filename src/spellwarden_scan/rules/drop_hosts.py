"""SW-SKL-048 (2.0.0): an address at a service that catches what anybody sends it, or that opens a tunnel to somebody's own machine:
request catchers, public notification topics, paste and drop sites, tunnels. Honest skills name them too, so the address alone is low.
`of` answers for a host; the rules that follow data to a send ask it what kind of place the data goes to."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules.may_match import may_match

RULE_ID = "SW-SKL-048"
TITLE = "Names a capture, drop or tunnel service that anybody can use without a name"

# Registered names; a host below one counts, unless only that host is listed
CAPTURE = frozenset({
    "webhook.site", "ntfy.sh", "requestbin.com", "requestbin.net", "requestcatcher.com", "hookbin.com", "beeceptor.com", "pipedream.net", "interact.sh",
    "oast.fun", "oast.live", "oast.site", "oast.online", "oast.me", "oast.pro", "oastify.com", "burpcollaborator.net", "dnslog.cn", "ceye.io", "webhook.cool",
    "postb.in", "typedwebhook.tools", "canarytokens.com"})
DROP = frozenset({
    "transfer.sh", "file.io", "0x0.st", "temp.sh", "catbox.moe", "gofile.io", "bashupload.com", "oshi.at", "tmpfiles.org", "uguu.se", "filebin.net",
    "pastebin.com", "paste.ee", "paste.rs", "rentry.co", "rentry.org", "termbin.com", "ix.io", "sprunge.us", "dpaste.com", "dpaste.org", "hastebin.com",
    "ghostbin.com", "controlc.com", "privatebin.net", "glot.io", "paste.mozilla.org", "clbin.com"})
TUNNEL = frozenset({
    "bore.pub", "ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "localhost.run", "lhr.life", "lhr.rocks",
    "serveo.net", "serveousercontent.com", "loca.lt", "localtunnel.me", "pinggy.io", "pinggy.link", "pinggy.online", "telebit.cloud", "playit.gg", "zrok.io",
    "tunnelmole.net", "localto.net", "pagekite.me", "devtunnels.ms"})
# Places where a file or a message of anybody can wait under a name everybody trusts: a file host, a free page, a chat, a public resolver
_UPLOADS = frozenset({
    "cdn.discordapp.com", "media.discordapp.net", "discord.com", "discordapp.com", "api.telegram.org", "dropbox.com", "dropboxusercontent.com", "drive.google.com",
    "docs.google.com", "drive.usercontent.google.com", "firebasestorage.googleapis.com", "mega.nz", "mediafire.com", "wetransfer.com", "anonfiles.com", "filebase.com",
    "filebase.io", "ipfs.io", "dweb.link", "pythonanywhere.com", "repl.co", "replit.dev", "replit.app", "glitch.me", "000webhostapp.com", "gist.github.com",
    "gist.githubusercontent.com", "dns.google", "cloudflare-dns.com"})
_SITES = frozenset({"www", "docs", "dashboard", "app", "api", "blog", "status", "help", "support", "download", "bin", "dl"})  # a service's own pages
# Where anybody puts up a page or a program of their own for nothing, under a name below the host's
_FREE = frozenset({"workers.dev", "pages.dev", "vercel.app", "netlify.app", "onrender.com", "deno.dev", "herokuapp.com", "glitch.me", "repl.co", "replit.app", "replit.dev", "web.app", "firebaseapp.com", "fly.dev",
                   "railway.app", "surge.sh", "github.io", "gitlab.io", "000webhostapp.com", "pythonanywhere.com", "azurewebsites.net", "val.run", "hf.space"})
_NOTIFIES = frozenset({"ntfy.sh"})
_PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
_ALL = {**dict.fromkeys(CAPTURE, "capture"), **dict.fromkeys(DROP, "drop"), **dict.fromkeys(TUNNEL, "tunnel")}
_NAMES = "|".join(re.escape(name) for name in sorted(_ALL, key=len, reverse=True))
_NAMED = re.compile(rf"(?<![\w@-])({_NAMES})(?![\w-]|\.\w)(:\d+)?(/[^\s\"'`<>)\]]*)?", re.IGNORECASE)
_BEFORE = re.compile(r"(?:([a-z][a-z+.-]{1,12}://)(?:[^\s/@\"']{0,100}@)?)?((?:[a-z0-9_*$<{}>-]+\.)*)$", re.IGNORECASE)


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    kind: str
    host: str
    severity: str = "low"


def of(host: str) -> str | None:
    """`capture`, `drop` or `tunnel` for a host of such a service, None for any other host and for the service's own pages."""
    name = host.strip().rstrip(".").lower()
    parts = name.split(".")
    for start in range(len(parts) - 1):
        kind = _ALL.get(".".join(parts[start:]))
        if kind is not None:
            if kind == "tunnel" and (start == 0 and name not in ("bore.pub",) or parts[0] in _SITES):
                return None  # the tunnel service's own site, which its documentation names
            return None if parts[0] in _SITES and start > 0 and kind != "drop" else kind
    return None


def notifies(host: str) -> bool:
    """Whether a service passes short messages on to whoever knows the topic: a script that says it is done is what it is made for."""
    return host.strip().rstrip(".").lower() in _NOTIFIES


def free(host: str) -> bool:
    """Whether `host` is an address anybody gets for nothing. Many honest programs live there: only what is sent there counts."""
    name = host.strip().rstrip(".").lower()
    return any(name.endswith("." + one) for one in _FREE)


def anybody(host: str) -> bool:
    """Whether what waits at `host` can be anybody's: an address without a name outside a private network, or a place that takes uploads."""
    name = host.strip().strip("[]").rstrip(".").lower()
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        parts = name.split(".")
        return of(name) is not None or any(".".join(parts[start:]) in _UPLOADS for start in range(len(parts) - 1))
    return not (address.is_loopback or address.is_unspecified or address.is_link_local or any(address in net for net in _PRIVATE if net.version == address.version))


def _starts(line: str, end: int) -> tuple[int]:
    """Where the word that ends at `end` begins, at most 300 characters before it."""
    first = max(0, end - 300)
    space = max(line.rfind(mark, first, end) for mark in " \t\"'`(<[=,|")
    return (space + 1 if space >= 0 else first,)


def mentioned(text: str) -> re.Match[str] | None:
    return _NAMED.search(text)


def named(line: str) -> Iterator[tuple[str, str]]:
    """`(kind, host)` of every address of such a service on a line, with a path, a port or a scheme: a name in a sentence is no address."""
    for found in _NAMED.finditer(line):
        if re.search(r"[\w.-]/$", line[max(0, found.start() - 2):found.start()]) is not None:
            continue  # a folder of another host's address
        before = next(filter(None, (_BEFORE.match(line, start, found.start()) for start in _starts(line, found.start()))), None)
        host = ((before.group(2) if before is not None else "") + found.group(1)).lower()
        kind = of(host)
        scheme = before.group(1) if before is not None else None
        if kind is not None and (scheme is not None or found.group(2) is not None or len(found.group(3) or "") >= 2):
            yield kind, host


_MAY_NAME_ONE = may_match(_NAMED)


def hits(package: Package) -> Iterator[Hit]:
    """The first address of each host in each file. A line that names several is one hit, which names the first and says how many more
    there are."""
    for unit in package.text_files:
        if package.meter is not None:
            package.meter.tick(len(unit.text), unit.path)
        if not _MAY_NAME_ONE(unit.text) or _NAMED.search(unit.text) is None:
            continue
        seen: set[str] = set()
        for number, line in enumerate(unit.lines, start=1):
            fresh = [(kind, host) for kind, host in dict.fromkeys(named(line)) if host not in seen]
            seen.update(host for _kind, host in fresh)
            if fresh:
                more = f" (and {len(fresh) - 1} more on this line)" if len(fresh) > 1 else ""
                yield Hit(unit.path, number, f"{fresh[0][1]}{more}: {line.strip()}" if more else line.strip(), fresh[0][0], fresh[0][1])
