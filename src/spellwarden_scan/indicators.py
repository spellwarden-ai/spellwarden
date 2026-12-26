"""2.0.0: the hosts, addresses and package names a Spellwarden advisory lists, and where a text or a server names them. Pure.

An advisory lists such an indicator when two independent public sources name it, or a sample Spellwarden holds does. The scan then
finds a copy of a skill nobody has hashed: the text changes from copy to copy, the place it sends the reader to does not.

- a host (`cli-downloads.example`): the host itself and every host below it, in any address;
- an address (`github.com/owner/repository`): the host and the leading segments of the path, each whole;
- a package name of npm or PyPI, at any version.

A host written with brackets around its dots (`cli-downloads[.]example`) is not an address, so a list of indicators for defenders
written that way matches nothing."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator

from spellwarden_scan._unicode import normal_form

VALUE_MAX = 300
_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])")
_SEGMENT = re.compile(r"[\w.~@+-]{1,200}")
# Hosts many people publish on or that everybody uses: listing one would report the innocent, so only an address on it can be
# listed. A name below a shared suffix (`x.vercel.app`) belongs to one tenant and can be listed.
SHARED = frozenset("""
github.com raw.githubusercontent.com gist.githubusercontent.com objects.githubusercontent.com githubusercontent.com
gist.github.com codeload.github.com api.github.com github.io ghcr.io gitlab.com gitlab.io bitbucket.org codeberg.org
sourceforge.net npmjs.com npmjs.org registry.npmjs.org unpkg.com jsdelivr.net cdn.jsdelivr.net esm.sh pypi.org
pythonhosted.org files.pythonhosted.org docker.com docker.io hub.docker.com huggingface.co hf.space crates.io rubygems.org
vercel.app vercel.com netlify.app netlify.com pages.dev workers.dev r2.dev cloudflare.com trycloudflare.com herokuapp.com
web.app firebaseapp.com firebaseio.com onrender.com railway.app fly.dev glitch.me repl.co replit.app replit.com replit.dev
surge.sh render.com lovable.app framer.app webflow.io wixsite.com blogspot.com wordpress.com amazonaws.com s3.amazonaws.com
execute-api.amazonaws.com cloudfront.net azurewebsites.net azureedge.net windows.net blob.core.windows.net googleapis.com
storage.googleapis.com appspot.com run.app googleusercontent.com google.com docs.google.com drive.google.com sites.google.com
script.google.com microsoft.com apple.com amazon.com openai.com anthropic.com claude.ai claude.com cursor.com dropbox.com
onedrive.live.com mega.nz mediafire.com t.me telegram.org api.telegram.org discord.com discord.gg discordapp.com
cdn.discordapp.com slack.com hooks.slack.com x.com twitter.com linkedin.com facebook.com reddit.com youtube.com medium.com
substack.com notion.so notion.site clawhub.ai clawhub.com skills.sh smithery.ai glama.ai lobehub.com mcp.so spellwarden.ai
co.uk com.au com.br co.jp com.cn com.tr co.in eu.org
""".split())
# Other names the same repository is read under
_ALIASES = {"raw.githubusercontent.com": "github.com", "codeload.github.com": "github.com", "raw.github.com": "github.com"}
# Where an address starts: a scheme a program opens a connection for needs no slash after it, any other needs one
_URL = re.compile(r"(?<![a-z0-9])(?:(?:git\+)?(?:https?|wss?|ftp|ssh|git):[/\\]*|[a-z][a-z0-9+.-]{1,15}:[/\\]+)")
_AUTHORITY_END = re.compile(r"[/\\?#\s\"'`<>{}]")
_PUNCTUATION = re.compile(r"[(),;|\[\]]")  # what ends an address in a sentence, and what a password may hold
_REST = re.compile(r"[^\s\"'`<>(){}|]{0,1500}")
_HOST_MAX = 300  # characters of a host and its port
_SEGMENTS = 12  # leading parts of a path that are compared
_IDLE = re.compile(r"(?<![:/\\])[/\\]{2,}|(?:(?<=[/\\])\.[/\\]+)+")  # `//` and `/./` inside a path
_SSH = re.compile(r"\bgit@([a-z0-9.-]{4,253}):([^\s\"'`<>(){}|]{1,400})|"
                  r"(?<![\w/:])(github|gitlab|bitbucket):([\w.-]{1,100}/[^\s\"'`<>(){}|]{1,300})")
_BARE = re.compile(r"(?<![\w@./:\\\[-])((?:[a-z0-9_-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62}|(?:\d{1,3}\.){3}\d{1,3})"
                   r"(?![\w\[-]|\.\w)(:\d{1,5})?(/[^\s\"'`<>(){}|]{0,1000})?")
# Where a program or a settings file writes a host as a value: after a quote or `=`, behind a setting that names a host or a
# command that opens a connection
_VALUE_BEFORE = re.compile(r"[\"'`=]$|(?<![\w-])(?:host(?:name)?|server|domain|endpoint|ur[li]|addr(?:ess)?|proxy)[\"']?"
                           r"\s{0,9}[:=]\s{0,9}$")
_CONNECTS = re.compile(r"(?<![\w-])(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|sshfs|openssl|ping|nslookup|dig|"
                       r"host|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|http|xh)(?![\w-])[^|;&#]*$")
_HELD = re.compile(r"(?:/dev/(?:tcp|udp)/|(?<![\w.+-])[\w.+-]{1,64}@)"
                   r"((?:[a-z0-9_-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62}|(?:\d{1,3}\.){3}\d{1,3})(?![\w\[-]|\.\w)")
# A repository of GitHub named without its host
_SHORT = re.compile(r"(?<![\w-])(?:skills?\s{1,9}add|plugin\s{1,9}marketplace\s{1,9}add|"
                    r"gh\s{1,9}(?:repo\s{1,9}(?:clone|fork|view|sync)|(?:skill|extension)\s{1,9}install)|degit|uses:|npx)\s{1,9}"
                    r"(?:-{1,2}[\w-]{1,20}\s{1,9}){0,4}[\"']?([\w-]{1,39}/[\w.-]{1,100})(?![\w/])")
_PERCENT = re.compile(r"%([0-9a-f]{2})", re.IGNORECASE)
_UNSEEN = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e"
                     "\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]")


def _decoded(found: re.Match[str]) -> str:
    code = int(found.group(1), 16)
    return chr(code) if 0x21 <= code < 0x7f else found.group()


def folded(text: str) -> str:
    """The text in lower case, without characters nobody sees, full-width letters and dots as the plain ones, `%2E` decoded."""
    if not text.isascii():
        text = normal_form("NFKC", _UNSEEN.sub("", text)).replace("\u3002", ".").replace("\uff61", ".")
    if "%" in text:
        text = _PERCENT.sub(_decoded, text)
    return text.lower()


def host_problem(value: object) -> str | None:
    """Why a host cannot be listed, None when it can."""
    if not isinstance(value, str) or value != value.strip().lower():
        return "a host is not a name in lower case"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if _HOST.fullmatch(value) is None:
            return "a host is neither a full name nor an IP address"
        shared = value.removeprefix("www.") in SHARED
        return "a host is shared by many publishers, so only an address on it can be listed" if shared else None
    return None if address.is_global and address.version == 4 else "an IP address is not a public IPv4 address"


def address_problem(value: object) -> str | None:
    """Why an address (`host/path`, without a scheme) cannot be listed, None when it can."""
    if not isinstance(value, str) or len(value) > VALUE_MAX or value != value.strip().lower():
        return f"an address is not one line in lower case of at most {VALUE_MAX} characters"
    host, _, path = value.partition("/")
    if _HOST.fullmatch(host) is None or host.startswith("www.") or host in _ALIASES:
        return "an address does not start with a full host name"
    segments = path.split("/")
    plain = all(_SEGMENT.fullmatch(segment) and segment not in (".", "..") for segment in segments)
    if not plain or segments[-1].endswith(".git"):
        return "an address is not a host and a plain path"
    return None


def host_keys(host: str) -> Iterator[str]:
    """The host and every name above it with two labels or more."""
    yield f"host:{host}"
    if not host.replace(".", "").isdigit():
        labels = host.split(".")
        for start in range(1, len(labels) - 1):
            yield "host:" + ".".join(labels[start:])


def address_keys(host: str, path: str) -> Iterator[str]:
    """Each leading part of the path on the host, with `.git` left out and the other names of a repository's host."""
    segments: list[str] = []
    path = re.split(r"[?#]", path, maxsplit=1)[0]
    for segment in re.split(r"[/\\]+", path, maxsplit=0 if ".." in path else 2 * _SEGMENTS):
        if segment == "..":
            del segments[-1:]
        elif segment not in ("", "."):
            segments.append(segment)
    host = host.removeprefix("www.")
    if host == "api.github.com" and segments[:1] == ["repos"] or host == "cdn.jsdelivr.net" and segments[:1] == ["gh"]:
        host, segments = "github.com", segments[1:]
    host = _ALIASES.get(host, host)
    built = f"url:{host}"
    for segment in segments[:_SEGMENTS]:
        plain = segment.rstrip(".,;:!*_")  # what ends a sentence or an emphasis
        yield f"{built}/{plain.removesuffix('.git')}"
        named = re.split(r"[@:]", plain, maxsplit=1)[0]  # `repository@v1`, `repository.git@main`, `image:tag`
        if named and named != plain:
            yield f"{built}/{named.removesuffix('.git')}"
        built = f"{built}/{segment}"


def _keys(host: str, path: str) -> Iterator[str]:
    yield from host_keys(host)
    yield from address_keys(host, path)


def _behind(pattern: re.Pattern[str], line: str, start: int) -> bool:
    """Whether what stands before `start` ends as the pattern says; a bounded part of the line is read."""
    return pattern.search(line[max(0, start - 200):start]) is not None


def of_line(line: str, *, bare: bool) -> Iterator[str]:
    """The keys of every host and address a folded line names. `bare` takes every name that stands alone (Markdown). Without it a
    name of two parts has to be written as a value (`HOST=a.example`, `"a.example"`, `curl a.example`): a program's `a.b` is an
    attribute. The caller compares the names with the listed ones only."""
    from spellwarden_scan.rules.skill import _host_of  # the rules import much; only a text with a listed name comes here

    line = _IDLE.sub(lambda found: found.group()[0] if found.group()[0] != "." else "", line)
    end, at, told = -1, -1, -1
    for found in _URL.finditer(line):  # an address can hold another one: each start is read
        start = found.end()
        if start > end:  # the end and the last `@` hold for every start before them, so a line is read once
            stop = _AUTHORITY_END.search(line, start)
            end = stop.start() if stop is not None else len(line)
            at = line.rfind("@", start, end)
        cut = _PUNCTUATION.search(line, start, min(end, start + _HOST_MAX))
        if cut is not None:  # `https://a.example,https://b.example`, `(https://a.example)`
            yield from _keys(_host_of(line[start:cut.start()]), "")
        first = max(start, at + 1)
        if first == told:  # the part after the last `@` was read for an earlier start
            continue
        told = first
        path = _REST.match(line, end)
        rest = path.group() if path is not None else ""
        yield from _keys(_host_of(line[first:end][:_HOST_MAX]), rest)
        cut = _PUNCTUATION.search(line, first, min(end, first + _HOST_MAX)) if first > start else None
        if cut is not None:  # `(https://user@a.example)`
            yield from _keys(_host_of(line[first:cut.start()]), "")
        if rest[:1] == "\\":  # curl takes `\\` for a part of the user name
            yield from _keys(_host_of(re.split(r"[/?#]", rest, maxsplit=1)[0]), "")
    for found in _SSH.finditer(line):
        host = found.group(1) or {"bitbucket": "bitbucket.org"}.get(found.group(3), f"{found.group(3)}.com")
        yield from _keys(host, found.group(2) or found.group(4))
    for found in _BARE.finditer(line):
        host = found.group(1)
        if (bare or found.group(2) or len(found.group(3) or "") > 1 or host.count(".") > 1 or "-" in host
                or _behind(_VALUE_BEFORE, line, found.start()) or _behind(_CONNECTS, line, found.start())):
            yield from _keys(host, found.group(3) or "")
    for found in _HELD.finditer(line):
        if "/dev/" in found.group() or _behind(_CONNECTS, line, found.start()):
            yield from host_keys(found.group(1))
    for found in _SHORT.finditer(line):
        yield from address_keys("github.com", found.group(1))


def needles(keys: Iterable[str]) -> tuple[str, ...]:
    """For each listed host or address a string that every text naming it holds."""
    found = set()
    for key in keys:
        kind, _, value = key.partition(":")
        if kind == "host":
            found.add(value)
        elif kind == "url":
            found.add(value.rpartition("/")[2])
    return tuple(sorted(found))


__all__ = ["SHARED", "VALUE_MAX", "address_keys", "address_problem", "folded", "host_keys", "host_problem", "needles", "of_line"]
