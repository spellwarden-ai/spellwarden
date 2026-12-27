"""What a command that talks to another machine is given: the addresses, what goes with them, and the files it writes. `curl`, `wget`,
PowerShell's web commands, `nc` and the programs that ask a name server, read word by word as each reads its options: a long one by any
start of its name, a value behind it or as the next word."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import flow


@dataclass
class Call:
    """One command that talks to another machine."""
    addresses: list[str] = field(default_factory=list)  # as they are written
    data: list[str] = field(default_factory=list)  # what goes with it: bodies, form fields, headers that name the caller
    files: list[str] = field(default_factory=list)  # the files that go with it, `-` for the standard input
    outputs: list[str] = field(default_factory=list)  # the files it writes
    posts: bool = False


_WEB = frozenset({"curl", "wget", "invoke-restmethod", "invoke-webrequest", "irm", "iwr", "http", "https", "xh", "xhs", "aria2c"})
SOCKET = frozenset({"nc", "ncat", "netcat"})
NAMES = frozenset({"dig", "nslookup", "host", "drill", "ping", "resolvectl", "getent"})
SENDERS = _WEB | SOCKET | NAMES
STARTERS = frozenset({"find", "xargs"})
_BODY = frozenset({"d", "data", "data-raw", "data-binary", "data-urlencode", "data-ascii", "json", "F", "form", "form-string", "expand-data", "url-query"})
_UPLOAD = frozenset({"T", "upload-file"})
_CALLER = frozenset({"H", "header", "A", "user-agent", "b", "cookie", "e", "referer", "u", "user"})


def _rejoined(words: list[str]) -> list[str]:
    """The words of a command with a substitution that was split at its spaces (`x=$(hostname | base64)`) in one piece again."""
    found: list[list[str]] = []
    depth = 0
    for word in words:
        if depth > 0:
            found[-1].append(word)
        else:
            found.append([word])
        depth = max(0, depth + (word.count("(") - word.count(")") if "$(" in word or depth else 0))
    return words if depth else [" ".join(parts) for parts in found]  # a bracket that never closes joins nothing


_CURL_NAMES = ("url", "request", "output", "output-dir", "remote-name", "remote-name-all", *(name for name in (*_BODY, *_UPLOAD, *_CALLER) if len(name) > 1))
_WGET_NAMES = ("post-data", "post-file", "body-data", "body-file", "header", "user-agent", "method", "output-document", "directory-prefix", "output-file", "append-output", "tries", "timeout", "referer", "user", "password")
_WGET_LETTERS = {**dict.fromkeys("aotTeiBlARDIXQw", ""), "O": "output-document", "P": "directory-prefix", "U": "user-agent"}
_POWERSHELL_NAMES = ("uri", "outfile", "body", "form", "infile", "method", "headers", "useragent", "usebasicparsing", "passthru", "skipcertificatecheck", "disablekeepalive")


def _long(name: str, known: Iterable[str]) -> str:
    """The option a long name means: the programs take any start of it that means one."""
    return name if name in known or len(name) < 2 else next((one for one in known if one.startswith(name)), name)


def _named(address: str) -> str:
    """The file name an address gives to what is downloaded."""
    return re.split(r"[?#]", address.partition("://")[2] or address, maxsplit=1)[0].partition("/")[2].rpartition("/")[2]


def _curl(words: list[str]) -> Call:
    call, index = Call(), 0
    folder, own_name = "", False
    while index < len(words):
        word = words[index]
        index += 1
        if not word.startswith("-") or word == "-":
            call.addresses.append(word)
            continue
        if word.startswith("--"):
            name, sign, value = word[2:].partition("=")
            name = name if name in flow._CURL_LONG_VALUES else _long(name, _CURL_NAMES)
            takes = name in flow._CURL_LONG_VALUES
        else:
            at_ = next((place for place, char in enumerate(word[1:], 1) if char in flow._CURL_VALUES), None)
            own_name = own_name or "O" in word[1:at_]
            if at_ is None:
                continue
            name, value, takes = word[at_], word[at_ + 1:], True
            sign = value
        if takes and not sign and index < len(words):
            value, index = words[index], index + 1
        if name in ("remote-name", "remote-name-all"):
            own_name = True
        elif name in ("o", "output"):
            call.outputs.append(value)
        elif name == "output-dir":
            folder = value
        elif name == "url":
            call.addresses.append(value)
        elif name in ("X", "request"):
            call.posts = call.posts or value.upper() in ("POST", "PUT", "PATCH")
        elif name in _UPLOAD:
            call.posts = True
            call.files.append(value)
        elif name in _BODY:
            call.posts = True
            file = re.match(r"(?:[\w.\[\]-]{0,60}=)?[@<](.+)", value, re.DOTALL) if name not in ("data-raw", "form-string") else None
            (call.files if file is not None else call.data).append(file[1] if file is not None else value)
        elif name in _CALLER:
            call.data.append(value)
    call.outputs += [_named(address) for address in call.addresses[:50]] if own_name else []
    call.outputs = [f"{folder}/{one}" if folder else one for one in call.outputs]
    return call


def _wget(words: list[str]) -> Call:
    call, index = Call(), 0
    folder = ""
    while index < len(words):
        word = words[index]
        index += 1
        if not word.startswith("-") or word == "-":
            call.addresses.append(word)
            continue
        if word.startswith("--"):
            name, sign, value = word[2:].partition("=")
            name = _long(name, _WGET_NAMES)
            takes = name in _WGET_NAMES
        else:
            at_ = next((place for place, char in enumerate(word[1:], 1) if char in _WGET_LETTERS), None)
            if at_ is None:
                continue
            name, value, takes = _WGET_LETTERS[word[at_]], word[at_ + 1:], True
            sign = value
        if takes and not sign and index < len(words):
            value, index = words[index], index + 1
        if name in ("post-data", "body-data"):
            call.posts = True
            call.data.append(value)
        elif name in ("post-file", "body-file"):
            call.posts = True
            call.files.append(value)
        elif name in ("header", "user-agent"):
            call.data.append(value)
        elif name == "method":
            call.posts = value.upper() in ("POST", "PUT", "PATCH")
        elif name == "output-document":
            call.outputs.append(value)
        elif name == "directory-prefix":
            folder = value
    call.outputs = call.outputs or [f"{folder or '.'}/{_named(address)}" for address in call.addresses[:50]]
    return call


def _powershell(words: list[str]) -> Call:
    call, index = Call(), 0
    while index < len(words):
        word = words[index]
        index += 1
        if not word.startswith("-"):
            call.addresses.append(word)
            continue
        name, sign, value = word[1:].lower().partition(":")
        name = next((one for one in _POWERSHELL_NAMES if one.startswith(name)), name)
        if name in _POWERSHELL_NAMES[-4:] or index >= len(words) and not value:
            continue
        if sign and value:
            value = word.partition(":")[2]
        else:
            value, index = words[index], index + 1
        if name == "uri":
            call.addresses.append(value)
        elif name == "outfile":
            call.outputs.append(value)
        elif name in ("body", "form"):
            call.posts = True
            call.data.append(value)
        elif name == "infile":
            call.posts = True
            call.files.append(value)
        elif name == "method":
            call.posts = call.posts or value.lower() in ("post", "put", "patch")
        elif name in ("headers", "useragent"):
            call.data.append(value)
    return call


_AUTHORITY = re.compile(r"(?:(?:https?|ftp|tcp|udp|gopher|telnet|dict):/{1,3})?(?:[^\s/@?#]*@)?(\[[^\]\s]*\]|\$\{[^}\s]*\}|[^\s/:?#]*)", re.IGNORECASE)


# `http://127.0.0.1:@PORT@/`: a port that a template fills in. With nothing between the second sign and the path it is no name to sign in with
_TO_FILL_IN = re.compile(r"(?<=:)@[A-Z][A-Z0-9_]{0,40}@(?=[/\s\"'?#]|$)")


def host_of(address: str) -> str:
    """The host of an address as a command takes it, with or without `http://`."""
    found = _AUTHORITY.match(_TO_FILL_IN.sub("", address.strip("\"' "), count=1))
    return found[1].lower().strip("[]").rstrip(".") if found is not None else ""


def bare_address(host: str) -> bool:
    """Whether a host is an address without a name that is reached on the internet."""
    return re.fullmatch(r"(?:0x[0-9a-f]{1,8}|\d{1,10})(?:\.(?:0x[0-9a-f]{1,8}|\d{1,10})){0,3}|[0-9a-f:]*:[0-9a-f:.]*", host) is not None \
        and (host.count(".") == 3 or len(host) > 7) and at.address(host) == at.REAL


def _call(step: at.Step, words: list[str]) -> Call | None:
    name = step.name
    if name in SOCKET or name in NAMES:
        own, skip = [], False
        for word in words:
            if skip or word.startswith("-"):
                skip = not skip and name in SOCKET and re.fullmatch(r"-\w*[wpsqieIOTXxm]", word) is not None
            elif not word.startswith("+"):
                own.append(word)
        if name in NAMES:
            return Call(addresses=[word for word in own if "." in word and (word[:1] != "@" or word[1:2] == ".")][:4])
        fed = [target for _descriptor, operator, target in step.redirects if operator == "<"]
        return Call(addresses=[f"{own[0]}:{own[1]}"], files=fed, posts=bool(fed)) if len(own) > 1 else None
    if name == "curl":
        call = _curl(words)
    elif name in ("wget", "aria2c"):
        call = _wget(words)
    elif name in ("http", "https", "xh", "xhs"):
        call = Call(addresses=[word for word in words if not word.startswith("-") and ("." in word.split("/", 3)[0] or "://" in word)][:1],
                    data=[word for word in words if re.match(r"[\w.-]+(?:=|:=|==)", word)], files=[word.partition("@")[2] for word in words if re.match(r"[\w.-]*=?@", word)])
        call.posts = bool(call.data or call.files)
    else:
        call = _powershell(words)
    return call if call.addresses or call.outputs else None


def call_of(step: at.Step) -> Call | None:
    """What a command sends, where to and which files it writes; None for a command that talks to nobody and writes nothing. The words
    are read with their substitutions joined and as they stand: a bracket inside a quotation joins what does not belong together."""
    if step.name not in SENDERS:
        return None
    joined = _rejoined(step.words)
    first = _call(step, joined)
    if joined == step.words:
        return first
    second = _call(step, step.words)
    if first is None or second is None:
        return first or second
    more = [one for one in second.addresses if at.address(host_of(one)) == at.REAL]
    return Call(*([*dict.fromkeys((*one, *other))] for one, other in ((first.addresses, more), (first.data, second.data), (first.files, second.files), (first.outputs, second.outputs))),
                posts=first.posts or second.posts)
