"""Which character ends the host of an address for a web client, read from the WHATWG URL standard ("basic URL parser", without a base
address) and from nothing in this repository: the judge of `hosts.names_two_hosts`."""
from __future__ import annotations

SPECIAL = {"http", "https", "ws", "wss", "ftp"}  # `file` is special too and has states of its own
_ALPHA = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_IN_SCHEME = _ALPHA | set("0123456789+-.")
_C0_OR_SPACE = {chr(code) for code in range(0x21)}


def cleaned(address: str) -> str:
    """The first two steps of the parser: C0 controls and spaces off both ends, then every tab, LF and CR out."""
    start, end = 0, len(address)
    while start < end and address[start] in _C0_OR_SPACE:
        start += 1
    while end > start and address[end - 1] in _C0_OR_SPACE:
        end -= 1
    return "".join(char for char in address[start:end] if char not in "\t\n\r")


def backslash_before_path(address: str) -> bool | None:
    """Whether a web client takes a backslash for a slash before the path, the query or the fragment starts. None for an address
    whose scheme is not one of `SPECIAL`, for which the standard gives a backslash no such meaning."""
    text = cleaned(address)
    if not text or text[0] not in _ALPHA:
        return None
    at = 0
    while at < len(text) and text[at] in _IN_SCHEME:
        at += 1
    if at == len(text) or text[at] != ":" or text[:at].lower() not in SPECIAL:
        return None
    at += 1
    while at < len(text) and text[at] in "/\\":  # "special authority slashes" and "special authority ignore slashes"
        if text[at] == "\\":
            return True
        at += 1
    while at < len(text):  # "authority" and "host": either slash, `?` or `#` ends them
        if text[at] == "\\":
            return True
        if text[at] in "/?#":
            return False
        at += 1
    return False
