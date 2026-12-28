"""2.0.0, for SW-SKL-012: a program that opens a private key of SSH or the credentials of a cloud. The programs that such a file belongs to (`ssh`, `aws`,
the libraries of a cloud) read it themselves, and a skill asks them. Of 196,071 public programs some thirty read one, most of them samples of attacks.

The path stands in the call that reads it, or has a name that such a call takes, also through one loop or one list. A path that is only looked for
(`exists`) or handed to `ssh -i` is none."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import flow, gathered
from spellwarden_scan.rules.may_match import Sought

_JOIN = r"[\"'`)]{0,3}\s?[/\\,]{1,2}\s?[\"'`(]{0,3}"
_OPENS_ALL = rf"(?:\.ssh{_JOIN}id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b|\.aws{_JOIN}credentials\b|\.git-credentials\b|\.config{_JOIN}gcloud{_JOIN}(?:credentials\.db|access_tokens\.db)|\.azure{_JOIN}accessTokens\.json|User Data{_JOIN}(?:Default|Profile \d){_JOIN}Login Data\b|google-chrome{_JOIN}Default{_JOIN}Login Data\b)"
_KEY_PLACE = Sought(re.compile(_OPENS_ALL, re.IGNORECASE))
_READ_CALL = r"(?:(?<![\w.])(?:open|Path)|\bio\.open|\baiofiles\.open|\breadFile(?:Sync)?|\bcopyFile(?:Sync)?|\bcpSync|\bcreateReadStream|\bBun\.file|\bDeno\.readTextFile(?:Sync)?|\b\w{0,30}(?:read|load|slurp|hash|digest|encrypt|upload|content)\w{0,30})\s?\("
_READ_OF = r"\)?\.(?:read_text|read_bytes|open)\s?\("
_GIVEN_NAME = re.compile(r"^[ \t]*(?:(?:const|let|var|export|static|final)\s+){0,2}(?:self\.|this\.)?(\w{1,60})\s?(?::[^=\n]{1,60})?=(?!=)|[\"'](\w{1,60})[\"']\s?:\s?[^\n]{0,20}$")
_REACHES = 400  # characters of a statement before and behind the path
_NAMES = 40  # names that the paths of one program are followed through


def hits(package: Package) -> Iterator[gathered.Hit]:
    """The first read of a program that no critical send of SW-SKL-008 takes in: what is read there and sent is one finding, the send."""
    sent: set[tuple[str, int]] | None = None
    for code in gathered.codes(package):
        if code.lang == "bash" or not _KEY_PLACE.matches(code.text):
            continue
        seen = set[str]()
        for found in _KEY_PLACE.finditer(code.text):
            if _is_read(code.text, found.start(), found.end(), seen):
                if sent is None:
                    sent = {(hit.path, line) for hit in flow.leaving(package) if hit.severity == "critical" for line in (hit.source, hit.line)}
                if (code.path, code.line(found.start())) in sent:
                    continue
                yield code.hit(found.start(), "taken", "medium", "the program reads a private key, the credentials of a cloud or the passwords a browser keeps")
                break


def _is_read(text: str, start: int, end: int, seen: set[str]) -> bool:
    """`seen`: the names already followed in this program. Where there are more than anybody needs, what was not followed is not called harmless."""
    row = text.rfind("\n", 0, start) + 1
    stop = text.find("\n", end)
    line = text[max(row, start - _REACHES):min(stop if stop >= 0 else len(text), end + _REACHES)]
    at = start - max(row, start - _REACHES)
    if re.search(_READ_CALL + r"[^\n;]{0,200}$", line[:at], re.IGNORECASE) and re.search(r"\bPath\s?\([^\n;]{0,200}$", line[:at]) is None or re.match(r"[\"'`)]{0,4}" + _READ_OF, line[at + end - start:]):
        return True
    named = _GIVEN_NAME.search(line[:at])
    if named is None:
        named = _GIVEN_NAME.match(_opening(text, row))
    names = [named[1] or named[2]] if named is not None else []
    while names:
        name = names.pop()
        if name in seen:
            continue
        if len(seen) >= _NAMES:
            return True
        seen.add(name)
        quoted = re.escape(name)
        if re.search(rf"(?:{_READ_CALL}[^\n;()]{{0,80}}(?:\bexpanduser\s?\()?(?<![\w\"']){quoted}\b(?!\s?=)|\b{quoted}{_READ_OF})", text, re.IGNORECASE):
            return True
        names += [each[1] for each in re.finditer(rf"\bfor\s+(?:const\s+|let\s+)?\(?(\w{{1,60}})\s+(?:in|of)\s[^\n]{{0,120}}\b{quoted}\b", text)]
        names += [each[1] for each in re.finditer(rf"^[ \t]*(?:const\s+|let\s+|var\s+)?(\w{{1,60}})\s?=(?!=)[^\n]{{0,80}}(?<![\w\"'])(?:\w{{1,40}}\.)?{quoted}\b", text, re.MULTILINE)]
    return False


def _opening(text: str, row: int) -> str:
    """The row that opened the bracket in which the path stands alone on its row, or nothing."""
    before = text[max(0, row - 2000):row]
    depth = 0
    for place in range(len(before) - 1, -1, -1):
        if before[place] in ")]}":
            depth += 1
        elif before[place] in "([{":
            if not depth:
                return before[before.rfind("\n", 0, place) + 1:place]
            depth -= 1
    return ""
