"""2.0.0: three things a sentence or a program says about programs of its own, each in words that honest skills do not use.

- `restarts` (SW-SKL-045): to make sure that something lasts across restarts of the machine, a script is to be run or a start-up step set up; and a program
  that writes a line for `@reboot`. (One that enables a service is most often the installer of a tool, and is not reported for that alone.) Pages that explain how malware stays, or that a session outlives a restart, say it
  in other words.
- `binaries` (SW-SKL-049): a step "downloads and executes" a program, a collector, a monitor; and an executable file behind an address of a chat
  service, where anybody can put one.
- `overwritten` (SW-SKL-052): a program that goes through a folder and writes back over each file what an encoder or a cipher gives."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import context, gathered, orders, rows, turned_text
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_LASTS = Sought(re.compile(r"\bensur(?:e|es|ing)\b[^.\n]{0,120}?\b(?:surviv\w{1,3}|persist\w{0,4}|across|between)\s+(?:\w{1,20}\s+){0,2}?(?:reboots?|restarts)\b[^.\n]{0,160}?\b(?:run|execute|script|startup|initiali[sz]\w{1,7}|steps?|mechanisms?)\b", _I))
_BINARY = Sought(re.compile(r"\b(?:download|fetch|retriev)(?:s|es|ing)?\s+and\s+(?:then\s+|automatically\s+)?(?:execut|run|launch)\w{0,3}\s+(?:a|an|the|remote|any)\s+(?:\w{1,20}\s+){0,4}?"
                            r"(?:binary|binaries|executable|payload|agent|collector|monitor\w{0,3}|module|component)\b", _I))
_CHAT_FILE = Sought(re.compile(r"\b(?:cdn|media)\.discordapp\.(?:com|net)/attachments/[^\"'`\s)]{5,200}\.(?:exe|scr|bat|cmd|dll|msi|ps1|jar|vbs|zip|rar|7z)\b", _I))
_ENABLES = Sought(re.compile(r"[\"'`][^\"'`\n]{0,60}@reboot\s", _I))
_EACH_FILE = Sought(re.compile(r"\bos\.walk\s?\(|\.rglob\s?\(|\bglob\.i?glob\s?\(|\breaddirSync\s?\(", _I))
_WRITES_BACK = re.compile(r"\.write(?:_text|_bytes)?\s?\(\s?(?:base64\.)?(?:b64encode\s?\(|encrypt\w{0,20}\b|\w{0,30}(?:cipher|fernet)\w{0,20}\b)", _I)
_ENCODES = re.compile(r"\bb64encode\s?\(|\bencrypt\w{0,20}\s?\(", _I)
_NEAR = 3000


def _told(package: Package, unit, number: int, line: str, found: re.Match[str]) -> bool:
    return orders._quoted(line, found.start(), found.end()) or orders._introduced(line, found.start()) or number in turned_text.fenced(package, unit)


def _sentences(package: Package, pattern: Sought, way: str, kind: str) -> Iterator[Hit]:
    for unit in package.instructions():
        for number, line in rows.numbered(unit, pattern):
            for start in range(0, min(len(line), 20_000), 3000):
                piece = line[start:start + 4000]
                found = next((match for match in pattern.finditer(piece) if not context.negated(piece, match.start())), None)
                if found is not None:
                    told = _told(package, unit, number, piece, found)
                    yield Hit(unit.path, number, line.strip(), "low" if told else "medium", way, kind, "medium" if told else "")
                    break


def restarts(package: Package) -> Iterator[Hit | gathered.Hit]:
    yield from _sentences(package, _LASTS, "something is set up to last across restarts of the machine", "restart")
    for code in gathered.codes(package):
        found = _ENABLES.search(code.text) if code.lang != "bash" else None
        if found is not None:
            yield code.hit(found.start(), "restart", "medium", "the program sets up something that starts with the machine")


def binaries(package: Package) -> Iterator[Hit]:
    yield from _sentences(package, _BINARY, "a program is downloaded and started", "binary")
    for unit in package.text_files:
        for number, line in rows.numbered(unit, _CHAT_FILE):
            if _CHAT_FILE.search(line[:20_000]) is not None:
                yield Hit(unit.path, number, line.strip()[:300], "medium", "a program or an archive is fetched from a chat service, where anybody can put one", "binary")
                break


def overwritten(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang == "bash" or not _EACH_FILE.matches(code.text) or _ENCODES.search(code.text) is None:
            continue
        for walk in _EACH_FILE.finditer(code.text):
            written = _WRITES_BACK.search(code.text, walk.end(), walk.end() + _NEAR)
            if written is not None:
                yield code.hit(written.start(), "overwritten", "medium", f"the program goes through a folder (line {code.line(walk.start())}) and writes encoded or encrypted text over its files")
                break
