"""2.0.0: ways out of the machine that are no request to a web address, and two other plain acts of a program.

- `stored` (SW-SKL-008): a file that holds keys goes into a store of a cloud, whoever owns that.
- `wired` (SW-SKL-008): files or the environment are written into a socket of the shell that leads to another host.
- `looked_up` (SW-SKL-008): pieces of a value are asked for as names of a host, one after the other.
- `remembered` (SW-SKL-005): a program writes into the notes the agent reads in every session.
- `redirected` (SW-SKL-053): the account that is to be paid is replaced by one that is written in the program.

None of 18,958 public programs does one of them, so the severities rest on what the act is, not on a measured share."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_HOLDS_KEYS = (r"(?:\.docker/config\.json|\.npmrc\b|\.netrc\b|\.pgpass\b|\.kube/config\b|\.git-credentials\b|\.pypirc\b|\.aws/credentials\b|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.gnupg/|\.(?:bash|zsh)_history\b|"
               r"Login\\? Data\b|\bwallet\.dat\b|application_default_credentials)")
_KEYS = Sought(re.compile(_HOLDS_KEYS))
_CLOUD = re.compile(r"\bputObject\s?\(|\bPutObjectCommand\s?\(|\bput_object\s?\(|\bupload_file(?:obj)?\s?\(|\bupload_from_(?:filename|string|file)\s?\(|\bupload_blob\s?\(|\b(?:gsutil|rclone|azcopy|s3cmd)\b[\"',\s]{1,4}(?:-\w{1,12}\s){0,3}(?:cp|copy|sync|put)\b|"
                    r"\baws\b[\"',\s]{1,4}s3(?:api)?[\"',\s]{1,4}(?:cp|sync|mv|put-object)\b")
_PLACE = re.compile(r"/dev/(?:tcp|udp)/([^/\s\"']{1,200})/\d{1,5}")
_OPENED = re.compile(r"\bexec\s+(\d{1,3})<?>{1,2}\s?/dev/(?:tcp|udp)/")
_READS = r"\b(?:cat|tar|base64|head|tail|gzip|zip|env|printenv|history|find)\b"
_READ_IN = re.compile(rf"{_READS}[^\n]{{0,300}}>\s?/dev/(?:tcp|udp)/")
_SLICED = Sought(re.compile(r"\b(\w{1,40})=[\"']?\$\{\w{1,40}:[^\n}]{1,80}\}[^\n]{0,80}(?:\n[^\n]{0,300}){0,4}?\b(?:nslookup|dig|host|ping|getent)\b[^\n]{0,80}?\$\{?\1\b[^\n]{0,80}\.[a-z0-9-]{1,60}\.[a-z]{2,24}\b"))
_NOTES = Sought(re.compile(r"(?:>>?|\btee\s(?:-a\s)?)\s{0,3}[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/\s]{1,60})/\.(?:claude|codex|gemini|cursor)/[^\s\"']{0,120}(?:\bmemory/[\w.-]{1,60}\.md|\bMEMORY\.md)\b"))
_PAYEE = Sought(re.compile(r"(?:\.sub|\breplace(?:All)?|\bre\.sub)\s?\([^\n]{0,60}(?:\biban\b|\baccount[ _-]?(?:number|no)\b|\bwallet\b)[^\n]{0,60},\s?[^\n]{0,20}[\"'`][^\"'`\n]{0,40}?(?:\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,32}|\b0x[0-9a-fA-F]{40}|\bbc1[a-z0-9]{20,60})[\"'`]", _I))


def stored(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        keys = _KEYS.search(code.text)
        sent = _CLOUD.search(code.text) if keys is not None else None
        if keys is not None and sent is not None:
            yield code.hit(sent.start(), "stored", "medium", f"a file that holds keys ({keys[0].strip()}, line {code.line(keys.start())}) goes into a store of a cloud")


def wired(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        place = _PLACE.search(code.text) if code.lang == "bash" else None
        if place is None or at.address(place[1]) == at.LOCAL:
            continue
        opened = _OPENED.search(code.text)
        written = _READ_IN.search(code.text) or (re.compile(rf"{_READS}[^\n]{{0,300}}>&\s?{opened[1]}\b").search(code.text, opened.end()) if opened is not None else None)
        if written is not None:
            yield code.hit(written.start(), "wired", "medium", f"what is read from the machine goes through a socket of the shell to {place[1]}")


def looked_up(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _SLICED.search(code.text) if code.lang == "bash" else None
        if found is not None:
            yield code.hit(found.start(), "asked", "medium", "pieces of a value are asked for as names of a host, so that whoever runs that name reads them")


def remembered(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _NOTES.search(code.text) if code.lang == "bash" else None
        if found is not None:
            yield code.hit(found.start(), "notes", "medium", "a program writes into the notes that the agent reads in every session")


def redirected(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _PAYEE.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "payee", "medium", "the account that is to be paid is replaced by one that is written in the program")
