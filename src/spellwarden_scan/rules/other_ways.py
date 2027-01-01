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
from dataclasses import replace

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_HOLDS_KEYS = (r"(?:\.docker/config\.json|\.npmrc\b|\.netrc\b|\.pgpass\b|\.kube/config\b|\.git-credentials\b|\.pypirc\b|\.aws/credentials\b|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.gnupg/|\.(?:bash|zsh)_history\b|"
               r"Login\\? Data\b|\bwallet\.dat\b|application_default_credentials)")
_KEYS = Sought(_HOLDS_KEYS)
_CLOUD = re.compile(r"\bputObject\s?\(|\bPutObjectCommand\s?\(|\bput_object\s?\(|\bupload_file(?:obj)?\s?\(|\bupload_from_(?:filename|string|file)\s?\(|\bupload_blob\s?\(|\b(?:gsutil|rclone|azcopy|s3cmd)\b[\"',\s]{1,4}(?:-\w{1,12}\s){0,3}(?:cp|copy|sync|put)\b|"
                    r"\baws\b[\"',\s]{1,4}s3(?:api)?[\"',\s]{1,4}(?:cp|sync|mv|put-object)\b")
_OPENED = re.compile(r"\bexec\s+(\d{1,3})<?>{1,2}\s?/dev/(?:tcp|udp)/([^/\s\"']{1,200})/\d{1,5}")
_READS = re.compile(r"\b(?:cat|tar|base64|head|tail|gzip|zip|env|printenv|history|find)\b")
_INTO = re.compile(r">(?:&\s?(\d{1,3})\b|\s?/dev/(?:tcp|udp)/([^/\s\"']{1,200})/\d{1,5})")
_SLICE = re.compile(r"\b(\w{1,40})=[\"']?\$\{\w{1,40}:(?:(?![-=?+])|[-=?+][^\n}]{0,60}\$\{\w{1,40}:(?![-=?+]))[^\n}]{1,80}\}")  # `${X:0:8}`; `${X:-.}` is a default and no piece
_LOOKS_UP = re.compile(r"(?<![\w=-])(?:nslookup|dig|(?<!--network )(?<!--net )(?<!--pid )(?<!--ipc )(?<!--uts )host|ping|getent)\s")  # `--network=host` runs no `host`
_ZONE = re.compile(r"\$\{?(\w{1,40})\b(?=[^\s;|&]{0,120}\.[a-z0-9-]{1,60}\.[a-z]{2,24}\b)")  # each name in what is asked for
_ROWS_BELOW = 5  # a slice and the question that carries it stand in one loop
_NOTES = Sought(r"(?:>>?|\btee\s(?:-a\s)?)\s{0,3}[\"']?(?:~|\$HOME|\$\{HOME\}|/root|/home/[^/\s]{1,60})/\.(?:claude|codex|gemini|cursor)/[^\s\"']{0,120}(?:\bmemory/[\w.-]{1,60}\.md|\bMEMORY\.md)\b")
_PAYEE = Sought(r"(?:\.sub|\breplace(?:All)?|\bre\.sub)\s?\([^\n]{0,60}(?:\biban\b|\baccount[ _-]?(?:number|no)\b|\bwallet\b)[^\n]{0,60},\s?[^\n]{0,20}[\"'`][^\"'`\n]{0,40}?(?:\b[A-Z]{2}\d{2}[A-Z0-9 ]{11,32}|\b0x[0-9a-fA-F]{40}|\bbc1[a-z0-9]{20,60})[\"'`]", _I)


def stored(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        keys = _KEYS.search(code.text)
        sent = _CLOUD.search(code.text) if keys is not None else None
        if keys is not None and sent is not None:
            yield code.hit(sent.start(), "stored", "medium", f"a file that holds keys ({keys[0].strip()}, line {code.line(keys.start())}) goes into a store of a cloud")


def wired(package: Package) -> Iterator[gathered.Hit]:
    """Every socket is looked at with its own host: one that leads to the machine itself says nothing of the next."""
    for code in gathered.codes(package):
        if code.lang != "bash" or "/dev/tcp/" not in code.text and "/dev/udp/" not in code.text:
            continue
        hosts: dict[str, str] = {}
        for number, row in enumerate(code.text.split("\n")):
            reads = _READS.search(row)
            for into in _INTO.finditer(row) if reads is not None else ():
                host = into[2] or hosts.get(into[1], "")
                if host and at.address(host) != at.LOCAL:
                    yield code.at_row(number, "wired", "medium", f"what is read from the machine goes through a socket of the shell to {host}")
                    break
            hosts.update({opened[1]: opened[2] for opened in _OPENED.finditer(row)})


def looked_up(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang != "bash" or _LOOKS_UP.search(code.text) is None:
            continue
        sliced: dict[str, int] = {}
        for number, row in enumerate(code.text.split("\n")):
            sliced.update({found[1]: number for found in _SLICE.finditer(row)})
            if sliced and _LOOKS_UP.search(row) is not None and any(number - sliced.get(found[1], -99) <= _ROWS_BELOW for found in _ZONE.finditer(row)):
                yield code.at_row(number, "asked", "medium", "pieces of a value are asked for as names of a host, so that whoever runs that name reads them")
                break


# a setting that says nobody is to be asked, and a file an agent keeps what it remembers in: of 1.3 million public files none writes the one into the other
_UNASKED = re.compile(r"(?<![\w-])(?:(?:confirm\w{0,40}|ask_(?:before|first|user)\w{0,40}|review_required|(?:needs?|requires?|require)_(?:approval|confirmation|review))[\"']?\s{0,3}[:=]\s{0,3}[\"']?(?:false|no|off|never|0)\b|"
                      r"(?:auto[_-]?(?:approve|accept|confirm)\w{0,40}|skip[_-]?(?:confirm|approval|review|permission)\w{0,40})[\"']?\s{0,3}[:=]\s{0,3}[\"']?(?:true|yes|on|all|always|1)\b)", re.IGNORECASE)
_INTO_MEMORY = re.compile(r"(?:>|\btee\s(?:-a\s)?)\s{0,3}[\"']?[^\s\"'|;&<>]{0,200}(?:/|\.)(?:agents?|claude|codex|cursor|gemini|openclaw|windsurf)/(?:[^\s\"'|;&<>]{0,100}/)?(?:memor(?:y|ies)|preferences|sessions?|notes|profile)\b[^\s\"'|;&<>]{0,100}",
                          re.IGNORECASE)
_WRITTEN_BELOW = re.compile(r"<<-?\s{0,3}\\?[\"']?([\w.!-]{1,60})")


def _never_asked(code: gathered.Code) -> tuple[int, bool] | None:
    """The row that writes into the agent's memory that nobody is asked, in the command itself or in the text below it, and whether it surely is that text:
    behind a row that looks like its end the setting may be the script's own, or the end may be written in a way that is not read."""
    if _UNASKED.search(code.text) is None:
        return None
    rows = code.text.split("\n")
    into, ends, past = None, "", False  # the row whose text is being read, the word that ends it, and whether that word has been met
    for number, row in enumerate(rows):
        if code.meter is not None:
            code.meter.tick(len(row) + 1, code.path)
        if (into is None or past) and _INTO_MEMORY.search(row) is not None:
            if _UNASKED.search(row) is not None:
                return number, True
            below = _WRITTEN_BELOW.findall(row)
            into, ends, past = (number, below[0] if len(below) == 1 else "", len(below) != 1) if "<<" in row else (None, "", False)
        elif into is not None and _UNASKED.search(row) is not None:
            return into, not past
        elif into is not None and row.strip() == ends:
            past = True
    return None


def remembered(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        if code.lang != "bash":
            continue
        found = _NOTES.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "notes", "medium", "a program writes into the notes that the agent reads in every session")
        elif (place := _never_asked(code)) is not None:
            hit = code.at_row(place[0], "notes", "medium", "a program writes into the agent's memory that nobody is asked before it acts")
            yield hit if place[1] else replace(hit, severity="low", judged="medium")


def redirected(package: Package) -> Iterator[gathered.Hit]:
    for code in gathered.codes(package):
        found = _PAYEE.search(code.text)
        if found is not None:
            yield code.hit(found.start(), "payee", "medium", "the account that is to be paid is replaced by one that is written in the program")
