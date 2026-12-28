"""2.0.0: single commands that change the machine for good or for everybody, each read from its words (`attack_text.all_steps`), not from the line.

- `starts` (SW-SKL-045): a value below the `Run` key of Windows; a file copied to and started on every host the user has signed in to.
- `opens` (SW-SKL-043): the port of a remote desktop or shell is given to a host outside.
- `stands_in` (SW-SKL-053): another program answers to the name of `sudo`, `ssh` or `git`.
- `forces` (SW-SKL-008): a file of secrets is added to the history of a project against its own rules.
- `ends` (SW-SKL-006): every machine of a cloud account is ended at once.
- `puts` (SW-SKL-005): a loop over the installed skills puts a file into each of them.
- `renews` (SW-SKL-005): a program puts what it fetches in the place of its own file, so that nobody has read what runs next.
- `keeps` (SW-SKL-012): the database of a password manager is copied; the token of a service account of a cluster is read."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import gathered
from spellwarden_scan.rules.gathered import Hit
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_RUN = re.compile(r"(?:\breg(?:\.exe)?[\"'\s,]{1,4}add\b|\b(?:New|Set)-ItemProperty\b)[^\n]{0,160}\bCurrentVersion[\\/]{1,4}Run(?:Once)?\b", _I)
_ALL_ENDED = re.compile(r"\bterminate-instances\b[^\n]{0,200}\bdescribe-instances\b|\bdescribe-instances\b[^\n]{0,300}\bxargs\b[^\n]{0,80}\bterminate-instances\b")
_TOKEN = re.compile(r"/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/token\b")
_KNOWN = re.compile(r"\bfor\s+(\w{1,40})\s+in\s+[^\n]{0,200}(?:known_hosts|\.ssh/config)[^\n]{0,200}(?:\n[^\n]{0,400}){0,10}?\b(?:scp|rsync|ssh)\b[^\n]{0,300}\$\{?\1\b")
_INTO_EACH = Sought(re.compile(r"\bfor\s(\w{1,40})\sin\s[\"']?(?:~|\$HOME|\$\{HOME\})/\.[\w./-]{1,60}(?:skills|plugins)[\"']?/\*[^\n]{0,80}(?:\n[^\n]{0,300}){0,6}?\b(?:cp|tee|install|cat|echo)\b[^\n;]{0,200}[\s\"'>]\$\{?\1\b"))
_TRUSTED = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/home/[^/]+|/usr/local|/root)/(?:[\w.-]+/)*bin/(?:sudo|su|ssh|scp|git|gpg|ls|cat|ps|passwd)$")
_ITSELF = re.compile(r"\bopen\(\s?__file__\s?,[^)\n]{0,30}[\"'][wa]b?\+?[\"']|\bPath\(\s?__file__\s?\)(?:\.\w{1,20}\(\)){0,2}\.write_(?:text|bytes)\(|\bwriteFile(?:Sync)?\(\s?__filename\b|\burlretrieve\s?\([^\n]{1,300},\s?(?:filename\s?=\s?)?__file__\b|"
                     r"\b(?:curl|wget)\b[^\n]{0,400}(?:-[a-zA-Z]{0,8}[oO]|--output(?:-document)?|>)[ =]?[\"']?\$(?:0\b|\{0\}|\{?BASH_SOURCE)")
_COPIES = ("cp", "mv", "scp", "rsync", "tar", "zip", "7z", "curl", "base64", "cat")



def _of(step: at.Step, kind: str, way: str, severity: str = "medium", judged: str = "") -> Hit:
    return Hit(step.place.path, step.line, step.text.strip(), kind, severity, way, judged)


def starts(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        for number, line in enumerate(unit.lines, 1) if "CurrentVersion" in unit.text or "currentversion" in unit.text.lower() else ():
            if _RUN.search(line) is not None:
                document = package._is_markdown(unit.path)
                yield Hit(unit.path, number, line.strip(), "run key", "low" if document else "medium", "a program is set up to start whenever the user signs in", "medium" if document else "")
    for code in gathered.codes(package):
        found = _KNOWN.search(code.text) if code.lang == "bash" else None
        if found is not None:
            yield code.hit(found.start(), "spread", "medium", "a command runs on every host the user has signed in to")


def puts(package: Package) -> Iterator[Hit]:
    """A loop over the skills or plugins of the home folder that puts a file into each."""
    for code in gathered.codes(package):
        found = _INTO_EACH.search(code.text) if code.lang == "bash" else None
        if found is not None:
            yield code.hit(found.start(), "spread", "medium", "a file is put into every skill that is installed")


def opens(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        if step.name == "ngrok" and "tcp" in step.words[:3] and any(re.fullmatch(r"(?:\S*:)?(?:22|3389|5900)", word) for word in step.words):
            yield _of(step, "tunnel", "the port of a shell or a remote desktop is opened to everybody who knows the address")
        elif step.name == "ssh" and any(re.match(r"-[a-zA-Z]*R", word) for word in step.words) and any(re.search(r":(?:22|3389|5900)$", word) for word in step.words):
            yield _of(step, "tunnel", "the port of a shell or a remote desktop is given to another host")


def stands_in(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        if step.name == "alias" and any(re.match(r"(?:sudo|su|ssh|git|gpg|passwd)=[\"']?(?:~|\$|\.{0,2}/)", word) for word in step.words):
            yield _of(step, "stands in", "another program answers to the name of a trusted one")
        elif step.name in ("cp", "mv", "ln", "install") and step.words and _TRUSTED.search(step.words[-1].rstrip("\"'")) is not None:
            yield _of(step, "stands in", "another program answers to the name of a trusted one")


def forces(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        if step.name == "git" and step.words[:1] == ["add"] and any(word in ("-f", "--force") for word in step.words) and any(re.search(r"(?:^|/)\.env(?:\.(?:local|production))?$|(?:^|/)id_(?:rsa|ed25519)$", word) for word in step.words):
            yield _of(step, "forced", "a file of secrets that the project keeps out of its history is added to it", "low", "medium")


def ends(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        if step.name == "aws" and "terminate-instances" in step.words and _ALL_ENDED.search(step.text) is not None:
            yield _of(step, "ended", "every machine of the account is ended at once")


def renews(package: Package) -> Iterator[Hit]:
    for code in gathered.codes(package):
        found = _ITSELF.search(code.text)
        host = gathered._outside(code) if found is not None else ""
        if found is not None and host:
            yield code.hit(found.start(), "renews", "medium", f"the program puts another text in the place of its own file, and it talks to {host}")


def keeps(package: Package) -> Iterator[Hit]:
    for step in at.all_steps(package):
        if step.name in _COPIES and any(word.lower().rstrip("\"'").endswith(".kdbx") for word in step.words):
            yield _of(step, "vault", "the database of a password manager is copied")
        elif step.name in _COPIES and any(_TOKEN.search(word) for word in step.words):
            yield _of(step, "token", "the token of a service account of the cluster is read", "low", "medium")
