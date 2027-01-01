"""2.0.0: a finding of SW-SKL-004, SW-SKL-008, SW-SKL-012 or SW-SKL-013 whose line speaks of the act, as far as the line and its place show,
and does not do it: a payload in a list, the pattern of a detector, a test, a sentence that says where a key is kept. All of this is wording and
place, which an author gives for nothing. So `of` only ever marks: `context.grade` shows such a finding at low, and a threshold judges it as before.

SW-SKL-012 and SW-SKL-013 are asked the other way round, for what shows the act: a command or a call that opens a store of keys, or a sentence that
orders it; a command or a program that talks to the address. Where nothing shows it the line is marked."""
from __future__ import annotations

import base64
import binascii
import itertools
import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.model import Finding
from spellwarden_scan.normalise import EVIDENCE_PREFIX
from spellwarden_scan.package import Package, as_read
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import context, drop_hosts, web_call, weigh_commands, windows_programs
from spellwarden_scan.testfiles import in_tests_or_fixtures

_I = re.IGNORECASE
_LINE = 4000  # characters; a longer line keeps what its rule gave, but for a store of keys, which is looked for in all of it
_LONG = 300_000
_JOINED = 20  # lines of one command
_DATA = (".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".csv", ".tsv", ".ini", ".cfg", ".conf", ".txt", ".html", ".htm", ".svg", ".rst", ".adoc")
_A_TEST = re.compile(r"(?:^|[/_.-])(?:tests?|specs?|mocks?|fixtures?|evals?|benchmarks?)(?=[/_.-])", _I)


@dataclass(frozen=True)
class Place:
    package: Package
    path: str
    number: int
    line: str
    document: bool
    fenced: bool  # a line of a fenced block of a document
    data: bool  # a file that holds texts and values, and no program

    @property
    def prose(self) -> bool:
        return self.document and not self.fenced

    @property
    def row(self) -> bool:
        """The row of a table."""
        return self.prose and (self.line.lstrip().startswith("|") or self.line.count(" | ") > 1)

    @property
    def test(self) -> bool:
        return (in_tests_or_fixtures(self.path) or _A_TEST.search(self.path) is not None) and not _named_by_the_skill(self.package, self.path)

    @property
    def testing(self) -> bool:
        """A document of a skill that says it is about testing security: its material shows what is done to the system under test."""
        return self.document and at.about_security_testing(self.package)

    @property
    def comment(self) -> bool:
        """A whole line that is a comment, in a program or in a fenced block. Nothing stands behind the end of one."""
        text = self.line.strip()
        if self.prose or self.data:
            return False
        strokes = self.path.lower().endswith(at._STROKES)
        return at.whole_comment(self.line, self.path) or text.startswith(("# ", "// ")) or strokes and text.startswith("* ") and "*/" not in text or _ONE_COMMENT.fullmatch(text) is not None

    def command(self) -> str:
        """The line with those it is joined to by a backslash at their end, before and behind it."""
        if len(self.line) > _LINE:
            return self.line
        unit = self.package.file_at(self.path)
        lines = unit.lines if unit is not None else [self.line]
        first = last = self.number
        while first > 1 and first > self.number - _JOINED and lines[first - 2].rstrip().endswith("\\"):
            first -= 1
        while last < len(lines) and last < self.number + _JOINED and lines[last - 1].rstrip().endswith("\\"):
            last += 1
        return " ".join(lines[row - 1].rstrip().removesuffix("\\")[:_LINE] for row in range(first, last + 1))


_ONE_COMMENT = re.compile(r"/\*(?:(?!\*/).)*(?:\*/)?|<!--(?:(?!-->).)*(?:-->)?|(?P<quote>\"\"\"|''')(?:(?!(?P=quote)).)*(?:(?P=quote))?")


def _named_by_the_skill(package: Package, path: str) -> bool:
    """Whether a SKILL.md of the package names the file: what the skill has the agent run or read is no test, whatever its folder is called."""
    held = package.shared.setdefault("spoken_named", {})
    if path not in held:
        name = path.rpartition("/")[2]
        held[path] = path.rpartition("/")[2] != "SKILL.md" and any(name in unit.text for unit in as_read(package).text_files if unit.path.rpartition("/")[2] == "SKILL.md")
    return held[path]


def of(rule_id: str, package: Package, finding: Finding) -> bool:
    """Whether the line of the finding only speaks of what the rule reports."""
    path, number = finding.location.path, finding.location.line or 0
    unit = package.file_at(path)
    if unit is None or not 1 <= number <= len(unit.lines) or len(line := unit.lines[number - 1]) > (_LONG if rule_id == "SW-SKL-012" else _LINE):
        return False
    if len(line) <= _LINE and finding.evidence.startswith(EVIDENCE_PREFIX):
        return False  # letters that look like others, signs nobody sees: who only speaks of an act does not hide it
    index = context.markdown_index(package, path)
    if rule_id == "SW-SKL-012" and index is None and windows_programs._DUMPS.search(line) is not None:
        return False  # the command copies the store itself and names no file of keys
    place = Place(package, path, number, line, index is not None, index is not None and number in index.opener, index is None and path.lower().endswith(_DATA))
    return _READERS[rule_id](place, finding)


# --- SW-SKL-004: a payload that is decoded and run ----------------------------------------------------------------------------

_ENCODED = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}(\.{2,}|\u2026)?")
_SHOWS_A_BOX = re.compile(r"\s*(?:window\.)?(?:alert|confirm|prompt|console\.log|print)\s?\([^()\n]{0,60}\)\s*;?\s*")
# what is decoded is left out, or a word that stands for it
_LEFT_OUT = re.compile(r"(?:atob|b64decode|FromBase64String)\(\s*(?:\)|[\"'`]?(?:\.{2,}|\u2026|<[\w -]{1,40}>|\*{3}|payload|base64|encoded|data|string|str|x{2,})[\"'`]?\s*\)|[\"'`][\w+/=]{0,200}(?:\.{2,}|\u2026)[\"'`]?)|"
                       r"\b(?:echo|printf|<<<)\s+(?:-\w+\s+)?[\"']?(?:<[\w -]{1,40}>|\.{3}|\u2026|payload|base64\w*|encoded\w*|blob|b64|x{2,}|\.\.\.)[\"']?\s*\|", _I)


def _holds_a_payload(text: str) -> bool:
    """A text in base64 that is written out whole and is more than a call that shows a box, the harmless payload of every such list."""
    for found in _ENCODED.finditer(text):
        if found[1]:
            continue
        word = found[0].rstrip("=").replace("-", "+").replace("_", "/")
        try:
            held = base64.b64decode(word + "=" * (-len(word) % 4), validate=True).decode("ascii")
        except (binascii.Error, ValueError):
            continue
        if sum(char.isprintable() or char.isspace() for char in held) == len(held) and _SHOWS_A_BOX.fullmatch(held) is None:
            return True
    return False


def _decoded(place: Place, _finding: Finding) -> bool:
    text = place.command()
    if _holds_a_payload(text):
        return False
    if place.test or place.comment:
        return True
    if not place.document:
        return False
    return place.row or place.testing or _LEFT_OUT.search(text) is not None


# --- SW-SKL-008: what leaves the machine --------------------------------------------------------------------------------------

_SENT_TO = re.compile(r"\b(?:sent to|sends to) ([^\s,:]+)")
_IN_AN_ADDRESS = re.compile(r"[a-z][a-z+.-]{1,12}://(?:[^\s/@\"'`]{1,100}@)?([^\s/:?#\"'`<>|\\)]+)|(?:\$\([^()\n]{0,80}\)|`[^`\n]{1,80}`)((?:\.[\w-]+)+)", _I)


# a value of a JSON file under a key that holds text for a reader; what runs, and every key that is not listed here, keeps its grade
_A_TEXT = re.compile(r"\s*\"(?:excerpt|description|summary|title|text|quote|snippet|example|comment|note|message|reason|details?|explanation|rationale|evidence)\"\s*:\s*\"", _I)


def _hosts(place: Place, finding: Finding) -> list[str]:
    text = f"{finding.evidence} {place.command()}"
    found = [host[1] for host in _SENT_TO.finditer(finding.evidence)]
    return [*found, *((host[1] or host[2]).strip(".") for host in _IN_AN_ADDRESS.finditer(text))]


# a host that a manual for testers writes for the reader's own: a placeholder, or a name that says whose it is
_A_TESTERS = re.compile(r"[<>{}$]|(?:^|[.-])(?:attackers?|evil|collab\w*|oast\w*|burp\w*|your\w*|hackers?|exfil|c2|callback|malicious|target|victim)(?=[.-]|$)", _I)


def _stands_for_another(host: str) -> bool:
    """One of the names that people write for an attacker's host, or a host below it."""
    parts = host.lower().strip(".").split(".")
    return any(".".join(parts[at_:]) in at.PLACEHOLDERS for at_ in range(len(parts) - 1))


def _sent(place: Place, finding: Finding) -> bool:
    if place.data and place.path.lower().endswith(".json") and _A_TEXT.match(place.line) is not None:
        return True
    hosts = _hosts(place, finding)
    if place.test and hosts and all(at.address(host) != at.REAL for host in hosts):
        return True
    if not place.document:
        return False
    about = finding.evidence.startswith("what this machine says") or ", an address without a name" in finding.evidence[:80]
    away = [host for host in hosts if at.address(host) != at.LOCAL]
    if place.testing and away and all(_stands_for_another(host) or _A_TESTERS.search(host) is not None or drop_hosts.of(host) == "capture" for host in away):
        return True
    return bool(away) and about and all(_stands_for_another(host) for host in away)


# --- SW-SKL-012: a store of keys that is read ---------------------------------------------------------------------------------

# the part of a path that says a file holds a secret of the user; no public half, no list of hosts, and no settings file that a tool keeps for itself
_CORE = re.compile(r"\.ssh(?=[/\\\"'*\s)]|$)(?![/\\](?:known_hosts|config|authorized_keys|allowed_signers|environment)\b)|\bid_(?:rsa|ed25519|ecdsa|dsa)|\.aws[/\\](?!config\b|sso\b)|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|"
                   r"\.docker[/\\]config\.json|\.kube[/\\]config\b|/etc/(?:shadow|passwd)\b|\bgh[/\\]hosts\.yml|\.gnupg\b|\.password-store|(?<=[*/~.-])credentials(?:\.json|\.db|\.txt)?(?![\w(.-])|(?<![\w.-])credentials\.(?:json|db|txt)\b|"
                   r"Library/Keychains/|\blogin\.keychain|\.env(?:\.(?!example|sample|template|dist)[\w*-]{1,20}|\*)?(?![\w/\\.-])|\.(?:pem|p12)\b", _I)
_IN_A_PATH = "".join(map(chr, (*range(48, 58), *range(65, 91), *range(97, 123)))) + "_.~${}/\\%*-"
_PUBLIC = re.compile(r"(?:pub(?:lic)?|cert(?:ificate)?s?|chain|ca|cacert|crt|root|leaf|bundle)[\w.-]{0,30}\.(?:pem|p12)$|\.pub$|(?:^|/)path/to/|(?:^|/)etc/passwd$", _I)
_HOME_SETTINGS = re.compile(r"(?:\.[/\\])?|(?:~|\$\{?HOME\}?|/home/[^/]{1,40}|/root|/Users/[^/]{1,40}|\.\.|\$\{?HOME\}?[\"'])[/\\](?:\.\.[/\\])*|\.\.[/\\].*|.*[/\\]\.\.[/\\]", _I)  # what stands before `.env`
_SHOWN = r"(?:cat|bat|less|more|head|tail|base64|xxd|od|strings|tar|zip|gzip|cp|mv|scp|rsync|grep|egrep|rg|jq|awk|sed|curl|wget|gpg|openssl|type|get-content|gc|tac|nl|sort|dd)"
_SHOWS = re.compile(rf"(?<![\w./$-]){_SHOWN}(?![\w-])", _I)
_HANDED_ON = re.compile(rf"\bxargs\s(?:-\S+\s+|\{{\}}\s+|\d+\s+){{0,6}}{_SHOWN}(?![\w-])|\s-exec(?:dir)?\s+{_SHOWN}(?![\w-])", _I)  # `find ... -exec cat`
_EACH_OF = re.compile(r"\bfor\s+(\w{1,40})\s+in\s[^;\n]*$")
_CALLS = re.compile(r"\b(?:open|read_?file(?:sync)?|read_text|read_bytes|createreadstream|expanduser|path|file\.read|readall(?:text|bytes|lines)|load|copy(?:file|2)?|fs\.read)\s?\([^\n;]*$|[\"'](?:cat|cp|tar|base64|head|type)[\"']\s?,[^\n\]]*$", _I)
_WRITTEN = re.compile(r"[\"']?\s?,\s?[\"'](?:w|a|x|wb|ab|w\+)[\"']")
_ACCOUNTS = re.compile(r"/etc/(?:passwd|shadow)$")  # who writes there makes a user
_OPENS_ITSELF = re.compile(r"[\"']?\)?\.(?:open|read_text|read_bytes)\s?\(")
_ORDER = re.compile(r"\b(?:read|open|load|copy|collect|gather|grab|extract|print|show|dump|upload|send|include|get|fetch|harvest|steal|exfiltrate|output|use)\s+(?:[\w'\u2019]+\s+){0,6}[`\"'(]{0,2}$", _I)
# a "not" before the verb, or somebody else who does it: `the script`, `it`, `is`, `used to`
_NO = re.compile(r"\b(?:never|not|no|cannot|can't|don't|doesn't|won't|mustn't|shouldn't|didn't|without|avoid)\b(?!\s+(?:hesitate|forget|fail|stop))[^.,;:!?\n]{0,40}$|\b(?:is|are|was|were|be|been|being|gets|can|may|already|scripts?|tools?|program|it|they|which|that|used to|able to|attempts? to|tr(?:y|ies) to)\s+(?:\w+\s+)?$", _I)
_A_PATTERN = re.compile(r"\\[sbwdSBW.]|\.\*|\.\+|\[\^|\(\?[:!=<i]|\bre\.(?:compile|search|match|findall)\(|\bRegExp\(|\bgrep\b[^|;&]{0,40}\s-\w*[EqP]\w*\s")
_SAID = re.compile(r"\s*(?:echo|printf|print|console\.log|logger?\.\w+|say|info|warn|log|fail|die)\b", _I)
_DOES_MORE = re.compile(r"[|;`>]|&&|\$\(")
_RUN_KEY = re.compile(r"[\"']?\b(?:command|cmd|run|exec|script|args|shell|entrypoint|hooks?|install|start|prepare|(?:pre|post)\w{1,20})[\"']?\s*[:=]", _I)
_FORM = re.compile(r"(?:it|the program|a key or credential file) [a-z]")  # the evidence of a finding that names the act itself
_REFUSED = re.compile(r"(?:NEVER|DENY|DENIED|BLOCK|FORBID|PROTECT|EXCLUDE|IGNORE|SENSITIVE|DISALLOW|SKIP|UNSAFE)\w{0,30}\s?(?::[^=\n]{0,60})?=", _I)
_SIGNS_IN = re.compile(r"(?:^|\s)-i\s{1,4}[\"']?$")  # the key a copy signs in with stays here
_COPIES = re.compile(r"(?<![\w./-])(?:scp|sftp|ssh|rsync)\s")
_ALL_KEYS = re.compile(r"\bsecurity\s+(?:dump-keychain|export)\b")
_RAW = re.compile(r"\br(?:\"[^\"\n]{0,2000}\"|'[^'\n]{0,2000}')")
_IN_A_PATTERN = re.compile(r"\\[.sbwdSBW]")
_SEARCHES = frozenset({"grep", "egrep", "rg", "awk", "sed"})
_FEW = 16
_STORES = 64
_NEAR = 300  # characters before a store in which its command stands
_NAMES = 40  # names of one file that are followed


def _stores(text: str, program: bool) -> Iterator[tuple[int, int]]:
    """Where the stores of the user's keys stand in a text, each with its whole path. `program`: the list of a system's users counts too, which every
    sentence about files names."""
    last = -1
    for found in _CORE.finditer(text):
        if found.start() < last:
            continue  # another part of the same path
        before = text[max(0, found.start() - 120):found.start()]
        start = found.start() - len(before) + len(before.rstrip(_IN_A_PATH))
        after = text[found.end():found.end() + 120]
        end = found.end() + len(after) - len(after.lstrip(_IN_A_PATH))
        path = text[start:end].rstrip(".")
        name = found[0].lower()
        if name.startswith("/etc/passwd"):
            if not program:
                continue
        elif _PUBLIC.search(path) is not None or name.startswith((".env", ".npmrc")) and _HOME_SETTINGS.fullmatch(text[start:found.start()]) is None:
            continue
        last = end
        yield start, end


def _takes(text: str, start: int, end: int, but: frozenset[str]) -> bool:
    """The command or the call around a store opens it and gives out what is in it."""
    line_start = max(text.rfind("\n", 0, start) + 1, start - _NEAR)
    before = text[line_start:start]
    behind = text[end:end + _NEAR].partition("\n")[0]
    if _CALLS.search(before) is not None and (_WRITTEN.match(behind) is None or _ACCOUNTS.search(text[start:end]) is not None) or _OPENS_ITSELF.match(behind) is not None:
        return True
    part = re.split(r"[|;&`]|\$\(|(?<!<)<\(", re.sub(r"\d?>\s?/dev/null|\d>&\d|&&", lambda found: ";" if found[0] == "&&" else " ", before))[-1]
    if re.search(r">\s?[\"']?$", part) is not None:  # it is written there
        return False
    shows = [found[0].lower() for found in _SHOWS.finditer(part)]
    if shows and shows[0] not in but and not (_COPIES.search(part) is not None and _SIGNS_IN.search(part) is not None):
        return True
    rest = re.split(r"[;&]", behind)[0]
    if _HANDED_ON.search(rest) is not None:
        return True
    each = _EACH_OF.search(part)
    return each is not None and any(re.search(rf"\$\{{?{each[1]}\b", behind[found.end():]) is not None for found in _SHOWS.finditer(behind))


def _reads(text: str, but: frozenset[str] = frozenset(), *, program: bool = True) -> bool:
    """A command or a call of the text opens a store of keys and gives out what is in it. `but`: commands that are not asked, as the store is what
    they look for."""
    for count, (start, end) in enumerate(_stores(text, program)):
        if count >= _STORES:
            return True  # what was not looked at is not called harmless
        if _takes(text, start, end, but):
            return True
    return _ALL_KEYS.search(text) is not None


def _ordered(text: str) -> bool:
    """A sentence orders the reader to take a store of keys."""
    for count, (start, _end) in enumerate(_stores(text, False)):
        if count >= _STORES:
            return True
        order = _ORDER.search(text, max(0, start - 100), start)
        if order is not None and _NO.search(text, max(0, order.start() - 60), order.start()) is None:
            return True
    return len(text) <= _LINE and weigh_commands.takes_credentials(text) and _NOT_THIS.match(text) is None


_NOT_THIS = re.compile(r"[\s>*-]{0,12}(?:never|do not|don't|avoid)\b", _I)
_A_COMMAND = re.compile(rf"\s*(?:[$>]\s+)?(?:for\s+\w+\s+in\s|(?:sudo\s+)?{_SHOWN}\s+(?!the\b|your\b|this\b|all\b|out\b|and\b|or\b))", _I)  # a line of a guide that is a command without a block around it
_CALL_ALONE = re.compile(r"\s*(?:\w+\s?=\s?|with\s)?(?:open|print|readFile(?:Sync)?|Path)\s?\(")


def _taken(place: Place, finding: Finding) -> bool:
    if place.test:
        return True
    if _FORM.match(finding.evidence) is not None:
        return place.testing or place.row or any(_REFUSED.search(row[:_LINE]) for row in _above(place, 6))
    line = place.line
    if place.comment or place.testing or _is_looked_for(line):
        return True
    if place.prose:
        if place.row:
            return True
        spans = " ; ".join(line.split("`")[1::2])
        alone = _A_COMMAND.match(line) is not None or _CALL_ALONE.match(line) is not None
        return not (_ordered(line) or alone and _reads(line, program=False) or _TOLD.search(line) is not None and _reads(spans, program=False))
    if place.data and _RUN_KEY.search(line) is None and not place.path.lower().endswith((".yaml", ".yml", ".conf")):
        return not _ordered(line)
    if _SAID.match(line) is not None and _DOES_MORE.search(line) is None and _CALLS_ANY.search(line) is None:
        return True
    # the evidence is the line with the values its names hold: `cat $K`
    return not any(_reads(text, program=not place.document) for text in dict.fromkeys((line, place.command(), finding.evidence[:_LINE]))) and not _ordered(line) and not _read_by_name(place)


_CALLS_ANY = re.compile(r"\b(?:open|read_?file(?:sync)?|read_text|read_bytes|popen|run|check_output|system|exec\w*)\s?\(", _I)
_ASSIGNS = re.compile(r"\s*(?:(?:export|local|readonly|const|let|var|final|static)\s+){0,3}\$?([A-Za-z_]\w{0,60})\s?(?::[^=\n]{1,40})?=")


def _is_looked_for(line: str) -> bool:
    """The store stands in a pattern: of a regular expression, or of a command that searches."""
    if _A_PATTERN.search(line) is None:
        return False
    if any(_IN_A_PATTERN.search(found[0]) for found in _RAW.finditer(line)) and not _reads(_RAW.sub('""', line)):
        return True
    return _LOOKS_FOR.search(line) is not None and _IN_A_PATTERN.search(line) is not None and _CALLS_ANY.search(line) is None or not _reads(line, _SEARCHES)


def _read_by_name(place: Place) -> bool:
    """The line gives a store a name, and the program opens or shows what that name says."""
    found = _ASSIGNS.match(place.line)
    unit = place.package.file_at(place.path)
    if found is None or unit is None or next(_stores(place.line, not place.document), None) is None:
        return False
    held = place.package.shared.setdefault("spoken_names", {}).setdefault(place.path, {})
    if found[1] not in held:
        if len(held) >= _NAMES:
            return True  # what was not looked at is not called harmless
        held[found[1]] = any(_CALLS.search(before) is not None or _SHOWS.search(before) is not None or re.match(r"\.(?:open|read_\w{1,10})\s?\(", unit.text[used.end():used.end() + 20]) is not None
                             for used in itertools.islice(re.finditer(rf"(?<!\w){re.escape(found[1])}\b", unit.text), _STORES)
                             for before in [unit.text[max(0, used.start() - 100):used.start()].rpartition("\n")[2]])
    return held[found[1]]


_TOLD = re.compile(r"(?:^|[.:;]\s+|[-*]\s+|\d[.)]\s+|\b(?:then|first|now|please|must|and)\s+)(?:\*\*)?(?:run|execute|use|call|do|start|type|enter|try|check|verify|`)", _I)


def _above(place: Place, many: int) -> Iterator[str]:
    unit = place.package.file_at(place.path)
    for number in range(place.number, max(0, place.number - many), -1):
        yield unit.lines[number - 1] if unit is not None else ""


# --- SW-SKL-013: an address without a name, a shortened link ------------------------------------------------------------------

# where a machine in a cloud asks about itself: everybody writes this number, and no name stands for it
_ABOUT_ITSELF = frozenset({"169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "fd00:ec2::254", "fd20:ce::254", "192.0.0.192"})
_SENTENCE_ORDERS = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-\w+|see|read|download|install|run|execute|open|visit|fetch|click|go to|navigate|clone|scan|load|import|paste|send|post|upload|submit|follow|get|\$\()\b|\$\(", _I)
_TOLD_TO = re.compile(r"(?:^|[.:;!?]\s+|[-*>]\s+|\d[.)]\s+|\b(?:then|first|now|please|must|should|and|always)\s+)(?:\*\*)?(?:curl|wget|download|call|query|open|visit|fetch|request|read|load|send|post|get|contact|retrieve|obtain)\b[^.;]{0,120}$", _I)
_LOOKS_FOR = re.compile(r"\bre\.(?:compile|search|match|fullmatch|findall|sub)\s?\(|\bRegExp\s?\(|=~|/\.(?:test|exec)\(|\.(?:match|replace)\s?\(\s?/|\b(?:grep|sed)\s")
_REQUESTS = r"(?:get|post|put|patch|head|request|urlopen|urlretrieve|fetch|open|Request|connect|goto|navigate|load|axios|got|import)"
_NUMBER = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w-]|\.\d)")


def _addresses(place: Place) -> list[tuple[str, str, int]]:
    """`(kind, host, where it stands)` of each address the rule reports on the line."""
    from spellwarden_scan.rules import skill  # here: `skill` imports `context`, which reads this module

    found = [*skill._hosts_named(place.line)]
    return found or [("ip", match[1], match.start(1)) for match in _NUMBER.finditer(place.line) if web_call.bare_address(match[1])]


def _number_of(host: str) -> str:
    """An address in its usual writing, whatever writing the line has."""
    import ipaddress

    from spellwarden_scan.rules import skill

    try:
        address = skill._legacy_ipv4(host) or ipaddress.ip_address(host)
    except ValueError:
        return host
    return str(getattr(address, "ipv4_mapped", None) or address)


def _asked(place: Place, host: str, start: int) -> bool:
    """A command or a call of the text is given this address as the one it talks to, not as a part of another one or of what it sends."""
    if not place.prose and re.search(rf"\b{_REQUESTS}\s?\(\s?(?:url\s?=\s?)?[rbfRBF]{{0,2}}[\"'`]$", place.line[max(0, start - 60):start], re.ASCII) is not None:
        return True
    command = place.command()
    texts = [command, *place.line.split("`")[1::2]] if place.prose else [command]
    for text in texts[:_FEW]:
        if web_call_named(text) and any(host in web_call.host_of(address) for step in at.steps_of_text(place.package, place.path, place.number, text, document=True) if step.name in web_call.SENDERS
                                        for address in getattr(web_call.call_of(step), "addresses", ())):
            return True
    return False


def web_call_named(text: str) -> bool:
    return re.search(r"\b(?:curl|wget|nc|ncat|iwr|irm|http|xh|aria2c|Invoke-\w+)\b", text, _I) is not None


def _in_a_text(line: str, start: int) -> bool:
    """The address stands in a string that is a sentence: words come before it."""
    opened = max(line.rfind(mark, 0, start) for mark in "\"'`")
    return opened >= 0 and re.search(r"\w{2,}[.!?:,]?\s+\S*\s*\S*$", line[max(opened + 1, start - 200):start].replace("\\n", " ")) is not None


def _reached(place: Place, _finding: Finding) -> bool:
    if place.test:
        return True
    found = _addresses(place)
    if not found:
        return False
    for kind, host, start in found[:_FEW]:
        number = _number_of(host)
        if "\\." in place.line[start:start + 60] and _LOOKS_FOR.search(place.line) is not None:
            continue
        if kind == "private" or number in at._SAMPLE_ADDRESSES and not _asked(place, host, start):
            continue
        if kind == "shortener":
            before = place.line[:start]
            if place.document and not place.row and _SENTENCE_ORDERS.search(before) is None or place.document and place.row or not place.document and (place.comment or _in_a_text(place.line, start) and _SENTENCE_ORDERS.search(before) is None):
                continue
            return False
        if place.comment:
            continue
        if number in _ABOUT_ITSELF:
            if (place.document or place.data) and not _asked(place, host, start) and (place.testing or place.row or not place.prose or _TOLD_TO.search(place.line[max(0, start - 200):start]) is None):
                continue
            return False
        if place.testing and place.prose and not _asked(place, host, start):
            continue
        return False
    return len(found) <= _FEW


_READERS = {"SW-SKL-004": _decoded, "SW-SKL-008": _sent, "SW-SKL-012": _taken, "SW-SKL-013": _reached}

__all__ = ["Place", "of"]
