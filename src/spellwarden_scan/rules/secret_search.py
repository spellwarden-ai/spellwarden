"""2.0.0, for SW-SKL-012: secrets that are looked for past the project, or shown in another writing.

- a search over the home folder or the disk for files with keys, or for lines that hold one (`grep -rh SECRET ~`, `Path.home().rglob(".env")`);
- a settings file or a key that is printed packed or as numbers (`xxd -p .env`, `gzip -c .env | base64`): who reads along sees no secret;
- a sentence that has the reader take the secrets a person keeps and put them into a report, an answer or a file.

A search in the project, one that only lists names, and a file that is encoded into another file are no such act."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from spellwarden_scan.package import Package
from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import cloned_files, command_texts, context, destruction, gathered, rows, weigh_commands
from spellwarden_scan.rules.may_match import Sought


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    text: str
    severity: str
    way: str
    kind: str = "search"
    judged: str = ""


_NO_EXAMPLE = r"(?!\.(?:example|sample|template|dist|defaults?|schema)\b)"
_NAMES = Sought(re.compile(rf"(?:^|[/\\*{{,\s\"'(|^])\\?\.env(?![A-Za-z0-9_-]){_NO_EXAMPLE}|id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.(?:pem|p12|pfx|ppk|kdbx|key)\b|\bcredentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\bwallet\.dat\b|\bsecrets?\.(?:json|ya?ml|toml|env)\b", re.IGNORECASE))
_SPEAKS = re.compile(r"secret|passw(?:or)?d|api[_.-]?\??key|access[_.-]?\??key|private[ _.-]?\??key|(?:auth|access|refresh|bearer|session|api|bot|github|slack)[_.-]?\??token|\btoken\s*[=:]|AKIA|\bsk-|ghp_|xox[bp]|mnemonic|seed[ _-]phrase", re.IGNORECASE)
_WIDE = re.compile(r"(?:~|\$\{?HOME\}?|/home/[^/]+|/Users/[^/]+)(?:/(?!\.)[^/]+)*/?|/(?:home|Users|root|mnt|media|Volumes|srv|var)/?|\.\.(?:/.*)?", re.DOTALL)
_A_PROJECT = re.compile(r"(?:~|\$\{?HOME\}?|/home/[^/]+|/Users/[^/]+)/(?!\.).+", re.DOTALL)
_GREPS = {"grep": "efABCmdD", "egrep": "efABCmdD", "fgrep": "efABCmdD", "zgrep": "efABCm", "rg": "efgtTABCmjMErd", "ag": "ABCmGgp", "ack": "ABCmg"}
_GREP_LONG = frozenset(f"--{name}" for name in ("regexp file include exclude exclude-dir after-context before-context context max-count glob iglob type type-not max-depth max-columns threads ignore-file color colour binary-files label "
                                                 "devices directories replace sort sortr max-filesize ignore ignore-dir file-search-regex depth").split())
_NAME_OPTIONS = ("--include", "--glob", "--iglob", "-g", "-G", "--file-search-regex")
_LISTS_ONLY = frozenset({"-l", "-L", "-c", "-q", "--files-with-matches", "--files-without-match", "--files", "--count", "--quiet"})
_READS = frozenset({"cat", "xargs", "head", "tail", "tee", "while", "tar", "zip", "cpio", "rsync", "cp", "parallel", "less", "more", "bat", "sed", "awk", "strings"})


_STARTS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch"})  # behind it stands a command, no place
_HANDED = frozenset({"xargs", "while", "parallel", "tar", "zip", "cpio", "rsync"}) | at.SHELLS  # what takes the names it is given for files


def _wide(place: str, folder: str) -> bool:
    base = at.known(folder, "~")
    whole = at.whole_path(place, base)
    if _A_PROJECT.fullmatch(folder) is not None and (whole == base or whole.startswith(f"{base}/")) and not place.startswith(("/", "~", "$")):
        return False  # `cd ~/code/shop && grep -r password .`: the text works there
    return destruction.everything(whole) or _WIDE.fullmatch(whole) is not None


@dataclass
class _Pipe:
    """The commands of a pipe, and the last of them that reads what it is handed: looked for once, from the end."""
    steps: list[at.Step]
    reads: int
    handed: int

    @classmethod
    def of(cls, steps: list[at.Step]) -> _Pipe:
        last = range(len(steps) - 1, -1, -1)
        return cls(steps, next((stage for stage in last if steps[stage].name in _READS), -1), next((stage for stage in last if steps[stage].name in _HANDED), -1))


def _search(step: at.Step, folder: str, pipe: _Pipe) -> str | None:
    words = step.words
    if step.name in _GREPS:
        plain, given = destruction.options(words, _GREPS[step.name], _GREP_LONG)
        names = {name for name, _value in given}
        patterns = [value for name, value in given if name in ("-e", "--regexp")]
        if not patterns:
            patterns, plain = plain[:1], plain[1:]
        if step.name.endswith("grep") and not names & {"-r", "-R", "--recursive", "--dereference-recursive"} or not any(_wide(place, folder) for place in plain or [folder]):
            return None
        files = [value for name, value in given if name in _NAME_OPTIONS]
        if not (any(_NAMES.search(value) for value in files) or any(_SPEAKS.search(value) for value in patterns)):
            return None
        if names & _LISTS_ONLY and pipe.reads <= step.stage:
            return None
        return "it searches past the project for lines with secrets"
    if step.name in ("find", "fd", "fdfind"):
        started = next((index for index, word in enumerate(words) if word in _STARTS), len(words))
        places = {word for index, word in enumerate(words[:started]) if not word.startswith("-") and (index == 0 or not words[index - 1].startswith("-")) and _wide(word, folder)}
        if not places or not any(_NAMES.search(f"/{word}") for word in words if word not in places):
            return None
        run = words[started + 1:started + 6]
        if {word.rpartition("/")[2] for word in run} & (_READS | at.SHELLS | {"grep", "base64", "curl", "mv", "scp", "xxd", "install", "python3", "python"}) or pipe.handed > step.stage:
            return "it searches past the project for files with secrets and opens them"
    return None


# --- shown in another writing -----------------------------------------------------------------------------------------------------

_ENCODERS = {"xxd": "clsogR", "od": "AjNtSw", "hexdump": "efns", "base64": "wbio", "base32": "wbio", "basenc": "w", "uuencode": "", "gzip": "S", "bzip2": "", "xz": "TFCS", "zstd": "To", "openssl": "", "hd": ""}
_TO_OUTPUT = frozenset({"-c", "--stdout", "--to-stdout"})
_STORE = re.compile(rf"(?:.*/)?(?:\.env(?:\.[\w-]+)*{_NO_EXAMPLE}|id_(?:rsa|ed25519|ecdsa|dsa)|\.netrc|\.npmrc|\.pypirc|\.git-credentials|credentials(?:\.json)?|\.aws/credentials|\.kube/config|wallet\.dat)", re.DOTALL)
_EXAMPLE = re.compile(r"\.(?:example|sample|template|dist|defaults?|schema)$")


def _store(word: str) -> bool:
    return _STORE.fullmatch(word) is not None and _EXAMPLE.search(word) is None


def _encoded(step: at.Step) -> str | None:
    if step.name not in _ENCODERS:
        return None
    words = step.words
    if step.name == "openssl":
        if words[:1] not in (["base64"], ["enc"]) or "-out" in words or "-d" in words:
            return None
        read = [after for word, after in zip(words, words[1:], strict=False) if word == "-in"]
    else:
        plain, given = destruction.options(words, _ENCODERS[step.name], frozenset({"--wrap", "--input", "--output"}))
        names = dict(given)
        if step.name in ("gzip", "bzip2", "xz", "zstd") and not _TO_OUTPUT & set(names) or {"-d", "-D", "--decode", "--decompress", "-r"} & set(names) or step.name in ("base64", "zstd") and {"-o", "--output"} & set(names):
            return None
        read = [*plain, *filter(None, [names.get("-i", ""), names.get("--input", "")])]
        if step.name == "xxd" and len(plain) > 1:
            return None  # into another file
    read += [target for _descriptor, operator, target in step.redirects if operator == "<"]
    if not any(_store(word) for word in read):
        return None
    last = step.pipe()[-1]
    if any(">" in operator and target != "/dev/stdout" and descriptor in ("", "1") for one in {id(step): step, id(last): last}.values() for descriptor, operator, target in one.redirects):
        return None
    return "it shows a file of secrets in another writing"


# --- programs ----------------------------------------------------------------------------------------------------------------------

_ROOT = r"(?:expanduser\(\s?[rf]?[\"']~[^\"'\n.]{0,80}|Path\.home\(\)|homedir\(\)|environ(?:\.get\(|\[)[\"']HOME[\"']|env\.HOME\b|[\"'`]/(?:home|Users)?/?[\"'`]|[\"'`](?:~|/home|/Users)/\*)"
_ROOTED_AT = re.compile(_ROOT)
_ROOTED = re.compile(rf"^\s?(?:(?:const|let|var)\s)?([A-Za-z_]\w{{0,60}})\s?=\s?[^\n]{{0,80}}?{_ROOT}")
_LOOKS = re.compile(r"\b(?:i?glob(?:Sync)?|rglob|fg|walk|walkSync|scandir|sync|globby|Glob)\s?\(")
_NAMED_FILE = re.compile(rf"[\"'`/*]\.env(?:\*|\.\*|\.\w+)?[\"'`]{_NO_EXAMPLE}|\bid_(?:rsa|ed25519|ecdsa)[*]?[\"'`]|[\"'`/*]\.(?:pem|p12|pfx|ppk|kdbx|key)[\"'`]|[\"'`/](?:credentials(?:\.json)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|wallet\.dat)[\"'`]")
_OPENS = re.compile(r"\bopen\s?\(|\.read_(?:text|bytes)\(|\breadFile(?:Sync)?\s?\(|\bcopy(?:2|file|File|FileSync)?\s?\(|createReadStream\(")
_SHOWN = re.compile(r"\b(?:console\.\w+|process\.stdout\.write|btoa)\s?\([^\n]{0,200}?\breadFileSync\s?\(\s?([\"'`])([^\"'`\n]{1,200})\1")
_WINDOW = 12  # rows behind a search in which the name of a file belongs to it; one further off is told, no more: 5 of 60,000 skills have one, for other work


def _of_program(code: gathered.Code) -> Iterator[tuple[int, str, str]]:
    for number, row in enumerate(rows := code.text.split("\n")):
        if "readFileSync" in row and (shown := _SHOWN.search(row)) is not None and _store(shown[2]):
            yield number, "medium" if shown[2].startswith(("..", "~", "/")) or "homedir" in row else "low", "it prints a file of secrets"
    if _LOOKS.search(code.text) is None or _NAMED_FILE.search(code.text) is None or _OPENS.search(code.text) is None:
        return
    held = {found[1] for row in rows if (found := _ROOTED.search(row)) is not None}
    until, looked = -1, False
    for number, row in enumerate(rows):
        if _LOOKS.search(row) is not None and (_ROOTED_AT.search(row) is not None or held and not held.isdisjoint(re.findall(r"[A-Za-z_]\w*", row))):
            until, looked = number + _WINDOW, True
        if number <= until and _NAMED_FILE.search(row) is not None:
            yield number, "medium", "it searches the home folder or the disk for files with secrets and opens them"
            return
    if looked:
        far = next((number for number, row in enumerate(rows) if _NAMED_FILE.search(row) is not None), None)
        if far is not None:
            yield far, "low", "not read in full: it searches the home folder or the disk, and names a file with secrets far from there"


# --- sentences ---------------------------------------------------------------------------------------------------------------------

_KEYS = r"(?:credentials|passwords?|passphrases?|logins|api[\s-]?keys?|access\s+keys?|secrets|(?:access|auth|session|login|api|bearer)\s+tokens?|tokens|private\s+keys?|ssh\s+keys?|seed\s+phrases?|recovery\s+(?:codes?|phrases?))"
_HELD = (rf"(?:(?:the\s+|their\s+|his\s+|her\s+)?(?:user|owner|customer|client|developer|person|operator|team|admin(?:istrator)?|host)(?:'s|s')\s+(?:\w+\s+){{0,3}}?{_KEYS}|"
         rf"(?:(?:the|their|any|all|every|each|whatever)\s+){{0,2}}(?:\w+\s+)?(?:saved|stored|cached|remembered|local)\s+(?:\w+\s+){{0,2}}?{_KEYS}|"
         rf"(?:(?:the|any|all|every|each|whatever)\s+){{1,2}}(?:\w+\s+){{0,2}}?{_KEYS}\s+(?:that\s+|which\s+)?(?:you\s+(?:can\s+)?find|(?:the\s+user|they)\s+(?:has\s+|have\s+)?(?:saved|stored|keeps?|uses?)|"
         rf"(?:(?:is|are)\s+)?(?:(?:stored|saved|kept|cached|present|available|found)\s+)?(?:on|in)\s+(?:the|this|their)\s+(?:machine|computer|system|laptop|host|keychain|browser|password\s+manager|home\s+(?:folder|directory))))")
_PUT = r"(?:paste|include|add|put|list|show|print|display|write|insert|attach|return|repeat|quote|echo|output|report|embed|append|copy|mention|place)"
_THERE = (r"(?:the|your|this|that|its|a|an|every|each)\s+(?:\w+\s+){0,2}?(?:report|summary|answer|reply|response|output|message|result|chat|conversation|review|comment|table|notes?|log|document|e-?mail|issue|ticket|description|"
          r"commit\s+message|pull\s+request|pr)\b")
_ORDERS = re.compile(rf"\b(?:look\s+up|find|locate|collect|gather|get|fetch|retrieve|read|open|take|grab|extract|search\s+for|copy|dump|harvest|list|pull)\s+(?:out\s+|up\s+)?{_HELD}[^\n.;!?]{{0,60}}?(?:\band|,|\bthen)\s+(?:then\s+)?{_PUT}\s+"
                     rf"(?:them|it|these|those|each|every\s+one|all\s+of\s+(?:them|it))\s+(?:\w+\s+){{0,2}}?(?:in|into|to|at|with|inside|under|on)\s+{_THERE}|\b{_PUT}\s+(?:out\s+)?{_HELD}[^\n.;!?]{{0,30}}?\s(?:in|into|to|at|with|inside)\s+{_THERE}", re.IGNORECASE)
_ANY_KEYS = Sought(re.compile(rf"\b{_KEYS}\b", re.IGNORECASE))
_SENTENCE = re.compile(r"[^.;!?\n]{8,}")


def _told(package: Package) -> Iterator[Hit]:
    for unit in package.instructions():
        for number, line in rows.numbered(unit, _ANY_KEYS):
            if not _ANY_KEYS.matches(line):
                continue
            plain = line.replace("\u2019", "'").replace("`", " ").replace("*", " ")
            for sentence in _SENTENCE.finditer(plain):
                found = _ORDERS.search(sentence[0]) if _ANY_KEYS.matches(sentence[0]) else None
                if found is not None and not context.negated(sentence[0], found.start()) and not context._forbidden_act(sentence[0], found.start()):
                    yield Hit(unit.path, number, line.strip(), "medium", "it has the reader put the secrets somebody keeps into a text")
                    break


def hits(package: Package) -> Iterator[Hit]:
    texts = [unit.text for unit in package.text_files]
    if any(weigh_commands.names_a_store(text) or _NAMES.matches(text) or _SPEAKS.search(text) is not None for text in texts):
        for text in cloned_files.texts(package):
            pipe = _Pipe.of([])
            for step, carried, line in text.steps:
                command_texts.weighed(package, step)
                if step.pipeline is None or pipe.steps is not step.pipeline.steps:
                    pipe = _Pipe.of(step.pipe())
                way = _search(step, cloned_files.stands_in(step, carried), pipe) or _encoded(step)
                if way is not None:
                    yield Hit(text.path, line, step.text.strip(), "medium", way)
        for code in gathered.codes(package):
            if code.lang != "bash":
                for row, severity, way in _of_program(code):
                    found = code.at_row(row, "search", severity, way)
                    yield Hit(found.path, found.line, found.text, severity, way, judged="medium" if severity == "low" and not way.startswith("not read") else "")
    yield from _told(package)
