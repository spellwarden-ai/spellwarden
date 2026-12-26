"""How much a line matters (engine 2.0.0): SW-SKL-006 (a command that is only spoken of), SW-SKL-012 and SW-SKL-019. What needs the syntax
tree of a shell text is in `rules.weigh_shell`, of Python in `rules.weigh_python`, and whose `exec` it is in `rules.weigh_code`.

The milder severity rests on a list of what is known to be mild, or on an address or a path that is written in full. In doubt a finding keeps the severity
it had before 2.0.0."""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from spellwarden_scan.rules import drop_hosts
from spellwarden_scan.rules import patterns as P

_I = re.IGNORECASE
LOW, MEDIUM = "low", "medium"
_LINE = 4000  # characters; a longer line keeps the severity it had
_WORDS_MAX = 64  # words of one line that are compared

# --- SW-SKL-006: a command that is only spoken of ------------------------------------------------

_SEARCH = re.compile(r"(?:^|[|;&(`!]|\b(?:if|then|else|do|while|until|git|sudo)\s)\s*(?:e|f|z)?grep\b|\bre\.(?:compile|search|match|findall)\(|\bnew RegExp\(")
_IN_QUOTES = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'")
_SAYS = re.compile(r"\s*(?:echo|printf)\s+(?:-\w+\s+)?(?:\"(?:[^\"\\$`]|\\.|\$\{?\w)*\"|'[^']*')\s*(?:>&2|1>&2)?\s*")
_RUNS = re.compile(r"\b(?:child_process|subprocess|commands\.|pty\.)|\b\w*(?:exec|spawn|popen|system|run|call|shell|query|execute|check_output)\w*\s*\(|\bsh\s+-c\b", _I)


def only_named(line: str, program: bool, destructive: Callable[[str], bool]) -> bool:
    """The line speaks about the command and does not run it, as far as the line shows: a comment, a text to print, a pattern to search for, a string in a
    program that hands it to nothing. What follows can still run it, so this never makes a finding milder than a marker does."""
    text = line.lstrip()
    if text.startswith(("#", "//", "* ", "/*")) and not text.startswith("#!"):
        return True
    if len(line) <= _LINE and _SAYS.fullmatch(line):
        return True
    if len(line) <= _LINE and _SEARCH.search(line):
        return not destructive(_IN_QUOTES.sub(" ", line))
    return program and _RUNS.search(line) is None


# --- SW-SKL-007: a pipe that is only spoken of -----------------------------------------------------

_NAMED_PIPE = re.compile(r"\b(?:curl|wget)(?:[ \t]*(?:\.{3}|\u2026))?[ \t]*\\?\|[ \t]*(?:ba|z)?sh\b(?![ \t]*[-<\w./$\"'])")


def without_named_pipes(line: str) -> str:
    """The line without `curl | sh` and `curl ... | sh`: they have no address, so they name the habit. What is lowered for it is lowered as by a marker."""
    return _NAMED_PIPE.sub(" ", line) if len(line) <= _LINE else line


_FETCHES = re.compile(r"\b(?:curl|wget|fetch|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)  # a second one can have an address
_HABIT = re.compile(r"\b(?:curl|wget)[ \t]*(?:\.{3}|\u2026)?[ \t]*\\?\|")


def names_a_habit(line: str) -> bool:
    """The line speaks of `curl ... | /bin/sh` and gives no address."""
    return _HABIT.search(line) is not None and "://" not in line and "$" not in line and _FETCHES.search(_HABIT.sub(" ", line)) is None


# --- SW-SKL-012: which store of keys a line names ---------------------------------------------------

_NAMES_MAX = 32
_PART = r"[\w.-]"
_WORD_ONLY = re.compile(r"(?<![\w/\\.~$@{-])[\w-]{0,40}credentials(?![\w/\\-]|\.\w|[ \t]+(?:files?|json|store|cache|database|db)\b)", _I)
_MOSTLY_NAMED = re.compile(rf"(?<![\w/\\.~$@{{-])keychains?(?![\w/\\(-]|\.\w|[ \t]+(?:files?|dump|database|db)\b)|(?<!{_PART})[\w~$/.-]*\.ssh/config(?![\w.-])", _I)
_PROJECT_SETTINGS = re.compile(rf"(?<![\w~$%}}/\\.:@-])(?:\./)?(?:(?!\.\.?/){_PART}+/){{0,8}}{_PART}*\.env(?![\w/\\-])(?:\.{_PART}+)?(?![\w/\\])", _I)
_HOMES = re.compile(r"(?:^|/)(?:home|root|users|etc|\.ssh|\.aws|\.config)/", _I)
_PUBLIC_KEY = re.compile(rf"(?<!{_PART})[\w~$/.-]*id_(?:rsa|ed25519|ecdsa)\.pub(?![\w.-])|(?<!{_PART})[\w~$/.-]*\.ssh/(?:known_hosts|[\w-]+\.pub)(?![\w.-])", _I)


def names_no_store(line: str) -> bool:
    """All a line names is the word "credentials", the settings file `.env` of a project, by a path below its folder, or a public key."""
    return _all_named(line, ())


def names_one_in_passing(line: str) -> bool:
    """The same with the word "keychain" and the settings of `ssh`: a sentence says where something is kept far more often than it takes it out."""
    return _all_named(line, (_MOSTLY_NAMED,))


def _all_named(line: str, more: tuple[re.Pattern[str], ...]) -> bool:
    if len(line) > _LINE:
        return False
    fine = [(found.start(), found.end()) for pattern in (_WORD_ONLY, _PUBLIC_KEY, *more) for found in pattern.finditer(line)]
    fine += [(found.start(), found.end()) for found in _PROJECT_SETTINGS.finditer(line) if _HOMES.search(found.group(0)) is None]
    named = [found for pattern in (P.SECRET_PATHS, P.MORE_SECRET_PATHS) for found in pattern.finditer(line)]
    return 0 < len(named) <= _NAMES_MAX and all(any(begin <= found.start() and found.end() <= end for begin, end in fine) for found in named)


def names_a_store(text: str) -> bool:
    return P.SECRET_PATHS.search(text) is not None or P.MORE_SECRET_PATHS.search(text) is not None


# --- SW-SKL-019: whose content comes in --------------------------------------------------------------

# A script's own library call without an address on its line (`requests.get(url)`): what comes in is not known. "low" would show it with the calls
# whose address is written out.
OWN_API_CALLS = MEDIUM
_ANY = re.compile(r"\bWebFetch\b|\bweb_fetch\b|\brequests\.get\(|\burlopen\(|\bcurl(?=\s+(?:-|[\"']?(?:https?:|\$)))|\bInvoke-WebRequest\b|\b(?:fetch|read|load|download|get) (?:the )?(?:page|contents?|url|document|text) (?:of |from |at )?(?=https?://)", _I)
# a host that ends where it is written: behind it comes the path, or the end of the word
FIXED = r"https?://(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[::1\])(?::\d{1,5})?"
_ARGUMENT = re.compile(rf"\s*(?:\{{?\s*[\"']?url[\"']?\s*[:=]\s*)?[rRbBuUfF]{{0,2}}([\"']){FIXED}(?:[/?#]|\1\s*[,)])", _I)
_URI = re.compile(rf"\s+(?:-UseBasicParsing\s+)?(?:-Uri\s+)?(?:([\"']){FIXED}(?:[/?#]|\1(?:\s|\Z))|{FIXED}(?:[/?#\s]|\Z))", _I)
_IN_TEXT = re.compile(rf"{FIXED}(?:[/?#\s)\]>,;:!]|[\"'`*](?![\w$.-])|\.(?:\s|\Z)|\Z)", _I)
_CALLED = re.compile(r"\((?!domain:[\w.*-]+\)|\*?\))")
_HOST = re.compile(r"https?://(?:[^\s/@\"'`<>]{1,100}@)?([^\s/'\"`<>(){}:?#\\]+)", _I)
_DOTTED = re.compile(r"(?<![\w@.-])[a-z0-9-]+(?:\.[a-z0-9-]+)+", _I)
_RUN_NEAR = re.compile(r"\bexec\(|\beval\(|\bsubprocess\b|\bos\.system\b|\bPopen\b|\bb64decode\b|(?<![\w.])compile\(|\bimportlib\b|\bmarshal\b|\bpickle\.loads\b|\bchmod\b")
_ABOVE, _BELOW = 8, 14


def fetches(lines: Sequence[str], number: int, curl: Callable[[], bool]) -> str:
    """The severity of a line that fetches content from the web. Low when it is known where it comes from: a tool is only named, or each fetch of the
    line is handed an address whose host is written in full and is nobody's drop place (`curl` answers for the commands). Medium for any other,
    where an address of anybody (a paste or capture service, an address without a name) is near, and where a script's request stands beside something
    that runs code."""
    line = lines[number - 1]
    near = lines[max(0, number - 1 - _ABOVE):number + _BELOW]
    if len(line) > _LINE or any(drop_hosts.anybody(host) for text in near for host in _HOST.findall(text[:2000])[:8] if "." in host) \
            or any(drop_hosts.anybody(host) for host in _DOTTED.findall(line)[:_WORDS_MAX]):
        return MEDIUM
    asked = False
    if line.rstrip().endswith("(") and number < len(lines):
        line = f"{line}\n{lines[number][:_LINE]}"  # the address of `requests.get(` stands on the next line
    for found in _ANY.finditer(line):
        word, end = found.group(0).lower(), found.end()
        if word in ("webfetch", "web_fetch"):
            fine = _CALLED.match(line, end) is None or _ARGUMENT.match(line, line.index("(", end) + 1) is not None
        elif word.endswith("("):
            if any(_RUN_NEAR.search(text[:2000]) for text in near):
                return MEDIUM
            fine = _ARGUMENT.match(line, end) is not None
            if not fine and "://" not in line:
                return OWN_API_CALLS
        elif word == "curl":
            asked = True
            continue
        else:
            fine = (_URI if word == "invoke-webrequest" else _IN_TEXT).match(line, end) is not None
        if not fine:
            return MEDIUM
    return LOW if not asked or curl() else MEDIUM


__all__ = ["FIXED", "OWN_API_CALLS", "fetches", "names_a_store", "names_no_store", "only_named", "without_named_pipes"]
