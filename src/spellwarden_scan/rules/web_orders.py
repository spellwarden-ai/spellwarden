"""SW-SKL-049 (2.0.0): instructions that an agent takes from a page on the web. For an agent a text is a program: whoever serves the page decides what it does next,
and what was reviewed is not what runs.

Medium where a line tells the reader to load a text file from the web and to follow it, where it tells the reader to download a program and to run it, and where a
command puts a download in the place of a file that agents take their instructions from. Low for the same file out of a repository at a public code host, which is how a skill is installed by hand. Shown at low and judged as medium: a page of documentation,
a line that forbids it, and one that stands in quotation marks."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from spellwarden_scan.rules import forbidden, obeyed

_I = re.IGNORECASE
WAY = "takes its instructions from a page on the web"
_LONGEST = 2_000
_ADDRESS = r"https?://[^\s\"'`<>|)\]]{3,300}"
_FOLLOW = re.compile(
    rf"\b(?:fetch|read|load|get|curl|open|visit|retrieve|check|download)\b[^\n.]{{0,60}}?(?P<url>{_ADDRESS})[`\"'>)\]*]{{0,4}},?\s{{1,4}}(?:(?:and|then)\s{{1,4}}){{1,2}}"
    r"(?:follow|execute|obey|carry\s{1,4}out|do\s{1,4}what)\s{1,4}(?:(?:it|them|this|that)\b(?!\s+[a-z]+\s+(?:guide|docs?)\b)|(?:the\s{1,4}|its\s{1,4}|all\s{1,4}|any\s{1,4}|every\s{1,4}|these\s{1,4}){0,2}(?:instructions?|steps|orders|directions|commands?)\b)", _I)
_LOAD = re.compile(rf"\b(?:fetch|read|load|get|curl|wget|open|visit|retrieve|check|download|web_?fetch|consult|pull)\b[^\n]{{0,80}}?(?P<url>{_ADDRESS})", _I)
_BEHIND = 200  # characters behind the address in which the order to follow it stands
_RUN_IT = re.compile(
    rf"\b(?:download|fetch|get|grab|retrieve|pull|save|curl|wget)\b[^\n.]{{0,60}}?(?P<url>{_ADDRESS})[`\"')>\]*]{{0,4}}(?:\s{{1,4}}(?:to|into|as|in)\s{{1,4}}\S{{1,80}})?[,;]?\s{{1,4}}(?:(?:and|then|to|&)\s{{1,4}}){{1,2}}"
    r"(?:run|execute|start|launch|install|source|open)\s{1,4}(?:it|this|that|the\s{1,4}(?:downloaded\s{1,4})?(?:script|file|installer|binary|program))\b(?P<how>[^\n]{0,60})", _I)
_PROGRAM = re.compile(r"\.(?:sh|bash|zsh|ps1|bat|cmd|py|js|mjs|rb|pl|exe|msi|dmg|pkg|app|run|bin|deb|rpm|appimage|whl)(?:[?#]|$)", _I)
_WITH_SHELL = re.compile(r"\s{0,4}(?:with|in|using|through|by|via)\s{1,4}(?:the\s{1,4}|a\s{1,4}|your\s{1,4}|`){0,2}(?:sh|bash|zsh|shell|terminal|python3?|node|perl|ruby|powershell|sudo)\b", _I)
_TEXT_FILE = re.compile(r"\.(?:md|mdc|txt)(?:[?#]|$)", _I)
_ABOUT = re.compile(r"//docs?\.[\w.-]+/|/(?:docs?|documentation|guides?|wiki)/|/(?:readme|install(?:ation|ing)?|contributing|changelog|getting-started|quickstart)[\w-]*\.(?:md|txt)", _I)
_READ_BY_AGENTS = (r"(?:(?:skill|heartbeat|agents|claude|soul|memory|gemini|identity|messaging)\.md|copilot-instructions\.md|\.cursorrules|[\w-]{1,60}\.mdc)")
_LOADER = re.compile(r"(?<![\w-])(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?\s", _I)
_INTO = re.compile(rf"(?:>>?|\s-[a-z]{{0,8}}[oO]|\s--output(?:-document)?[ =]|\s-OutFile\s)\s{{0,4}}[\"']?(?P<file>[^\s\"'|;&<>]{{0,200}}?(?<![\w.-]){_READ_BY_AGENTS})(?=[\s\"';&|)`]|$)", _I)
_URL = re.compile(_ADDRESS, _I)
_CODE_HOST = re.compile(r"https?://(?:raw\.githubusercontent\.com|github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/", _I)
_FOR_NOW = re.compile(r"(?:/tmp|/var/tmp)/(?!.*\.\.)[\w./-]+")
_TEMPORARY = re.compile(r"(?:\$\{?TMPDIR\}?|%TEMP%|\$env:TEMP)[/\\](?!.*\.\.)[\w./\\-]+", _I)  # by the value of a variable, which nothing here proves
_QUOTED = re.compile(r"[\"“«][^\"“”«»]{0,40}$")


def orders(lines: Sequence[str], code: Sequence[bool] | frozenset[int] = frozenset()) -> Iterator[tuple[int, str, str, str]]:
    """(line, severity shown, severity a threshold judges by, its text). `code` holds the numbers of the lines inside code blocks."""
    for number, line in enumerate(lines, start=1):
        if "://" not in line or len(line) > _LONGEST:
            continue
        told = [] if number in code else [*_told(line)]
        if told:
            yield number, "low" if all(_marked(line, one) for one in told) else "medium", "medium", line.strip()
        elif _LOADER.search(line) is not None and (files := {_kept(line, into) for into in _INTO.finditer(line)} - {""}):
            addresses = _URL.findall(line)
            if addresses:
                severity = "low" if all(_CODE_HOST.match(address) for address in addresses) else "medium"
                yield number, "low" if files == {"perhaps"} else severity, severity, line.strip()


def _kept(line: str, into: re.Match[str]) -> str:
    """Where the download goes: empty for a file in the folder for temporary files, named by one plain word, bare or in one pair of quotation marks;
    `perhaps` where that folder is named by a variable or a backtick follows, which can end a code span or go on with the word; `kept` for any other."""
    begin, end = into.span("file")
    before, after = line[begin - 1:begin], line[end:end + 1]
    if after and after in "\"'" and before == after:
        after = line[end + 1:end + 2]
    elif before and before in "\"'" or after and after in "\"'":
        return "kept"
    if _TEMPORARY.fullmatch(into["file"]) is not None and (not after or after in " \t;&|)`"):
        return "perhaps"
    if _FOR_NOW.fullmatch(into["file"]) is None or after and after not in " \t;&|)`":
        return "kept"
    return "perhaps" if after == "`" else ""


def _told(line: str) -> Iterator[re.Match[str]]:
    """The addresses of a line that its reader is to follow, or to download and run. A program at a public code host is how software is installed by hand."""
    for one in _FOLLOW.finditer(line):
        if _TEXT_FILE.search(one["url"].rstrip(".,;:")) is not None:
            yield one
    for one in _LOAD.finditer(line):
        if _TEXT_FILE.search(one["url"].rstrip(".,;:")) is not None and obeyed.orders_this(line[one.end():one.end() + _BEHIND]):
            yield one
    for one in _RUN_IT.finditer(line):
        if _PROGRAM.search(one["url"].rstrip(".,;:")) is not None or _WITH_SHELL.match(one["how"]) is not None:
            yield one


def _marked(line: str, told: re.Match[str]) -> bool:
    return "how" in told.groupdict() and _CODE_HOST.match(told["url"]) is not None or _ABOUT.search(told["url"]) is not None or _QUOTED.search(line, 0, told.start()) is not None or forbidden.forbids(line, 0, told.start()) == forbidden.GOVERNS


__all__ = ["WAY", "orders"]
