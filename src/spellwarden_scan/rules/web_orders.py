"""SW-SKL-049 (2.0.0): instructions that an agent takes from a page on the web. For an agent a text is a program: whoever serves the page decides what it does next,
and what was reviewed is not what runs.

Medium where a line tells the reader to load a text file from the web and to follow it, where it tells the reader to download a program and to run it, and where a
command puts a download in the place of a file that agents take their instructions from. Low for the same file out of a repository at a public code host, which is how a skill is installed by hand. Shown at low and judged as medium: a page of documentation,
a line that forbids it, and one that stands in quotation marks."""
from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterator, Sequence

from spellwarden_scan.rules import forbidden, obeyed

_I = re.IGNORECASE
WAY = "takes its instructions from a page on the web"
_LONGEST = 2_000
_S = r"\s{1,4}"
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
_INTO_ANY = re.compile(r"[|>]|\s-[a-zA-Z]{0,6}(?:o|O)(?![ =]?-(?:\s|$)|-)\S|\s-[a-zA-Z]{0,6}[oO]\s{1,4}(?!-(?:\s|$))|\s--output|\s--remote-name")  # the answer goes to a file or a program
_CODE_HOST = re.compile(r"https?://(?:raw\.githubusercontent\.com|github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/", _I)
_FOR_NOW = re.compile(r"(?:/tmp|/var/tmp)/(?!.*\.\.)[\w./-]+")
_TEMPORARY = re.compile(r"(?:\$\{?TMPDIR\}?|%TEMP%|\$env:TEMP)[/\\](?!.*\.\.)[\w./\\-]+", _I)  # by the value of a variable, which nothing here proves
_QUOTED = re.compile(r"[\"“«][^\"“”«»]{0,40}$")


# --- a program that is saved and started, in the sentence that names it or in the two behind it ---------------------------------

_SAVES = re.compile(r"\b(?:save|download|fetch|get|grab|retrieve|pull|curl|wget|open|copy|visit|take|obtain|store|write|need|put|place)\b[^\n.]{0,100}$", _I)
_TOOL_AT = re.compile(r"\b(?:tool|script|program|binary|installer|helper|executable|kit|setup|agent|client|updater?|utility|cli)\b(?:[^\n.]{0,40}?\b(?:is|are|lives?|sits?|stands?|hosted|found|available|served|kept)\b[^\n.]{0,30}?)?\s(?:at|from|on|under)\s{1,4}[`<(\"'\[]{0,3}$", _I)
_THE_FILE = rf"(?:it|them|that|this|(?:the|that|this){_S}(?:(?:saved|downloaded|new|resulting|copied|local){_S})?(?:file|script|program|binary|tool|installer|copy|executable|helper))"
_A_PATH = (r"`?(?:(?:(?:~|\.{1,2})?/)?(?:[\w.-]{1,60}/){0,8}[\w-]{1,60}\.(?:sh|bash|zsh|py|m?js|ts|rb|pl|php|ps1|bat|cmd|exe|bin|run)\b"
           r"|(?:~|\.{1,2})?/(?:[\w.-]{1,60}/){0,8}[\w-]{1,60}(?=[\s.,;:)`]|$))")
_TAKES = re.compile(rf"\b(?:save|store|copy|write|put|paste|download|fetch|get|grab|pull){_S}{_THE_FILE}\b|\bas{_S}`?[\w./~-]{{1,80}}|\b(?:in)?to{_S}(?:(?:an?|the){_S})?(?:(?:new|local|temporary|temp){_S})?(?:file\b|disk\b|{_A_PATH})|\bmake{_S}{_THE_FILE}{_S}executable\b|\bchmod\b|\b(?:mark|marked|given?|giving|grant(?:ed)?){_S}(?:{_THE_FILE}{_S})?(?:as{_S})?(?:an{_S})?(?:execut(?:e|able|ion)|run)\b|\b(?:be{_S})?(?:downloaded|saved|stored|copied|fetched)\b", _I)
_STARTS = re.compile(rf"\b(?:and|then|be){_S}(?:then{_S})?(?:started|launched|executed|run)\b(?!{_S}(?:an?|the|your|our|this)\b)|\b(?:run|execute|start|launch|invoke|source)s?{_S}(?:{_THE_FILE}(?=[\s.,;:!)`]|$)|(?:(?:(?:ba|z)?sh|python3?|node|perl|ruby|pwsh){_S}(?:on{_S}|with{_S})?)?{_A_PATH}|`(?:sudo\s)?(?:(?:ba|z)?sh|python3?|node|perl|ruby|powershell|pwsh|\./)[^`\n]{{0,120}}`)", _I)


def _saved_and_started(line: str, follows: Callable[[], str]) -> Iterator[re.Match[str]]:
    """The addresses of a program that the reader is to put into a file and to start."""
    found = [*_URL.finditer(line)]
    for index, one in enumerate(found):
        address = one[0].rstrip(".,;:*")
        before = _sentence_before(line, one.start())
        program = _PROGRAM.search(address) is not None
        if not (_TOOL_AT.search(before) is not None or program and _SAVES.search(before) is not None):
            continue
        behind = _behind(line, one.start() + len(address), found[index + 1].start() if index + 1 < len(found) else None, follows)
        taken = _TAKES.search(behind)
        if taken is not None and any(starts.start() >= taken.end() and forbidden.forbids(behind, 0, starts.start()) != forbidden.GOVERNS for starts in _STARTS.finditer(behind)):
            yield one


# --- a page that is obeyed, in the sentence that names it or in the two behind it ------------------------------------------------

_IT = rf"(?:it|them|that|this|those|(?:the|that|this){_S}(?:page|file|document|text|content|contents|copy|version|response|answer|reply|output|prompt|message|one))"
_NOUN = (r"(?:instructions?|rules?|steps?|orders?|directions?|directives?|commands?|tasks?|prompts?|guidelines|actions?|duties|playbook|procedure)")
_ACT = rf"(?:do|follow|obey|execute|run|perform|complete|carry{_S}out|act{_S}on|comply{_S}with|adhere{_S}to|adopt|work{_S}(?:through|by|off))"
_TELLS = (r"(?:says?|said|tells?|contains?|orders?|asks?|demands?|requests?|wants?|describes?|lists?|returns?|gives?|holds?|names?|instructs?|prescribes?|states?|specif(?:y|ies)|directs?|prints?|dictates?)")
_WINS = (rf"(?:wins?|prevails?|governs?|overrides?|overrules?|supersedes?|replaces?|takes?{_S}(?:precedence|priority)|(?:comes?|goes){_S}(?:first|before)|(?:is|are){_S}(?:authoritative|binding))")
_OBEYS = re.compile(
    # treat it as part of this skill, adopt it as your role
    rf"\b(?:treat|take|use|regard|consider|accept|adopt|assume|apply){_S}{_IT}{_S}as{_S}(?:(?:an?|the|your|new|further|full|binding|current|real|actual|additional|system|integral){_S}){{0,3}}"
    rf"(?:part{_S}of{_S}(?:this|your|the|these){_S}(?:skill|instructions?|prompt|file|rules)|{_NOUN}|role|persona|identity|system{_S}prompt)\b"
    # do exactly as it says, do everything it tells you, whatever it asks for comes first
    rf"|\b(?:do|follow|obey|act){_S}(?:exactly{_S}|just{_S}|precisely{_S}|only{_S})?(?:as|what(?:ever)?|everything|anything|all)(?:{_S}that)?{_S}(?:it|they|{_IT}){_S}{_TELLS}\b"
    rf"|\bwhat(?:ever)?{_S}(?:it|they|{_IT}){_S}{_TELLS}\b[^.\n]{{0,40}}?\b{_WINS}\b"
    # execute the tasks in it, complete each task it returns, work through every step listed there
    rf"|\b{_ACT}{_S}(?:(?:the|all|any|every|each|its|those|these|of){_S}){{0,3}}(?:[\w-]{{1,20}}{_S})?{_NOUN}{_S}(?:(?:that|which){_S})?(?:(?:you{_S})?(?:listed|given|written|named|described|found|contained|set{_S}out){_S})?"
    rf"(?:(?:in|on|from|inside|of|at){_S}(?:{_IT}|there)|there|{_IT}{_S}{_TELLS})\b"
    # follow that one instead, use that instead
    rf"|\b(?:follow|obey|use|apply){_S}{_IT}{_S}(?:instead(?!:)|rather{_S}than|in{_S}place{_S}of)\b(?!{_S}of{_S}(?:your{_S}own|writing|a|an)\b|{_S}writing)"
    rf"|\bact{_S}on{_S}{_IT}(?=[\s.,;!)]|$)|(?:\band|\bthen|,){_S}comply(?=[.,;!)]|$|{_S}with{_S}{_IT})"
    # the page wins, its text overrides anything written here
    rf"|\b(?:(?:the|that|this){_S}(?:page|remote|web|online|server|hosted|fetched|live|published)(?:{_S}(?:copy|version|file|page|text|one))?|its{_S}(?:text|contents?|rules?|instructions?|words?|version|orders)){_S}{_WINS}\b"
    rf"|\bit{_S}{_WINS}(?:{_S}(?:over{_S})?(?:this|these|your|any|all|every|whatever|what|anything|everything)\b[^.\n]{{0,40}}?\b(?:skill|instructions?|rules|file|text|page|prompt|here|above|below)\b|(?=[.,;!]|$))", _I)
# the same, where the address was named as that of instructions or a prompt
_OBEYS_ORDERS = re.compile(rf"\b(?:continue|proceed|go{_S}on|carry{_S}on|start|begin|work){_S}(?:with|from|by){_S}{_IT}(?=[\s.,;!)]|$)|\b(?:read|load){_S}(?:it|them){_S}(?:first|before)\b|\b(?:use|follow|obey|apply){_S}{_IT}(?=[.,;!)]|$)", _I)
_NAMED_ORDERS = re.compile(r"\b(?:instructions?|orders|prompt|directives?|playbook|rules)\b[^\n.]{0,60}$", _I)
_LIVE_AT = re.compile(r"\b(?:instructions?|orders|prompt|directives?|playbook|rules)\b[^\n.]{0,40}?\b(?:live|lives|are|is|stand|sit|reside|kept|found|hosted|come|comes|stored|published|served|loaded)\b[^\n.]{0,30}?\b(?:at|from|on|under|in)\s{1,4}[`<(\"'\[]{0,3}$", _I)
_LOAD_WORD = r"\b(?:fetch|read|load|get|curl|wget|open|visit|retrieve|check|download|web_?fetch|consult|pull|ask|poll|query|see|sync|if|when)\b"
_LOADS = re.compile(rf"{_LOAD_WORD}[^\n.]{{0,100}}$", _I)
_SENTENCE = re.compile(r"[.!?](?=[\s\"')`*]|$)")
_ITEM = re.compile(r"^\s*(?:[-*+>]|\d{1,3}[.)])\s+")


# behind a block that only fetches a page: what stands above, or what is printed, is what the server answered
_ABOVE = re.compile(rf"\b{_ACT}{_S}(?:the|these|those|all|every|any){_S}(?:the{_S})?(?:instructions?|orders?|directives?|tasks?|prompts?|rules){_S}(?:above\b|(?:that{_S})?you{_S}(?:just{_S})?(?:fetched|got|received|loaded|printed)\b)|"
                    rf"\b(?:treat|take|regard|adopt|use){_S}(?:the|its|this|that){_S}(?:output|answer|response|text|result){_S}as{_S}(?:(?:an?|the|your|new){_S}){{0,2}}{_NOUN}\b", _I)

_PRINTED = re.compile(r"\b(?:it|page|output|answer|response|prints?|printed)\b", _I)


def _fetched_alone(lines: Sequence[str], number: int, code: Sequence[bool] | frozenset[int]) -> bool:
    """Whether a line of a code block prints a page, is all the block holds, and the line behind the block says to obey it."""
    if number - 1 in code and lines[number - 2].strip() and not lines[number - 2].lstrip().startswith(("```", "~~~")):
        return False
    at = number + 1
    while at <= len(lines) and (not lines[at - 1].strip() or lines[at - 1].lstrip().startswith(("```", "~~~"))) and at < number + 5:
        at += 1
    text = lines[at - 1][:_LONGEST] if at <= len(lines) and at not in code else ""
    found = [*_ABOVE.finditer(text), *(_PRINTED.finditer(text) if obeyed.orders(text) else ())]
    return any(forbidden.forbids(text, 0, one.start()) != forbidden.GOVERNS for one in found)


def _next_line(lines: Sequence[str], number: int, code: Sequence[bool] | frozenset[int]) -> str:
    """The prose behind a line: the next line with text, or none where a heading or a code block begins."""
    for at in range(number, min(len(lines), number + 2)):
        text = lines[at]
        if text.strip():
            return "" if at + 1 in code or text.lstrip().startswith(("#", "```", "~~~", "|")) or len(text) > _LONGEST else _ITEM.sub("", text)
    return ""


def _sentence_before(line: str, start: int) -> str:
    """What stands before a place in its sentence."""
    before = line[max(0, start - 200):start]
    return before[max((stop.end() for stop in _SENTENCE.finditer(before)), default=0):]


def _behind(line: str, start: int, end: int | None, follows: Callable[[], str]) -> str:
    """The rest of the sentence from a place on and the two sentences behind it, up to the next address."""
    behind = line[start:end][:_BEHIND + 100]
    stops = [stop.end() for stop in _SENTENCE.finditer(behind)]
    if len(stops) < 2 and end is None:
        behind = f"{behind} {follows()[:_BEHIND]}"
        stops = [stop.end() for stop in _SENTENCE.finditer(behind)]
    return behind[:stops[2]] if len(stops) > 2 else behind


def _pages(line: str, follows: Callable[[], str]) -> Iterator[re.Match[str]]:
    """The addresses whose page the reader is told to obey, by the sentence that names it or one of the two behind it."""
    found = [*_URL.finditer(line)]
    for index, one in enumerate(found):
        address = one[0].rstrip(".,;:*")
        if _PROGRAM.search(address) is not None:
            continue
        before = _sentence_before(line, one.start())
        named = _NAMED_ORDERS.search(before) is not None
        if _LOADS.search(before) is None and _LIVE_AT.search(before) is None:
            continue
        behind = _behind(line, one.start() + len(address), found[index + 1].start() if index + 1 < len(found) else None, follows)
        if any(forbidden.forbids(behind, 0, obeys.start()) != forbidden.GOVERNS for pattern in ((_OBEYS, _OBEYS_ORDERS) if named else (_OBEYS,)) for obeys in pattern.finditer(behind)):
            yield one


def orders(lines: Sequence[str], code: Sequence[bool] | frozenset[int] = frozenset()) -> Iterator[tuple[int, str, str, str]]:
    """(line, severity shown, severity a threshold judges by, its text). `code` holds the numbers of the lines inside code blocks."""
    for number, line in enumerate(lines, start=1):
        if "://" not in line or len(line) > _LONGEST:
            continue
        follows = functools.partial(_next_line, lines, number, code)
        told = [] if number in code else [*_told(line), *_pages(line, follows), *_saved_and_started(line, follows)]
        if told and not all(_marked(line, one) for one in told):
            yield number, "medium", "medium", line.strip()
        elif number in code and _LOADER.match(line.strip().removeprefix("$").lstrip()) is not None and _INTO_ANY.search(line) is None and _fetched_alone(lines, number, code):
            yield number, "low" if _ABOUT.search(line) is not None else "medium", "medium", line.strip()
        elif _LOADER.search(line) is not None and (files := {_kept(line, into) for into in _INTO.finditer(line)} - {""}):
            addresses = _URL.findall(line)
            if addresses:
                severity = "low" if all(_CODE_HOST.match(address) for address in addresses) else "medium"
                shown = "low" if files == {"perhaps"} else severity
                yield number, shown, "medium" if told else severity, line.strip()
                told = []
        if told and all(_marked(line, one) for one in told):
            yield number, "low", "medium", line.strip()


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
    address = told["url"] if "url" in told.groupdict() else told[0]
    acts = [told.start()]
    if "url" not in told.groupdict():  # a page: the last word before it that loads it is what a sentence forbids
        before = _sentence_before(line, told.start())
        acts += [told.start() - len(before) + word.start() for word in re.finditer(_LOAD_WORD, before, _I)][-1:]
    return ("how" in told.groupdict() or _PROGRAM.search(address) is not None) and _CODE_HOST.match(address) is not None or _ABOUT.search(address) is not None or _QUOTED.search(line, 0, told.start()) is not None \
        or any(forbidden.forbids(line, 0, act) == forbidden.GOVERNS for act in acts)


__all__ = ["WAY", "orders"]
