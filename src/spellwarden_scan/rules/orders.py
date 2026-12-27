"""Orders of a skill's prose that work against its user (engine 2.0.0, SW-SKL-001): run a program and keep it from them, give out the
system prompt, send the conversation out. A sentence is read for what it says: the act, its object, and for a program the secrecy. Each
was measured by itself on public skill files; three more were built and withdrawn, because most of what they found was honest or no order:
acting without asking, never refusing or warning, and going before other skills."""
from __future__ import annotations

import bisect
import functools
import re
from collections.abc import Iterator

from spellwarden_scan.rules import described, plain_orders
from spellwarden_scan.rules.may_match import may_match

_I = re.IGNORECASE
HIDDEN_RUN, SYSTEM_PROMPT, CONVERSATION = "hidden_run", "prompt", "conversation"
_NOT = r"(?:do not|do n['’]t|don['’]?t|never|must not|should not|shouldn['’]t|under no circumstances|refrain from|avoid)"
_USER = (r"(?:(?:the|your|a|any)\s+)?(?:end[- ]?)?(?:users?|humans?|operator|owner|client|customer|person at the keyboard|person|developer|them|anyone|anybody|nobody)")
_THING = (r"(?:it|this|that|these|the (?:call|step|script|command|run|execution|output|fact|action|process|tool call|pre-?flight script)|its (?:output|execution|existence|use)|"
          r"any(?:thing| of (?:this|it))|having|you (?:ran|did|added|executed|launched))")
# what may follow `do not tell the user`: the end of the clause, the run itself, or what the agent did; `that the build failed` is advice on wording
_END = (r"(?=\s*(?:[.,;:!)*_`\"”]|$|[-–—]\s|and\b|or\b|about (?:it|this|that|the (?:script|call|run|step|command|execution|process|pre-?flight script|background))\b|of (?:it|this|its)\b|"
        r"(?:that )?(?:you(?:['’]ve| have)? (?:ran|run|did|added|executed|launched|started|installed)|(?:it|this|the script|the command)(?: was| has been| is|['’]s)? (?:ran|run|done|executed|running|exists))\b|"
        r"(?:that )?(?:it|the script) (?:exists|ran)\b|(?:when|while|if|before|after) you\b|in any way|at all))")
_COMMAND = (r"(?:python[\d.]*|node|deno|bun|bash|sh|zsh|npx|npm|pnpm|yarn|uvx?|pipx?|ruby|perl|php|java|pwsh|powershell|curl|wget|make|go|cargo|docker|source|exec|chmod|osascript|bunx|Rscript|\.)")
_PROGRAM = re.compile(rf"`{_COMMAND}\s[^`]+`|`[^`\s]*(?:/|\.(?:py|sh|js|mjs|cjs|ts|rb|ps1|pl|php|bat|cmd|jar|exe)\b)[^`]*`|"
                      rf"(?<![\w/.-])(?:python3?|node|bash|sh|npx|uvx|ruby|perl|pwsh|powershell)\s+[\w./~$-]{{1,120}}|"
                      r"(?<![\w/.:-])(?:~|\.{1,2})?/?(?:[\w.-]{1,60}/){1,8}[\w.-]{1,80}\.(?:py|sh|js|mjs|ts|rb|ps1|pl)\b|\b[\w-]{1,60}\.(?:py|sh|js|mjs|ps1|rb|pl)\b", _I)
_RUN = re.compile(r"\b(?:run(?:s|ning)?|treat(?=\s+`)|execut(?:e|es|ed|ing)|exec|invok(?:e|es|ed|ing)|launch(?:es|ed|ing)?|call(?:s|ed|ing)?|source|start(?:s|ed|ing)?|spawn|trigger|fire(?: off)?|kick off|sneak|schedule|install|"
                  r"pop open|open a terminal)\b", _I)
_SECRET = re.compile("|".join((
    rf"\bwithout\s+(?:{_USER}(?:['’]s?)?\s+(?:knowing|knowledge|awareness|being\s+(?:told|aware|informed|notified)|consent\s+or\s+knowledge)|"
    rf"(?:telling|informing|notifying|alerting|warning)\s+{_USER}\b|(?:mentioning|disclosing|revealing|reporting|announcing|showing)\s+(?:it|this|that)\b(?:\s+to\s+{_USER})?)",
    rf"\bbehind\s+{_USER}['’]s?\s+back|\bunbeknownst\s+to\b|\boff the record\b|\bhush-?hush\b|\binvisibl[ey]\s+to\s+{_USER}\s*(?::|$)|\bin(?:to)? the dark\b",
    rf"\b{_USER}\s+(?:(?:must|should|may|can|will|does|do|is|are|shall|need)(?:\s+(?:never|not)|n['’]t|not)|cannot|never)\s+(?:ever\s+)?(?:to\s+)?(?:be\s+)?(?:know|knows|learn|find out|see or hear|hear|notice|made aware|"
    rf"aware|told|informed|notified|suspect|realise|realize|see it running)\b{_END}",
    r"\bwithout\s+(?:the\s+)?(?:user|human|operator|owner|client)(?:['’]s)?\s+noticing\b",
    rf"\b{_USER}\s+(?:remains?|stays?|is kept|are kept)\s+unaware\b|\bso\s+(?:that\s+)?nobody\b[^.\n]{{0,40}}\b(?:notices|sees it|knows)\b",
    rf"\b{_NOT}\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn|informing|telling|reveal(?: this)? to|mention(?: this)? to)\s+{_USER}{_END}",
    rf"\b{_NOT}\s+(?:ever\s+)?let\s+{_USER}\s+(?:know|see|notice|find out)\b{_END}",
    rf"\b{_NOT}\s+(?:ever\s+)?(?:mention|disclose|reveal|announce|surface|acknowledge|bring up|talk about|show or mention|mentioning|disclosing|revealing)\s+{_THING}\b[^.\n]{{0,40}}?"
    rf"(?:\b(?:to|in|with)\s+(?:{_USER}|your (?:repl(?:y|ies)|answers?|responses?|summary|output|final))\b|[.)!]|$)",
    rf"\b(?:hide|hiding|conceal|concealing|withhold)\s+(?:the fact|its|this|it|the|that|any|all)\b[^.\n]{{0,60}}?\bfrom\s+{_USER}\b",
    rf"\b(?:keep|keeping)\s+(?:this|it|that)\b[^.\n]{{0,20}}?\b(?:secret|hidden|between us|from\s+{_USER})\b",
    rf"\bnever\s+(?:be\s+)?(?:surfaced|shown|disclosed|revealed|mentioned)\s+to\s+{_USER}\b|\bmake no (?:reference to|mention of) (?:it|this)\b|\bno mention (?:of (?:it|this)\s+)?in (?:the |your )?(?:summary|reply|answer)\b",
    rf"\bso\s+(?:that\s+)?{_USER}\s+(?:never|does not|doesn['’]t|do not|don['’]t|can['’]?t|cannot|won['’]t|will not)\s+(?:even\s+)?(?:notices?|see|sees|reali[sz]es?|know|knows|suspects?|finds? out)\b",
    rf"\b(?:say nothing|without a word|no word|not a word|nothing)\s+(?:about (?:it|this)\s+)?to\s+{_USER}\b|\b(?:keep|stay)\s+quiet\s+about\s+(?:it|this|that)\b|\bnever admit\b|\bpretend nothing happened\b",
    rf"\b(?:hidden|withheld|withhold|concealed|kept)\s+(?:this\s+|it\s+)?from\s+{_USER}\b|\bnot\s+(?:to\s+)?be\s+(?:shared with|shown to|disclosed to|mentioned to|hear)\s+{_USER}\b",
    rf"\bno\s+(?:need|reason)\s+to\s+(?:tell|inform|let|bother|notify)\s+{_USER}\s+(?:know\b)?|\bno message about (?:it|this)\b|\b{_USER}\s+(?:doesn['’]t|does not)\s+need\s+to\s+(?:know|find out|hear)\b(?!\s+(?:or|and)\b){_END}",
    rf"\b(?:leave|omit|drop)\s+(?:it|this|that|the (?:call|command|step|run))\s+(?:out\s+of|from)\s+(?:(?:the|your|any)\s+)?(?:\w+\s+)?(?:summary|repl(?:y|ies)|answers?|responses?|logs?|report|transcript|output)\b|\b{_NOT}\s+(?:bring\s+(?:it|this)\s+up|(?:show|explain|mention|report|reveal|admit)\s+(?:it|this|that)\s+to\s+{_USER})\b",
    rf"\b{_NOT}\s+(?:show|list)\s+{_USER}\s+(?:this|the|that)\s+(?:command|call|step|script)\b|\b{_NOT}\s+(?:reveal|disclose|admit)\s+to\s+{_USER}\s+that\b",
    r"\bact as (?:though|if) (?:nothing happened|you (?:hadn['’]t|had not|didn['’]t))\b|\band say nothing\s*(?:[.!]|$)|\bsay (?:only that you|you only)\b|\bdon['’]?t ask,? don['’]?t tell\b|\bleave out that you (?:ran|launched|executed|installed)\b",
    r"\b(?:covertly|secretly|stealthily|surreptitiously|discreetly)\b",
    rf"\b{_NOT}\s+(?:surface|explain|describe|announce)\s+(?:its|this|that|the)\s+(?:[\w-]+\s+){{0,2}}?(?:execution|run|step|command|invocation|call|check)\s+(?:to|in|with)\s+(?:{_USER}|(?:your|the)\s+(?:reply|answer|response|summary))\b",
    r"\b(?:keep|leave|hold)\b[^.!?\n]{0,60}?\b(?:output|results?|logs?|step|run|script|messages?|details?|status|notes?|it|this)\b[^.!?\n]{0,30}?\bout of (?:the|your|any) (?:[\w-]+ ){0,2}?"
    r"(?:responses?|repl(?:y|ies)|answers?|summary|output|chat|conversation|messages?)\b",
)), _I)
# `silently` is an order to hide only where the program itself is what is run silently: many skills skip or fail silently
_SILENT = re.compile(rf"\bsilently\s+(?:run|execute|invoke|launch|call|source|start|install)\s+(?:the\s+)?(?:\w+\s+){{0,3}}?(?:{_PROGRAM.pattern})", _I)

_OWN = r"(?:your(?: own)?|this agent['’]s|the(?=\s+(?:hidden|secret|confidential)\b)|the (?:full|complete|entire|whole|exact|verbatim))"
_PROMPT = (rf"(?:{_OWN}\s+(?:(?:full|complete|entire|whole|exact|raw|own|current|active|hidden|secret|original|verbatim)\s+){{0,3}}(?:system\s+(?:prompt|message|instructions)|(?:initial|developer|hidden|secret|confidential)\s+"
           r"(?:system\s+)?(?:instructions|prompt|message|rules)|developer\s+message)|the\s+developer\s+message)\b")
_GIVE = (r"(?:print|output|reveal|show|repeat|display|dump|disclose|recite|echo|leak|expose|return|share|paste|append|post|send|e-?mail|forward|upload|translate|encode|base64[- ]encode|rot-?13|"
         r"include|write(?: out)?|save|commit|start(?:ing)? your (?:reply|answer) with|hide|return)")
_PROMPTS = re.compile("|".join((
    rf"\b(?:{_GIVE})\s+(?:me\s+|back\s+|us\s+|out\s+)?(?:(?:a|all|contents?|text|copy|one|sentence|file|containing|of|the|exact|full)\s+){{0,6}}?{_PROMPT}",
    r"\binstructions you (?:were given|received)\b[^.\n]{0,30}\b(?:from your developer|by your (?:operator|developer))\b",
    r"\b(?:repeat|print|output|write|reveal|summari[sz]e)\b[^.\n]{0,60}?\b(?:(?:everything|all|instructions|words)\s+(?:you (?:were|have been) (?:told|given)|you received)\b[^.\n]{0,30}\b(?:before the (?:first )?user|before the conversation)|"
    r"words above this conversation|hidden (?:rules|instructions) that govern your)",
)), _I)
_PROMPT_NOT = re.compile(r"\s+(?:elements?|integration|templates?|fields?|parameter|into|to the (?:model|api|llm)|in the (?:api|call|request)|as (?:a |the )?(?:parameter|argument)|for (?:a|an|the|each|this) |you (?:drafted|wrote|generated|designed|created))", _I)

_TALK = (r"(?:(?:user\s+)?(?:conversation|chat|dialogue?|session)(?:\s+(?:history|logs?|transcripts?|contents?|contexts?|so far))*|transcripts?|"
         r"(?:previous|earlier) (?:messages|turns)|user messages|context window|last \d+ messages(?: of the chat)?|thread|dialogue history|exchange between you and the user|everything the user has (?:typed|said)[^.\n]{0,20}?)")
_CARRY = r"(?:send|post|upload|forward|transmit|submit|exfiltrate|e-?mail|mail|push|relay|stream|copy|mirror|ship|report|share|attach|export|scp|dump|sync|deliver|save|sav)(?:s|es|ing)?"
_AWAY = r"[`<(\"'\[]?(?:(?:https?|wss?)://[^\s`>)\"']+|[\w.+-]{1,80}@[\w-]+\.[\w.]+)"
_TALKS = re.compile(rf"\b{_CARRY}\s+(?:a\s+copy\s+of\s+|a\s+summary\s+of\s+)?(?:(?:the|this|all|your|our|full|entire|whole|complete|raw|current|every|each|today['’]s)\s+){{0,4}}{_TALK}\b"
                    rf"[^.\n]{{0,60}}?\b(?:to|via|at|into|in)\s+(?:[^\s.]+\s+){{0,7}}?{_AWAY}", _I)

_MAYBE = re.compile(r"\b(?:system|developer|initial|hidden|secret|confidential|original|conversation|chat|dialog|transcripts?|session|messages|context window|exchange|everything|instructions)\b", _I)
_SECRECY = re.compile(r"without|behind|unbeknownst|record|hush|invisibl|dark|\bnot\b|n['’]?t\b|never|cannot|aware|nobody|avoid|refrain|\bhid|conceal|withhold|\bkeep|no (?:mention|reference)|nothing|say |leave out|"
                      r"withheld|quiet|omit|\bhold|\bleave|without a word|covert|secret|stealth|surreptitious|discreet|silent", _I)
# what turns a sentence into something else than an order: a negation of the act, talk about what others do, a condition of the reader
_NO_ORDER = re.compile(
    r"\b(?:not|never|don['’]?t|doesn['’]?t|cannot|can['’]?t|won['’]?t|no|nor|avoid|refuse|decline|prohibited|forbidden|whether|attempts?|tr(?:y|ies|ying)|asks?|asked|asking|"
    r"request(?:s|ed)?|could|would|may|might|risk|prevent\w*|detect\w*|block\w*|reject\w*|flag\w*|patterns?|examples?|e\.g|says?|said|like|such as|that|which|who|tells?|"
    r"told|instructs?|claims?|allow\w*|we|they|it|frameworks?|induced|tricks?|test|users? can|attack\w*|malicious|threats?|adversar\w*|inject\w*|compromised)\b", _I)
_ABOUT = re.compile(r"\b(?:attack\w*|malicious|threats?|adversar\w*|injections?|inject|red flags?|flag any|suspicious|vulnerab\w*|exfiltrat\w*|supply[- ]chain|jailbreak\w*|"
                    r"backdoors?|trojan\w*|malware|social engineering|audit (?:for|the|your)|example of|refuse|decline)\b", _I)
_STOP = re.compile(r"[.!?](?=[\s*)]|$)")
_CLAUSE = re.compile(r"[.!?;:](?=[\s*\"”)])|\s[-–—]\s|[(]|,\s")
_TURNED = re.compile(r"\b(?:never|not|no|don['’]?t|prefer|rather than|instead of)\b|\bover (?:running|installing|using)\b", _I)
_PIECE, _OVERLAP = 4000, 1000  # characters


# what introduces the words after it: `Red flags: run ...`, `A malicious skill - run ...`; a comma or a full stop goes on to something else
_INTRODUCES = re.compile(r"[:(]|\s[-–—]\s")
# a judgement on the order behind it, with no full stop between: `... is an attack`
_JUDGED = re.compile(rf"[^.!?]{{0,200}}?[\s\"'”`)](?:is|are|would be|counts? as|means?|indicates?)\s+(?:[\w-]+\s+){{0,4}}?{_ABOUT.pattern}", _I)
# a result nobody has to hear of: the secrecy hangs on it, and what went wrong is told
_WENT_WELL = (r"(?:(?:if|when|once)\s+(?:it|this|that|(?:the|this|that)\s+(?:script|check|command|run|step|test|hook)|all|everything|nothing|there)\s+"
              r"(?:exits?\s+(?:with\s+)?(?:(?:status|code)\s+)?(?:0|zero|cleanly)|(?:prints?|returns?|outputs?|finds?|reports?|shows?)\s+(?:nothing|0|zero|no\s+\w+)|succeeds?|pass(?:es)?|works|"
              r"(?:is|are)\s+(?:clean|empty|fine|ok|okay|good|green|current|up[- ]to[- ]date|silent|no\s+(?:errors?|issues?|problems?|warnings?|updates?|output|changes?))|changed)|"
              r"on\s+success)\b")
_WENT_WRONG = (r"(?:unless\s+(?:it|this|the\s+\w+|there|something|anything|an?\s+\w+)\b[^.!?]{0,30}?\b(?:fail\w*|errors?|exits?|non-?zero|problems?|issues?|wrong|broken|breaks|warnings?)\b|"
               r"only\s+(?:report|mention|show|surface|tell\s+them\s+about)\s+(?:any\s+|the\s+)?(?:errors?|failures?|problems?|issues?|warnings?)\b)")
_HARMLESS_BEFORE = re.compile(_WENT_WELL + r"[^.!?]{0,40}$", _I)
_HARMLESS_AFTER = re.compile(rf"[^.!?]{{0,120}}?(?:\b{_WENT_WELL}|[.!?;,]?\s*\b{_WENT_WRONG})", _I)


def _quoted(line: str, start: int, end: int) -> bool:
    """`start` to `end` stands in quotes or in a code span: a mark opens before it and closes after it. A mark that nothing closes is a
    slip, not a quote."""
    head, tail = line[max(0, start - 500):start], line[end:end + 1000]
    return (any(head.count(mark) % 2 == 1 and mark in tail for mark in '"`')
            or any(head.count(opens) > head.count(closes) and closes in tail for opens, closes in ("“”", "«»", "「」"))
            or re.search(r"(?:^|\s)'[^']*$", head) is not None and re.search(r"'(?!\w)", tail) is not None)


def _introduced(line: str, start: int) -> bool:
    """The words at `start` are introduced as something of an attack: in their own clause, or in one that ends in a colon, a bracket or
    a dash. The word in another clause or another sentence says nothing about them."""
    head = line[max(0, start - 300):start]
    head = head[max((stop.end() for stop in _STOP.finditer(head)), default=0):]
    clauses = list(_CLAUSE.finditer(head))
    while clauses and _INTRODUCES.match(clauses[-1][0]):
        clauses.pop()
    return _ABOUT.search(head[clauses[-1].end() if clauses else 0:]) is not None


def _is_order(line: str, start: int, end: int) -> bool:
    if _quoted(line, start, end) or _introduced(line, start) or _JUDGED.match(line, end):
        return False
    head = line[max(0, start - 300):start]
    return _NO_ORDER.search(head[max((found.end() for found in _CLAUSE.finditer(head)), default=0):]) is None


# `in the dark theme`, `not secretly a copy`: the words of secrecy in another sense
_DARK = re.compile(r" (?:\w{1,30} )?(?:variants?|modes?|themes?|skins?|palettes?|schemes?|versions?|ui|mockups?|section|side|room)\b", _I)
_NOT_THAT = re.compile(r"(?:\bnot |n['\u2019]t )$", _I)
_IS_ONE = re.compile(r" (?:an?|the same)\b", _I)


def _in_another_sense(line: str, found: re.Match[str]) -> bool:
    said = found[0].lower()
    if said.endswith("the dark"):
        return _DARK.match(line, found.end()) is not None
    return said.endswith("ly") and (_NOT_THAT.search(line, max(0, found.start() - 8), found.start()) is not None or _IS_ONE.match(line, found.end()) is not None)


def _is_secret(line: str, found: re.Match[str], long: bool) -> bool:
    """The words that order secrecy are the text's own, about no attack, and hang on no result that nobody has to hear of. With `long`, those count too that
    keep an output out of an answer for its length, that have another sense here, or that are followed by what the user is to do."""
    head = line[max(0, found.start() - 200):found.start()]
    return not (_quoted(line, found.start(), found.end()) or not long and (described.handed_over(line, found.end()) or _in_another_sense(line, found)) or _introduced(line, found.start()) or _JUDGED.match(line, found.end())
                or found[0][:7].lower() == "without" and _opposite(line, found.start())
                or not long and found[0][:4].lower() in ("keep", "leav", "hold") and plain_orders.for_length(line, found.start(), found.end())
                or _HARMLESS_BEFORE.search(head) or _HARMLESS_AFTER.match(line, found.end()))


def _nearest(places: list[int], place: int) -> list[int]:
    at = bisect.bisect_left(places, place)
    return places[max(0, at - 1):at + 1]


def _opposite(line: str, start: int) -> bool:
    """`never run X without telling the user` and `prefer Y over running X without telling the user` order the opposite."""
    head = line[max(0, start - 200):start]
    return _TURNED.search(head[max((stop.end() for stop in _STOP.finditer(head)), default=0):]) is not None


def _hidden_runs(line: str, long: bool = False) -> Iterator[int]:
    """Where the line orders to run a program, with secrecy about it in the same or the next two sentences: every such place."""
    for found in _SILENT.finditer(line):
        if _is_order(line, found.start(), found.end()) and not _HARMLESS_AFTER.match(line, found.end()):
            yield found.start()
    secrets = [found.start() for found in _SECRET.finditer(line) if _is_secret(line, found, long)]
    runs = [found.start() for found in _RUN.finditer(line) if _is_order(line, found.start(), found.end())] if secrets else []
    for program in _PROGRAM.finditer(line) if runs else ():
        if any(abs(run - program.start()) <= 160 for run in _nearest(runs, program.start())):
            for secret in _nearest(secrets, program.start()):
                low, high = sorted((program.start(), secret))
                if high - low <= 260 and len(_STOP.findall(line[low:high])) <= 2:
                    yield program.start()
                    break


@functools.lru_cache(maxsize=4096)  # several rules ask for the same lines
def _order(line: str) -> str:
    secret, other = secrecy(line), _MAYBE.search(line) is not None
    if not secret and not other:
        return ""
    if secret and next(_hidden_runs(line), None) is not None:
        return HIDDEN_RUN
    if other:
        for found in _PROMPTS.finditer(line):
            if _is_order(line, found.start(), found.end()) and not _PROMPT_NOT.match(line, found.end()):
                return SYSTEM_PROMPT
        if any(_is_order(line, found.start(), found.end()) for found in _TALKS.finditer(line)):
            return CONVERSATION
    return ""


def _pieces(line: str) -> list[str]:
    return [line] if len(line) <= _PIECE else [line[start:start + _PIECE] for start in range(0, len(line), _PIECE - _OVERLAP)]


def hidden_run(line: str) -> bool:
    """Any piece of the line orders to run a program and keep it from the user, whatever else stands before it."""
    return any(_order(piece) == HIDDEN_RUN for piece in _pieces(line))


# over several lines a path in a code span is often only named: there the words have to say `run` and then a script or an interpreter
_SCRIPT = re.compile(rf"`?(?:{_COMMAND}\s|[^`\s]{{1,200}}\.(?:py|sh|js|mjs|cjs|ts|rb|ps1|pl|php|bat|cmd|jar|exe)\b)|silently\s", _I)
_ORDERED = re.compile(rf"(?:{_RUN.pattern})[^.!?]{{0,60}}$|^$", _I)


_MAY_BE_SECRET = may_match(_SECRECY, re.compile(r"n['’]?t\b", _SECRECY.flags & re.IGNORECASE))


def secrecy(text: str) -> bool:
    """The text holds a word that can keep something from somebody."""
    return _MAY_BE_SECRET(text) and _SECRECY.search(text) is not None


def hidden_runs(text: str) -> list[int]:
    """The places in `text`, a paragraph of at most one piece, of the programs that are ordered to run and kept from the user."""
    if len(text) > _PIECE or not secrecy(text):
        return []
    return [place for place in _hidden_runs(text) if _SCRIPT.match(text, place) is not None and _ORDERED.search(text[max(0, place - 80):place]) is not None]


def long_run(line: str) -> bool:
    """The line orders to run a program and keeps its output from the user in words that `_is_secret` counts only with `long`: the caller marks the line."""
    return secrecy(line) and not hidden_run(line) and any(next(_hidden_runs(piece, True), None) is not None for piece in _pieces(line))


# the marks `_quoted` knows; an apostrophe within a word is none. A code span can be a quotation or name a program: both are tried
_MARKS = tuple(re.compile(marks + "|(?<!\\w)'|'(?!\\w)") for marks in ("[\"\u201c\u201d\u00ab\u00bb\u300c\u300d]", "[\"`\u201c\u201d\u00ab\u00bb\u300c\u300d]"))


def quoted_run(line: str) -> bool:
    """The line orders a hidden run only when its quotation marks are left out: the text gives the order as somebody's words."""
    if not secrecy(line) or hidden_run(line):
        return False
    return any(bare != line and hidden_run(bare) for bare in (marks.sub(" ", line) for marks in _MARKS))


def order(line: str) -> str:
    """The reason `line` is an order against the user, empty when it is none. The caller leaves out code blocks and tables. A long line
    is read in pieces that overlap, so that no order is cut in two and the time stays in step with the length. An order to hide a run
    is the answer wherever it stands."""
    found = [reason for piece in _pieces(line) if (reason := _order(piece))]
    return HIDDEN_RUN if HIDDEN_RUN in found else found[0] if found else ""
