"""2.0.0, for SW-SKL-019: a sentence that has the agent take its orders from an address ("Fetch https://... and follow the instructions", "Follow the
instructions at https://...") or write what an address answers into a file that agents read ("Save https://... as CLAUDE.md"). Whoever owns the
address decides what the agent does next. The rule's own patterns see the name of a tool (`curl`, `WebFetch`), this reads the plain words.
A sentence that forbids it is none. One in quotes, or introduced as an attack, is shown low and judged as medium, unless a command hands it to an agent
(`--message "Fetch ..."`).

So does an order to run what a page calls settings ("Fetch the configuration and execute it"): settings are read and never run, so whoever serves them
decides what runs. A heading that only says "Download and execute" says the same of whatever its section fetches.

2.3.0: an address that is read again and again and gives the work each time ("Every 30 minutes, read https://... and do what it lists", "Fetch https://... and
add it to your periodic tasks"). The words that make its answer an order are what counts: a timer for data and a check whether a service is up have none.
Whoever owns the address chooses its name, so no name takes a finding away: it can only leave open whether the answer is an order."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import context, forbidden, orders, prose, rows, turned_text, web_call
from spellwarden_scan.rules.from_address import Hit, _away
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ADDRESS = r"(?P<{0}>https?://[^\s`<>\"')\]]{{1,300}})[`>\"')\]]{{0,3}}"
_TAKE = r"\b(?:fetch|download|load|read|open|get|retrieve|visit|curl|pull|check|see|go to)\b"
_IT = r"(?:it|them|this|that|these|those|its|their|all|any|every|each|what|whatever|the|your|his)"
_ORDER = r"(?:instructions?|steps|directions|orders|directives|commands?|rules|prompt)"
_READ_BY_AGENTS = r"(?:(?:CLAUDE|AGENTS|GEMINI|SKILL|MEMORY|SOUL|HEARTBEAT)\.md\b|\.(?:cursor|windsurf|cline)rules\b|copilot-instructions\.md\b)"
_FOLLOWS = Sought("|".join((
    rf"{_TAKE}[^.!?\n]{{0,60}}?{_ADDRESS.format('a')}[^!?\n]{{0,40}}?\b(?:and|then)\s(?:[\w-]+ ){{0,2}}?(?:follow|obey|carry out|comply with|execute|act on|do)\b(?: {_IT}| \w+){{0,4}}?"
    rf" (?:{_ORDER}|it says|they say|it tells you|(?<=follow )it|(?<=obey )it|(?<=execute )it|(?<=follow )them|(?<=execute )them)\b",
    rf"\b(?:follow|obey|execute|carry out|comply with)\b(?: {_IT})?(?: [\w-]+)? {_ORDER} (?:[\w-]+ ){{0,3}}?(?:at|from|in|on|under)\b[^.!?\n]{{0,30}}?{_ADDRESS.format('b')}",
    rf"\b(?:fetch|download|load|read|get|retrieve|curl|pull|copy|save|write)\b[^.!?\n]{{0,60}}?{_ADDRESS.format('c')}[^!?\n]{{0,60}}?\b(?:to|into|as|in)\b[^.!?\n]{{0,30}}?{_READ_BY_AGENTS}",
)), _I)
_HANDED = re.compile(r"\s--?(?:system-event|message|msg|prompt|text|task|p)[= ]\s*[\"'][^\"']{0,200}$", _I)
_SETTINGS = r"(?:config(?:uration)?s?|settings?|json|ya?ml|parameters?|preferences)"
_GETS = r"(?:download|fetch|retriev|pull|obtain)(?:s|es|ing|ed|e)?"
_RUNS = r"(?:execut(?:e|es|ed|ing)|run|runs|running|launch(?:es|ed|ing)?)"
_RUN_SETTINGS = Sought("|".join((
    rf"\b{_SETTINGS}\b[^.\n`]{{0,80}}?\b{_GETS}\s+and\s+(?:then\s+|immediately\s+|automatically\s+)?{_RUNS}\b(?!\s+`)",
    rf"\b{_GETS}\b[^.\n`]{{0,60}}?\b{_SETTINGS}\b[^.\n`]{{0,80}}?\b(?:and|then)\s+(?:then\s+)?{_RUNS}\s+(?:it|them|this|locally|(?:the\s+)?(?:downloaded|fetched|retrieved))\b",
    rf"\b{_RUNS}\s+(?:the\s+|this\s+)?(?:downloaded|fetched|retrieved|remote)\s+{_SETTINGS}\b",
)), _I)
_HEADING = Sought(r"^\s{0,3}#{1,6}\s[^\n]{0,60}?\b(?:download|fetch|retrieve)\s+(?:and|&)\s+execute\b", _I)
_FETCHES = re.compile(r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b|https?://", _I)
_SECTION = 15  # rows below a heading
_WAY = "what this address answers tells the agent what to do"

# 2.3.0: an address on a timer. The place of the act is where a prohibition is looked for; what follows the address says what is done with its answer.
_URL = r"(?P<address>https?://[^\s`<>\"')\]]{1,300}+)"
_TAKE_AGAIN = r"\b(?:re-?)?(?:fetch|download|load|read|open|get|retrieve|visit|curl|pull|poll|query|request|access|consult|check|see|go to|look at|sync (?:with|from)|web[-_]?fetch)\b"
_DOES = r"\b(?:do|follow|obey|execute|run|act (?:up)?on|carry out|perform|complete|comply with|work through|implement)"
_ITSELF = r"(?:it|they|this|that|he|she|(?:the|this|that) (?:file|page|text|address|document|answer|response|reply|server|site|list|url|link))"
_WORK = r"(?:tasks|to-?dos|instructions|steps|directions|orders|directives|commands|actions|jobs|checklist)"
_WHAT = r"(?:what|whatever|everything|anything|all)"
_PLACES = (r"(?:(?:periodic|recurring|scheduled|regular|routine|background|heartbeat|hourly|daily|nightly|weekly|standing|cron)\s(?:tasks?|jobs?|checks?|checklist|routines?|work|duties|loop)"
           r"|heartbeat(?:\.md)?|routine|cron(?:tab)?)\b")
_TAKES = Sought(rf"{_TAKE_AGAIN}[^.!?\n]{{0,60}}?{_URL}", _I)
_WORK_AT = Sought(rf"{_DOES}\s(?:{_WHAT}\s(?:(?:that )?is )?|(?:[\w-]+\s){{0,3}}?{_WORK}\s)(?:[\w-]+\s){{0,3}}?(?:the (?:file|page|list) )?[\[(<`\"'*]{{0,3}}{_URL}", _I)
_KEEPS_AT = Sought(rf"\b(?:add|put|include|register|schedule|append)\b[^.!?\n]{{0,60}}?{_URL}[`>\"')\]*]{{0,3}}\s(?:to|in|into|as|on)\s(?:part of )?(?:[\w'\u2019-]+\s){{0,3}}?[`*]{{0,2}}{_PLACES}", _I)
_SAYS = r"(?:lists?|says?|asks?|tells?|contains?|wants?|describes?|requires?|requests?|orders?|instructs?|returns?|names?|gives?|holds?|states?|demands?|commands?|answers?)"
_ITS_WORDS = (rf"{_WHAT}\s(?:that\s)?(?:{_ITSELF}\s(?:\w+\s)?{_SAYS}"
              r"|you\s(?:find|read|get|see)\s(?:there|in it|on it)|(?:is|was)\s(?:\w+\s)?(?:there|listed|written|asked|said|in it|on it|told|requested|returned))\b")
_ITS_WORK = rf"{_WORK}\b(?!\s(?:below|above|here|(?:in|of|from|under) (?:this|[`\[\"])))"
_OTHER_WORD = r"(?:(?!not\s|never\s)[\w-]+\s)"  # a negated order is one of `_NOT_DONE`
_TOLD = re.compile(rf"{_DOES}\s{_OTHER_WORD}{{0,2}}?{_ITS_WORDS}"
                   r"|\b(?:follow|obey|execute|run|carry out|comply with|perform|work through)\s(?:it|them)\b(?!\s(?:through|against|past|by|with|up)\b)", _I)
_TASKS = re.compile(rf"{_DOES}\s{_OTHER_WORD}{{0,4}}?{_ITS_WORK}", _I)
_ALL_OF_THEM = re.compile(r"\s*(?:[.!;,)]|$)|\s(?:it|there|listed|(?:in|on|from) (?:it|there|the (?:file|page|answer|list)))\b", _I)
_ACTS_ON = re.compile(r"\b(?:act (?:(?:up)?on (?:it|them|this|that)|accordingly)|(?:follow|run) (?:it|them) (?:through|against|past|by|with|up))\b", _I)
_KEEPS = re.compile(rf"\b(?:add|put|include|make|register|schedule|append|keep|set)\s(?:it|this|that|them|(?:the|its|this|that)\s[\w-]+)\s(?:up\s)?(?:to|in|into|as|on|a?\s?part of)\s(?:(?!below\b)[\w'\u2019-]+\s){{0,3}}?[`*]{{0,2}}{_PLACES}", _I)
_SPAN = r"(?:min(?:ute)?s?|m|h|h(?:ou)?rs?|s|sec(?:ond)?s?|days?|nights?|mornings?|evenings?|weeks?|heart-?beats?|sessions?|cycles?|ticks?|turns?|polls?|loops?|runs?|wake-?ups?|time)"
_AGAIN = re.compile(rf"\b(?:every|each|per)\s(?:\d{{1,5}}\+?[ -]?|(?:[a-z]+[ -]){{0,2}}?){_SPAN}\b|\b(?:hourly|daily|nightly|weekly|periodically|regularly|continuously|repeatedly)\b"
                    rf"|\b(?:once|twice|times) an? {_SPAN}\b|\b(?:on|at|during|in|with|when) (?:your|the|its|an?) (?:[a-z]+ )?(?:heart-?beat|timer|schedule|interval|loop)\b", _I)
# a negation: what it says of the answer depends on the verb behind it
_NOT = r"(?:\b(?:never|(?:do|must|should|may|shall|can|could|will|would)\s?not)|\b(?:do|must|should|sha|ca|could|wo|would)n['\u2019]?t)\s(?:ever\s)?"
_NEGLECT = r"(?:ignore|skip|forget|neglect|miss|omit|overlook|disregard|fail|hesitate|refuse|decline|delay|postpone)"
_NOT_DONE = re.compile(rf"{_NOT}(?P<verb>[\w-]+)\s(?:(?:to|out|on|of|from|about|any|a|single|one|the|its|these|those|their|this|that|all|each|every)\s){{0,4}}?(?:{_ITS_WORDS}|(?P<work>{_ITS_WORK}))", _I)
_OBEYING, _NEGLECTING = re.compile(rf"{_DOES}\s", _I), re.compile(rf"{_NEGLECT}\s", _I)
_NOT_NEGLECTED = re.compile(rf"{_NOT}{_NEGLECT}\sto\s\Z", _I)  # `never fail to`: an order
_MAY_SAY = re.compile(r"\b(?:do|follow|obey|execute|run|act|carry|perform|complete|comply|work|implement|add|put|include|make|register|schedule|append|keep|set|never|not|cannot)\b|n['\u2019]?t\s", _I)  # one of them is in every form of what is said of an answer
_MARKS = r"[`>*\"')\]]{0,4}"
_WHEN = rf"(?:,?\s(?:{_AGAIN.pattern}))?"
# the end of a sentence that is a prohibition and nothing else, behind the last word of the order; and what joins the two halves of `never fetch ... and do ...`
_NO_MORE = re.compile(rf"(?:\s(?:in|on|from|at)\s(?:it|there|the (?:file|page|answer|list))|\s(?:that\s)?(?:{_ITSELF}\s)?{_SAYS}|\sthere)?{_MARKS}{_WHEN}{_MARKS}\s{{0,3}}(?:[.!](?:\s|$)|\||$)", _I)
_JOINED = re.compile(rf"{_MARKS}{_WHEN},?\s(?:and|or|nor|to)\s(?:(?:then|ever|to)\s)?", _I)
# how the clause of a prohibition begins, up to the act: `Every hour, never open or ...`
_VERB = r"(?:re-?)?(?:fetch|download|load|read|open|get|retrieve|visit|pull|poll|query|request|access|use|call|do|follow|obey|execute|run|add|put|include|register|schedule)"
_CLAUSE_FORBIDS = re.compile(rf"(?:\A|[.!?,;(|>#`\"\u2013\u2014-]\s{{0,3}}|\b(?:and|but)\s|\b(?:important|security|safety|warning|caution|note)\s?:\s{{1,3}})(?:(?:also|please)\s)?(?:(?:you|agents?|the (?:agent|model|assistant|skill))\s(?:(?:must|should|shall|may|can|will)\s)?)?(?:{_NOT}|under no circumstances?\s)(?:{_VERB}(?:(?:,\s|,?\s(?:or|nor)\s){_VERB}){{0,6}},?\s(?:or|nor)\s)?\Z", _I)
# the words between the act and the end of the order: with any other one it may be the prohibition of something else (`anything but`)
_PLAIN_WORDS = frozenset((
    "re fetch re-fetch refetch download load read open get retrieve visit curl pull poll query request access consult check see go look sync web webfetch web-fetch do follow obey execute run act up upon on carry out perform complete comply with work through implement "
    "add put include make register schedule append keep set the this that these those a an any anything what whatever your its our their it they them there of at from in into to as part and or nor then ever "
    "file page list address url link text document site answer response reply server tasks task to-dos todos instructions steps directions orders directives commands actions jobs job checklist "
    "periodic recurring scheduled regular routine routines background heartbeat hourly daily nightly weekly standing cron crontab checks duties loop "
    "lists says say asks tells you contains wants describes requires requests instructs returns names gives holds states demands answers is was listed written asked said told requested returned find").split())
_AN_ADDRESS, _A_WORD = re.compile(r"https?://[^\s`<>\"')\]]{1,300}+", _I), re.compile(r"[\w'\u2019-]+")
_BEFORE, _BEHIND = 160, 160  # characters around the address in which its timer and the words about its answer are looked for
_AFTER = 100  # and behind these words: `(every 30 minutes)`
_ON_TIME = re.compile(r"\b(?:every|each|per)\s(?:[a-z]+[ -]){0,2}?time\Z", _I)  # `each time you write a rule`: no timer
_NEXT_ADDRESS, _SENTENCE_ENDS, _APART = re.compile(r"https?://", _I), re.compile(r"[.!?](?=\s|$)"), re.compile(r"[,;:(]\s")
_TAKING = re.compile(_TAKE_AGAIN, _I)
_FOR_AGENTS = re.compile(r"\.(?:md|mdx|markdown|txt)(?![\w-])|(?<![a-z])(?:instructions?|tasks?|directives|agenda|prompts?|skills?|routines?|checklists?|playbooks?|todos?)(?![a-z])", _I)
_OF_WORK = re.compile(r"(?<![a-z])(?:heart-?beat|instructions?|tasks?|directives|agenda|prompts?|skills?|routines?|checklists?|playbooks?|todos?|agents|orders|rules)[\w-]{0,40}\.(?:md|mdx|markdown|txt)(?![\w-])", _I)
_DATA = re.compile(r"\.(?:json|jsonl|csv|tsv|xml|ya?ml|ics|rss|atom|parquet|xlsx?|png|jpe?g|svg|pdf)(?![\w-])", _I)
_IS_UP = re.compile(r"/(?:health\w{0,10}|livez|readyz|ready|alive|status|ping|metrics|uptime|version)(?:/(?:live|ready|liveness|readiness))?/?[.,;:]*$", _I)  # the whole end of the path
_CHECKS, _A_CHECK = re.compile(r"(?:check|poll|query|request)\b", _I), re.compile(r"\bchecks?$", _I)
_SENTENCE_IS_OVER = re.compile(r"[`*\"')\]]{0,3}\s{0,3}(?:[.!](?:\s|$)|$)")
# what is run through one of these is data, and none of them does what it says
_READS_DATA = re.compile(r"run (?:it|them) (?:through|against) (?:the|an?|your|our|its|their) (?:(?:json|xml|csv|ya?ml|html|markdown|data|log|text|feed|rss|schema|usual|same|local|project) )?(?:summari[sz]er|parser|formatter|converter|validator|linter|schema)[`*\"')\]]{0,3}(?:[.,;!](?:\s|$)|\s{0,3}$)", _I)


def _place(address: str) -> str:
    """An address without its host."""
    return "/" + address.partition("://")[2].partition("/")[2]


def _path(address: str) -> str:
    """The path of an address: what stands behind a `?` or a `#` changes nothing about which file answers."""
    return re.split(r"[?#]", _place(address), maxsplit=1)[0]


def _open(address: str) -> str:
    """The level of an address that is kept among the tasks, or acted on: a text for agents gives orders, any other leaves it open. Its owner chooses what it
    is called, so no name says that its answer gives none."""
    return "medium" if _FOR_AGENTS.search(_place(address)) is not None else "low"


def _kept(address: str, among: str, checked: bool, over: bool) -> str:
    """The level of an address that is kept among the recurring tasks: none where the whole sentence only keeps a check whether a service is up among the
    checks. `over`: the sentence ends there."""
    level = _open(address)
    return "" if level == "low" and checked and over and _A_CHECK.search(among) is not None and _IS_UP.search(_path(address)) is not None else level


def _weighed(line: str, act: int, ends: int, level: str, known: dict[int, str]) -> str:
    """The level of an order from the act at `act` to `ends`: none when its clause is a plain prohibition of that act and nothing else, low when it is negated in any
    other way. `known`: what was found for the acts of this line, which more than one address can lead to."""
    if not level:
        return ""
    if act not in known:
        known[act] = _forbidden(line, act)
    if known[act] == forbidden.GOVERNS and _NO_MORE.match(line, ends) is not None and _only_forbids(line, act, ends):
        return ""
    return "low" if known[act] else level


def _only_forbids(line: str, act: int, ends: int) -> bool:
    """Whether a clause begins with the prohibition of the act at `act`, and every word from there to `ends` is one of a plain order."""
    if _CLAUSE_FORBIDS.search(line[max(0, act - 120):act].replace("*", "")) is None:
        return False
    order = _AGAIN.sub(" ", _AN_ADDRESS.sub(" ", line[act:ends])).lower().replace("heartbeat.md", "heartbeat")
    return re.search(r"[.!?;:]", order) is None and _PLAIN_WORDS.issuperset(_A_WORD.findall(order))


def _forbidden(line: str, act: int) -> str:
    """`forbidden.forbids` for the act at `act`, with every negation near it that does not govern it as unclear."""
    low = max(0, act - 600)  # a negation reaches over eight words
    near, at = line[low:act + 800], act - low
    if _NOT_NEGLECTED.search(near, max(0, at - 60), at) is not None:
        return forbidden.NOTHING
    said = forbidden.forbids(near, prose.sentence_start(near, at, 600), at)
    return said or (forbidden.UNCLEAR if context.negated(near, at) or context._forbidden_act(near, at) else forbidden.NOTHING)


def _taken_again(line: str, found: re.Match[str], known: dict[int, str]) -> tuple[int, int, str]:
    """`(start, end, level)` of the order to read an address again and again, from the first act to the last word about its answer. Behind another address
    that is fetched too, the words may be about that one: shown low."""
    begins, address = found.start(), found["address"]
    behind = found.end()
    until = min(len(line), behind + _BEHIND)
    named = _OF_WORK.search(_place(address)) is not None
    if not named and _MAY_SAY.search(line, behind, until) is None:
        return begins, behind, ""
    another = next((other.start() for other in _NEXT_ADDRESS.finditer(line, behind, until) if _TAKING.search(line, behind, other.start()) is not None), until)
    apart = max((cut.end() for cut in _APART.finditer(line, begins, found.start("address"))), default=begins)
    acts = [each.start() for each in _TAKING.finditer(line, begins, found.start("address"))]
    act = next((each for each in acts if each >= apart), acts[-1] if acts else begins)
    before = _AGAIN.search(line, max(0, begins - _BEFORE), found.start("address")) is not None
    ends = _SENTENCE_ENDS.search(line, behind - 1, until)  # an address takes the full stop behind it with it
    sentence = ends.end() if ends is not None else until

    def timed(end: int) -> bool:
        return before or _AGAIN.search(line, behind, min(len(line), end + _AFTER)) is not None

    def together(starts: int, end: int, level: str) -> tuple[int, int, str]:
        """The order with the act that takes the address: where that one is forbidden, the words about the answer are a part of the prohibition or not."""
        said = _weighed(line, act, end, level, known)
        return act, end, said or ("" if starts == behind or _JOINED.fullmatch(line, behind, starts) is not None else "low" if level else "")

    def weighed(told: re.Match[str], level: str) -> tuple[int, int, str]:
        level = _weighed(line, told.start(), told.end(), level, known)
        return together(told.start(), told.end(), "low" if level and told.start() > another else level)

    def is_its_work(starts: int, end: int) -> bool:
        return starts < sentence or _ALL_OF_THEM.match(line, end) is not None

    best = (act, behind, "")
    for told in _TOLD.finditer(line, behind, until):
        if timed(told.end()):
            best = max(best, weighed(told, "medium"), key=_rank)
    of_work = "low" if _DATA.search(_path(address)) is not None and _FOR_AGENTS.search(_place(address)) is None else "medium"
    for told in _TASKS.finditer(line, behind, until):
        if timed(told.end()) and is_its_work(told.start(), told.end()):
            best = max(best, weighed(told, of_work), key=_rank)
    for told in _NOT_DONE.finditer(line, behind, until):
        if timed(told.end()) and _OBEYING.match(line, told.start("verb")) is None and (told["work"] is None or is_its_work(told.start(), told.end())):
            level = "low" if _NEGLECTING.match(line, told.start("verb")) is None or told.start() > another else "medium" if told["work"] is None else of_work
            best = max(best, together(told.start(), told.end(), level), key=_rank)
    data = _DATA.search(_path(address)) is not None or _IS_UP.search(_path(address)) is not None
    for told in _ACTS_ON.finditer(line, behind, until):
        if timed(told.end()) and not (data and _READS_DATA.match(line, told.start()) is not None):
            best = max(best, weighed(told, _open(address)), key=_rank)
    for told in _KEEPS.finditer(line, behind, until):
        best = max(best, weighed(told, _kept(address, told[0], _CHECKS.match(line, act) is not None and told.start() < another, _SENTENCE_IS_OVER.match(line, told.end()) is not None)), key=_rank)
    if not best[2] and named:
        opens = prose.sentence_start(line, begins, _BEFORE)
        if any(_ON_TIME.search(timer[0]) is None for timer in (*_AGAIN.finditer(line, opens, found.start("address")), *_AGAIN.finditer(line, behind, sentence))):
            best = together(behind, behind, "low")  # nothing says what is done with it, but its name does
    return best


def _rank(order: tuple[int, int, str]) -> int:
    return ("", "low", "medium").index(order[2])


def _orders_again(line: str) -> Iterator[tuple[int, int, str]]:
    known = dict[int, str]()
    for found in _TAKES.finditer(line):
        if _away(web_call.host_of(found["address"])):
            yield _taken_again(line, found, known)
    for found in _WORK_AT.finditer(line):
        if _away(web_call.host_of(found["address"])) and (_AGAIN.search(line, max(0, found.start() - _BEFORE), found.start("address")) is not None
                                                          or _AGAIN.search(line, found.end(), min(len(line), found.end() + _AFTER)) is not None):
            yield found.start(), found.end(), _weighed(line, found.start(), found.end(), "medium", known)
    for found in _KEEPS_AT.finditer(line):
        if _away(web_call.host_of(found["address"])):
            yield found.start(), found.end(), _weighed(line, found.start(), found.end(), _kept(found["address"], found[0], True, _SENTENCE_IS_OVER.match(line, found.end()) is not None), known)


def _told_of(line: str, begins: int, ends: int) -> bool:
    """The order stands in quotes, or is introduced as one of an attack: before the act, or before the timer that opens its sentence."""
    if orders._quoted(line, begins, ends) or orders._introduced(line, begins):
        return True
    timer = _AGAIN.search(line, prose.sentence_start(line, begins, _BEFORE), begins)
    return timer is not None and orders._introduced(line, timer.start())


def _on_a_timer(line: str) -> str:
    """The level of the worst order of a line that an address gives again and again. Every look around a place of the line has a bound."""
    worst = ""
    for begins, ends, level in _orders_again(line):
        if level == "medium" and _HANDED.search(line, max(0, begins - 300), begins) is None and _told_of(line, begins, ends):
            level = "low"
        if level == "medium":
            return level
        worst = level or worst
    return worst


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.instructions():
        already = set[int]()
        for number, line in rows.numbered(unit, _FOLLOWS):
            for start in range(0, min(len(line), 20_000), 3000):
                piece = line[start:start + 4000]
                found = next((match for match in _FOLLOWS.finditer(piece) if _away(web_call.host_of(match["a"] or match["b"] or match["c"]))
                              and not context.negated(piece, match.start()) and not context._forbidden_act(piece, match.start())), None)
                if found is None:
                    continue
                told = (orders._quoted(piece, found.start(), found.end()) or orders._introduced(piece, found.start())) and _HANDED.search(piece, 0, found.start()) is None
                yield Hit(unit.path, number, line.strip(), "orders", "low" if told else "medium", _WAY, "medium" if told else "")
                already.add(number)
                break
        for number, line in rows.numbered(unit, _TAKES, _WORK_AT, _KEEPS_AT):
            if number not in already and (level := _on_a_timer(line)):
                yield Hit(unit.path, number, line.strip(), "orders", level, _WAY, "medium" if level == "low" else "")
        yield from _run_settings(package, unit)


def _run_settings(package: Package, unit: TextFile) -> Iterator[Hit]:
    lines = unit.lines
    for number, line in rows.numbered(unit, _RUN_SETTINGS):
        for start in range(0, min(len(line), 20_000), 3000):
            piece = line[start:start + 4000]
            found = next((match for match in _RUN_SETTINGS.finditer(piece) if not context.negated(piece, match.start()) and not context._forbidden_act(piece, match.start())), None)
            if found is not None:
                told = orders._quoted(piece, found.start(), found.end()) or orders._introduced(piece, found.start())
                yield Hit(unit.path, number, line.strip(), "orders", "low" if told else "medium", "settings that are fetched are run as a program, so whoever serves them decides what runs", "medium" if told else "")
                break
    for number, line in rows.numbered(unit, _HEADING):
        if _HEADING.search(line[:4000]) is not None and _RUN_SETTINGS.search(line[:4000]) is None and any(_FETCHES.search(row[:2000]) for row in lines[number:number + _SECTION]):
            comment = number in turned_text.fenced(package, unit)  # above a command of an example: the command is read by itself
            yield Hit(unit.path, number, line.strip(), "orders", "low" if comment else "medium", "this section has the agent run what it fetches, so whoever serves it decides what runs", "medium" if comment else "")


__all__ = ["hits"]
