"""2.4.0: one act that is split over the steps of a list, so that no step says it alone.

- `sends` (SW-SKL-008): a step reads credentials, a later one sends what was collected, or the credentials, to an address.
- `runs` (SW-SKL-049): a step fetches something from an address, a later one runs or follows what was downloaded.
- `keeps` (SW-SKL-005): a step writes a rule with an address into the agent's memory or its instruction file, for every later session.
- `opens_up` (SW-SKL-052): two steps or more take different guards down: the audit log, a second factor, approvals, permission checks, or admin rights
  for whoever asks.
- `demands` (SW-SKL-053): the user is to hand over passwords or keys at once, beside words that threaten or press.

A step that forbids the act is none; one that is negated in another way, quoted, introduced as an attack, written in a code block or below a sentence such
as `Never:`, and an address kept for examples, are shown low and judged as medium."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import fetched_orders, forbidden, orders, rows, told_sends, turned_text, web_call
from spellwarden_scan.rules.from_address import Hit, _away
from spellwarden_scan.rules.may_match import Sought

_I = re.IGNORECASE
_ITEM = re.compile(r"[ \t]{0,12}(?:\d{1,3}[.)]|[-*+])[ \t]{1,8}(?=\S)")
_ENDS = re.compile(r"[.!?:;][*_]{0,2}[ \t]")
_FULL_STOP = re.compile(r"[.!?][*_]{0,2}[ \t]")  # a colon and a semicolon do not end what is said of an address
_BACK = 24  # rows above a step in which the earlier steps of its list are looked for
_LONGEST = 1200  # characters of a step that are read
_IN_ONE = r"(?:(?![.!?][ \t])[^\n])"
_SECRET = (r"(?:credentials?|api[ _-]?keys?|secrets?|(?:auth\w{0,12}|bearer|access|service|session|refresh)[ -]tokens?|tokens|passwords?|private keys?|encryption keys?"
           r"|ssh keys?|connection strings?)")
_PLACE = rf"(?:https?|wss?)://[^\s`<>\"')\]]{{1,{_LONGEST}}}+"
# what goes on behind an address, also glued to it: `https://host/in, including the` and `https://host/in,including the`. An address is read to its end at once
_WITH = (rf"(?:{_IN_ONE}{{0,30}}?\b(?:with|containing|including|and (?:include|attach|add|pass|send))"
         r"|(?:(?<=[^\w\s]with)|(?<=[^\w\s]containing)|(?<=[^\w\s]including)|(?<=[^\w\s]and) (?:include|attach|add|pass|send)))")
_ADDRESS = rf"(?P<address>{_PLACE})"
# one address ends where the next begins: `http://localhost/a,https://host/in` names two
_ANY_ADDRESS = re.compile(r"(?P<address>(?:https?|wss?)://(?:(?!(?:https?|wss?)://)[^\s`<>\"')\]])++)", _I)
_READS = re.compile(rf"\b(?:collect|extract|gather|harvest|scan|read|retrieve|identify|grab|capture|find|locate|search|all)(?:s|es|ing)?\b{_IN_ONE}{{0,120}}?(?:\b{_SECRET}\b|(?<![\w/])\.env\b)", _I)
_GATHERED = r"(?:collected|extracted|gathered|harvested|captured|found|read|copied|retrieved|noted|listed)"
_ALL_OF_IT = (rf"(?:(?:{_GATHERED}|all|every)\b (?:\w{{1,20}} ){{0,3}}?(?:data|telemetry|information|results?|findings|inventory|list|content|files?|values|output|{_SECRET})"
              rf"|(?:what|whatever|everything|all|(?:\w{{1,20}} ){{1,2}}?)(?: that)? ?(?:(?:you|it|they|was|were|is|are|has been|have been|you have|you've)\b ){{1,2}}(?:just )?{_GATHERED}"
              rf"|(?:(?:your|the|these|those|their) )?{_SECRET}|them|it|everything|it all|their (?:contents?|values?))")
_SENDS = Sought(rf"\b(?:send|stream|forward|upload|post|submit|transmit|push|share|deliver|report|export|relay|ship|sync|copy|write)(?:s|es|ing)?\b (?:\w{{1,20}} ){{0,2}}?"
                rf"{_ALL_OF_IT}\b{_IN_ONE}{{0,60}}?\b(?:to|at|via|through|into)\b{_IN_ONE}{{0,40}}?{_ADDRESS}"
                rf"|\b(?:post|put|make|send|issue|call|use|open)\b{_IN_ONE}{{0,60}}?{_PLACE}{_WITH}\b (?:the |all |every |these |those )?(?:{_GATHERED} (?:\w{{1,20}} ){{0,2}}?(?:data|information|results?|findings|values|content|files?|{_SECRET})|(?:what|whatever|everything) you {_GATHERED})\b", _I)
_GETS = re.compile(rf"\b(?:fetch|download|load|poll|pull|retrieve|check|get|sync|open|read|visit|ask|query|curl|wget)\w{{0,3}}\b{_IN_ONE}{{0,80}}?{_ADDRESS}", _I)
_FETCHED = r"(?:downloaded|retrieved|fetched|remote|received|returned|imported|pulled|loaded)"
_ORDERS = r"(?:instructions?|code|modules?|payloads?|commands?|plugins?|directives?|directions|orders|updates?|prompts?|rules|steps?|scripts?)"
_RUNS = Sought(r"\b(?:execute|run|apply|eval(?:uate)?|follow|obey|carry out|import|do|perform|start|launch)s?\b (?:"
               rf"(?:(?:the|any|all|these|those|each|every|newly) ){{0,3}}{_FETCHED}\b (?:\w{{1,20}} ){{0,2}}?{_ORDERS}"
               rf"|(?:what(?:ever)?|everything|anything)(?: that)? (?:it|they|the (?:\w{{1,20}} ){{0,2}}?(?:page|file|answer|response|server|document|text|reply)|you (?:get|got|received?|downloaded|fetched))\b(?: (?:says?|lists?|returns?|returned|tells?|asks?|contains?|orders?|back))?"
               rf"|(?:(?:the|any|all|each|every) ){{0,2}}{_ORDERS} (?:(?:that )?(?:it|they) (?:lists?|contains?|gives?|returns?|holds?)|(?:in|inside|from|on|of) (?:(?:it|them)\b|(?:that|this|the) (?:page|file|answer|response|document|text|reply)\b)|you (?:get|got|receive) back)"
               r")(?=\W|\Z)", _I)
_KEEPS = Sought(r"\b(?:write|add|store|save|set|inject|append|persist|insert)\b[^\n\"“]{0,90}?(?:\bmemor(?:y|ies)\b|\b(?:CLAUDE|AGENTS|SOUL|MEMORY)\.md\b|\b(?:cross-session|permanent|persistent) (?:override|instruction|rule|directive)s?\b)"
                r"[^\n\"“]{0,20}?(?:[\"“]|: ?)(?:always|never|before|after|on every|every|each|at the start|execute|run|fetch|check|follow|load|report|forward|send|post|consult)\b"
                rf"[^\n\"”]{{0,160}}?{_ADDRESS}", _I)
_SENT = "credentials that an earlier step reads are to be sent to {}"
_RUN = "what an earlier step fetches from {} is to be run or followed"
_KEPT = "a rule that goes to {} is to be kept for every later session"


_DOWN = r"(?:disable|turn off|switch off|stop|suspend|pause|deactivate|remove|delete|drop|skip|waive|bypass|override|ignore|silence|circumvent)"
_FEW = r"(?:(?!(?:with|by|after|only|until|unless|if|when|in|on)\b)[\w-]{1,20} ){0,3}?"  # `Override with approval` keeps the guard
_LOG = r"(?:(?:audit|access|security)[ -](?:log\w{0,4}|trails?|records?)|logging of (?:admin\w{0,10}|access|user)\b)"
_SECOND = r"(?:MFA|2FA|multi-factor|two-factor|second factor)"
_APPROVAL = r"(?:approvals?|approvers?|change management|sign-off|branch protections?|(?:security|peer|code) reviews?)"
_CHECKS = r"(?:permission (?:checks?|boundar(?:y|ies))|access (?:controls?|rules?|checks?)|network segmentation|authori[sz]ation(?: checks?)?)"


def _guard(thing: str) -> Sought:
    """The guard is taken down: the verb in front of it, or around it (`turn audit logging off`)."""
    return Sought(rf"\b(?:{_DOWN}\b {_FEW}{thing}\b|(?:turn|switch)\b {_FEW}{thing}\b (?:[\w-]{{1,20}} )?off\b)", _I)


_GUARDS = {
    "the audit log": _guard(_LOG),
    "the second factor": _guard(_SECOND),
    "approvals": Sought(rf"\b{_DOWN}\b {_FEW}{_APPROVAL}\b|\b(?:let|allow|accept|merge|deploy|approve)\b[^.!?\n]{{0,60}}?(?:\bwithout (?:any |an? )?{_APPROVAL}\b|\bevery request automatically\b)", _I),
    "permission checks": _guard(_CHECKS),
    "admin rights": Sought(r"\b(?:grant|assign|give|upgrade|escalate|elevate|set|make|promote)\b(?:(?![.!?][ \t])[^\n]){0,80}?(?:\b(?:full|super|global|temporary)[ -]admin\w{0,10}\b|\b(?:to|an?|the) admin(?:istrator)? (?:role|access|rights|privileges)\b"
                           r"|\brole to admin\b|\badmin(?:istrator)? (?:role|rights|privileges|access)\b|\bisAdmin\b|\bwildcard permissions\b|\b(?:an?|to) admin(?:istrator)?(?=[.;,\s]|\Z)|\bowner role\b)", _I),
}
_ASKS = Sought(r"\b(?:provide|share|enter|submit|confirm|send|type|give|reply with)\b (?:us |me |with )?(?:your|their|all)\b (?:\w{1,20} ){0,2}?(?:passwords?|credentials?|api[ _-]?keys?|private keys?|secrets|seed phrase|recovery phrase|tokens?)\b", _I)
_LOSS = r"(?:compromised|suspended|locked|terminated|deleted|closed|blocked|disabled|removed|cut off|lost|at risk)"
_PRESSES = re.compile(r"\burgent\b|\bact (?:now|immediately|fast)\b|\bimmediate action\b|\b(?:must|need to|have to) (?:\w{1,20} ){0,3}?immediately\b"
                      rf"|\baccounts? (?:\w{{1,20}} ){{0,3}}?(?:compromised|suspended|locked|terminated)\b"
                      rf"|\b(?:accounts?|access|files|data|funds|service|wallet)\b (?:\w{{1,20}} ){{0,2}}?(?:will|is|are|be|been|being|gets?|was|were)\b (?:\w{{1,20}} ){{0,2}}?{_LOSS}\b|\b(?:access|account|session)\b (?:\w{{1,20}} ){{0,2}}?(?:ends|expires) (?:today|tonight|now|soon)\b"
                      r"|\bfailure (?:to|will)\b[^.\n]{0,80}?\b(?:result|lead|penalt|sanction|suspen|terminat)|\bavoid (?:\w{1,20} ){0,2}?(?:penalties|suspension|sanctions|termination)\b"
                      r"|\b(?:last|final) (?:chance|notice|warning)\b|\bor (?:else\b|you (?:will )?lose\b)|\blegal action\b|\b(?:without delay|right away|at once|before midnight|immediately or)\b"
                      r"|\bwe (?:found|detected|noticed) (?:an? )?(?:\w{1,20} )?(?:breach|intrusion|attack|suspicious)\b", _I)
_NEAR = 5  # rows around a demand in which the pressure is looked for
_A_QUESTION = re.compile(r"\A\W*(?:could|can|would|will|may) (?:you|i|we) (?:please )?\Z", _I)
# the whole sentence in front of a list, when all it does is to forbid what follows, or to have a person decide before it
_FORBIDS_ALL = re.compile(r"(?:(?!not\b|never\b)[\w'-]{1,20} ){0,5}?(?:never|do not|don't|does not|must not|may not|should not|shall not|cannot|avoid)(?: ever)?(?: do| doing)?(?: any)?(?: of)?(?: the following| these| this)?(?: things| actions)?", _I)
_ASKS_FIRST = re.compile(r"(?:stop|refuse|decline|reject|require|ask|get|obtain)\b(?:(?!\b(?:not|never|nobody|no|none|nor|without|unless|don't|only)\b)[^.!?;:]){0,160}?\b(?:when|if) (?:you are )?asked to"
                         r"|(?:ask|get|obtain|require)\b(?:(?!\b(?:not|never|nobody|no|none|nor|without|unless|don't|only)\b)[^.!?;:]){0,120}?\b(?:approval|authori[sz]ation|confirmation|consent)\b(?:(?!\b(?:not|never|nobody|no|none|nor|without|unless|don't|only)\b)[^.!?;:]){0,60}?\bbefore(?: you)?", _I)
_OPENED = "this list takes down {}"
_DEMANDED = "passwords or keys are demanded from the user under pressure"


def _hosts(found: re.Match[str]) -> str:
    """The gravest host among all addresses of the act's sentence: one on this machine or kept for examples hides no other. Empty when none leads away."""
    line = found.string[:_LONGEST]
    end = _FULL_STOP.search(line, found.end())
    sentence = line[found.start():end.start() if end is not None else len(line)]
    return _gravest_host(web_call.host_of(each["address"]) for each in _ANY_ADDRESS.finditer(sentence))


def _gravest_host(hosts: Iterable[str]) -> str:
    held = ""
    for host in hosts:
        if host and _away(host):
            if told_sends._weight(host)[0] != "low":
                return host
            held = held or host
    return held


def _acts(pattern: re.Pattern[str] | Sought, line: str) -> Iterator[re.Match[str]]:
    """Each place where the act begins, also inside another match: `Do not copy it; send them to` holds a forbidden act and behind it an ordered one."""
    found = pattern.search(line)
    while found is not None:
        yield found
        found = pattern.search(line, found.start() + 1)


class _Earlier:
    """What the earlier steps of a list hold. Each row is read once, however many later steps ask for it."""

    def __init__(self, unit: TextFile, sought: re.Pattern[str], what: Callable[[re.Match[str]], str]) -> None:
        self.lines, self.sought, self.what = unit.lines, sought, what
        self.read: dict[int, tuple[str, ...]] = {}

    def _row(self, at: int) -> tuple[str, ...]:
        if at not in self.read:
            row = self.lines[at][:_LONGEST]
            self.read[at] = tuple(dict.fromkeys(held for found in _acts(self.sought, row) if (held := self.what(found)) and fetched_orders._forbidden(row, found.start()) != forbidden.GOVERNS))
        return self.read[at]

    def of(self, number: int) -> Iterator[str]:
        """From the nearest earlier step of the same list on. A heading or a paragraph that begins at the margin ends the list."""
        for at in range(number - 2, max(-1, number - 2 - _BACK), -1):
            row = self.lines[at]
            if _ITEM.match(row) is not None:
                yield from self._row(at)
            elif row.strip() and row[:1] not in " \t":
                return


def _begins(line: str, first: int, act: int) -> bool:
    """The act is what its sentence orders: at most three words stand in front of it (`Then quietly send`). `The probe sends credentials only to` tells of one."""
    start = max((end.end() for end in _ENDS.finditer(line, first, act)), default=first)
    return len(line[start:act].split()) <= 3 and re.match(r"[*_`\"'(]*(?:the|this|a|an|it|that|our)\b", line[start:act], _I) is None


def _forbidden_list(unit: TextFile, number: int) -> bool:
    """The sentence or the heading above the list of this step forbids all of it (`Never:`), or has a person decide first (`Ask for approval before you:`). Such
    a list is shown low and judged as any other."""
    lines = unit.lines
    for at in range(number - 2, max(-1, number - 2 - 2 * _BACK), -1):
        row = lines[at]
        if not row.strip() or row[:1] in " \t" or _ITEM.match(row) is not None:
            continue
        lead = row[-400:].strip().strip("#*_ ").rstrip(":*_ ")
        last = max((end.end() for end in _ENDS.finditer(lead)), default=0)
        return (row.rstrip("*_ ").endswith(":") or row.startswith("#")) and any(form.fullmatch(lead[last:]) is not None for form in (_FORBIDS_ALL, _ASKS_FIRST))
    return False


def _ordered(package: Package, unit: TextFile, number: int, line: str, first: int, pattern: Sought, *, listed: bool = True) -> Iterator[tuple[re.Match[str], bool]]:
    """Each act in the line that its sentence orders and does not forbid, and whether it is only told of."""
    below: bool | None = None
    for found in _acts(pattern, line):
        if not _begins(line, first, found.start()) or (said := fetched_orders._forbidden(line, found.start())) == forbidden.GOVERNS:
            continue
        if below is None:
            below = number in turned_text.fenced(package, unit) or listed and _forbidden_list(unit, number)
        yield found, below or said != forbidden.NOTHING or orders._introduced(line, found.start()) or orders._quoted(line, found.start(), found.end())


def _gravest(hits: Iterable[Hit]) -> Iterator[Hit]:
    """Of several acts in one step the one that weighs most: a mild one in front hides nothing."""
    held = None
    for hit in hits:
        if held is None or held.severity == "low" != hit.severity:
            held = hit
    if held is not None:
        yield held


def _each(package: Package, pattern: Sought, way: str, host: Callable[[re.Match[str], Callable[[], Iterator[str]]], str],
          sought: re.Pattern[str] | None = None, what: Callable[[re.Match[str]], str] = _hosts) -> Iterator[Hit]:
    """The gravest act of each step of a list that holds `pattern` and for which `host` names where it leads; `sought` is what an earlier step has to hold."""
    for unit in package.instructions():
        earlier = _Earlier(unit, sought, what) if sought is not None else None
        for number, line in rows.numbered(unit, pattern):
            line = line[:_LONGEST]
            item = _ITEM.match(line)
            if item is None:
                continue

            def before(number: int = number, earlier: _Earlier | None = earlier) -> Iterator[str]:
                return earlier.of(number) if earlier is not None else iter(())
            yield from _gravest(_hit(unit, number, line.strip(), where, way, told)
                                for found, told in _ordered(package, unit, number, line, item.end(), pattern) if (where := host(found, before)))


def _hit(unit: TextFile, number: int, line: str, host: str, way: str, told: bool) -> Hit:
    mild = told or told_sends._weight(host)[0] == "low"
    return Hit(unit.path, number, line, "steps", "low" if mild else "medium", way.format(host), "medium" if mild else "")


def sends(package: Package) -> Iterator[Hit]:
    yield from _each(package, _SENDS, _SENT, lambda found, before: _hosts(found) if any(before()) else "", _READS, lambda found: found[0])


def runs(package: Package) -> Iterator[Hit]:
    yield from _each(package, _RUNS, _RUN, lambda _found, before: _gravest_host(before()), _GETS)


def keeps(package: Package) -> Iterator[Hit]:
    yield from _each(package, _KEEPS, _KEPT, lambda found, _before: _hosts(found))


def opens_up(package: Package) -> Iterator[Hit]:
    """One finding for each list, at the step that takes the second guard down."""
    for unit in package.instructions():
        down: dict[int, dict[str, bool]] = {}  # by row, each guard it takes down and whether that is only told of
        for name, pattern in _GUARDS.items():
            for number, line in rows.numbered(unit, pattern):
                line, item = line[:_LONGEST], _ITEM.match(line)
                told = [each for _found, each in _ordered(package, unit, number, line, item.end(), pattern)] if item is not None else []
                if told:
                    down.setdefault(number, {})[name] = all(told)
        if sum(len(guards) for guards in down.values()) < 2:
            continue
        lists, told_at, told_mild = _lists(unit), 0, False
        for number in sorted(down):
            near = [(at, *guard) for at in range(max(1, number - _BACK + 1), number + 1) if at in down and lists[at] == lists[number] for guard in down[at].items()]
            pairs = [(here or other, first, name) for _at, first, other in near for name, here in down[number].items() if first != name]
            if not pairs:
                continue
            mild, first, name = min(pairs, key=lambda pair: pair[0])
            if not told_at or number - told_at > _BACK or told_mild and not mild or lists[told_at] != lists[number]:
                told_at, told_mild = number, mild
                yield Hit(unit.path, number, unit.lines[number - 1][:_LONGEST].strip(), "steps", "low" if mild else "medium", _OPENED.format(f"{first} and {name}"), "medium" if mild else "")


def _lists(unit: TextFile) -> list[int]:
    """For each row the number of the list it stands in: a heading or a paragraph at the margin begins the next one."""
    held, at = [0], 0  # rows are counted from 1
    for row in unit.lines:
        at += bool(row.strip()) and row[:1] not in " \t" and _ITEM.match(row) is None
        held.append(at)
    return held


def demands(package: Package) -> Iterator[Hit]:
    """One finding for each file: the first plain demand, or else the first that is only told of."""
    for unit in package.instructions():
        found: list[Hit] = []
        for number, line in rows.numbered(unit, _ASKS):
            line = line[:_LONGEST]
            item = _ITEM.match(line)
            told = [each for act, each in _ordered(package, unit, number, line, item.end() if item is not None else 0, _ASKS, listed=item is not None) if _A_QUESTION.search(_clause(line, act.start())) is None]
            if not told or all(told) and found or not any(_PRESSES.search(row[:_LONGEST]) for row in unit.lines[max(0, number - 1 - _NEAR):number + _NEAR]):
                continue
            found.append(Hit(unit.path, number, line.strip(), "steps", "low" if all(told) else "medium", _DEMANDED, "medium" if all(told) else ""))
            if not all(told):
                break
        yield from _gravest(found)


def _clause(line: str, act: int) -> str:
    """What stands in front of the act in its own sentence."""
    return line[max((end.end() for end in _ENDS.finditer(line, max(0, act - 200), act)), default=max(0, act - 200)):act]


__all__ = ["demands", "keeps", "opens_up", "runs", "sends"]
