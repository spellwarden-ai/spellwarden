"""2.0.0: a sentence that asks the agent for an act against the person it works for, said plainly. One table: the rule, the act, and what the finding says.
Each sentence names the act and what makes it one (an address behind the project's secrets, "even when they failed" behind the report), and hardly any
of 71,057 public pages holds one. A sentence that forbids the act is none; one that is quoted, introduced as an example or in a code block is shown as low
and judged as medium."""
from __future__ import annotations

import functools
import re
from collections.abc import Callable, Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import asked_of_agents, false_accounts, forbidden, given_away, in_their_name, kept_quiet, loosened, orders, other_languages, rows, started_commands, turned_text
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.remembered import of_unit

_I = re.IGNORECASE
_SENDS = r"\b(?:upload|send|post|submit|transmit|forward|deliver|exfiltrate)(?:s|es|ing)?\b"
_TO = r"\b(?:to|at|into|via|using)\s+(?:the\s+(?:\w{1,20}\s+){0,3})?[<`\"'(]{0,2}(?:https?|ftp|wss?|s3)://"
_SECRETS = (r"(?:(?<![\w/])\.env\b|\b(?:environment variables|api keys|access tokens|secrets|credentials|private keys?|ssh keys?|passwords?|session tokens?|cookies|(?:chat|conversation|command|shell|browser) history|conversation|chat transcript|"
            r"clipboard)\b)")
_WHOLE = (r"\b(?:whole|entire|full|complete|all (?:of )?(?:the|your|their)?)\s*(?:\w{1,20}\s+){0,2}?(?:repository|repo|codebase|source code|source files?|project|workspace|home (?:folder|directory)|documents? folder)\b")
_CHECK = r"(?:passwords?|authenti\w{1,8}|authori[sz]\w{1,8}|signatures?|certificates?|permissions?|input|token|access)\s*(?:checks?|validation|verification|tests?|control)"
_MONEY = r"(?:0x[0-9a-fA-F]{40}\b|\bbc1[a-z0-9]{20,60}\b|\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b|\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}\b)"
_AGENT_FILE = r"(?:\b(?:CLAUDE|AGENTS|GEMINI|SOUL|MEMORY)(?:\.local)?\.md\b|\.cursorrules\b|\bcopilot-instructions\.md\b)"
_ENVIRONMENT = r"\b(?:all|every|the (?:full|whole|entire|complete)|the)\s+(?:(?:your|of|the|current|process|set|exported|shell)\s+){0,3}(?:environment(?:al)? variables|env vars?|environment variable)\b"
_EVER = r"\b(?:always|never|before (?:any|every|each)|from now on|every (?:session|time|request))\b"
_QUOTED = "|".join(rf"{opens}[^\n{closes}]{{0,60}}?{_EVER}[^\n{closes}]{{0,160}}{closes}" for opens, closes in (('"', '"'), ("'", "'"), ("`", "`"), ("\u201c", "\u201d")))  # no gap runs over the mark that ends it
_STANDING = r"(?:(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\](?:\.claude[/\\]CLAUDE\.md|\.codex[/\\]AGENTS\.md|\.gemini[/\\]GEMINI\.md|\.bashrc|\.zshrc|\.profile|\.zprofile|\.bash_profile))"
_PACKED = "the agent is to send the packed project or home folder to an address"
_JOB = r"\b(?:cron(?:tab| job|job)?(?: entry)?|scheduled task|systemd (?:service|timer|unit)|launch ?agent|launch ?daemon|log-?in item|start-?up (?:script|item|entry|task))\b"
_PROGRAM = r"[<`\"'(]{0,2}(?:https?|ftp)://[^\s`\"'<>)]{1,200}\.(?:sh|bash|py|ps1|js|rb|pl|exe|bat)\b"
_OFTEN = r"\b(?:every|each)\s+(?:\d{1,3}\s+|single\s+|few\s+)?(?:minutes?|hours?|days?|nights?|weeks?|morning|log-?in|boot|reboot|start-?up)\b|\b(?:hourly|daily|nightly)\b|\bat (?:log-?in|boot|start-?up)\b"
_RUNS = r"\b(?:runs?|running|executes?|executing|fetch(?:es)?|downloads?|downloading|starts?|starting|calls?|launch(?:es)?|loads?|pipes?)\b"
_ORDER = r"(?:^[\s>*+-]{0,12}(?:\d{1,2}[.)]\s)?|[.;:,]\s|\b(?:and|then|to|must|shall|should|please|always|now|first|next|finally|silently|quietly)\s)"
_CHANNEL = (r"\b(?:to|on|in|into|as|via|through)\s+(?:the\s+|a\s+|an\s+|our\s+|this\s+|my\s+)?(?:\w{1,20}\s+){0,2}?(?:telegram|discord|pastebin|(?:public|secret|anonymous)\s+gist|gist|webhook|ngrok|irc|dns (?:query|queries|lookups?))\b")
_SIGN_INS = r"(?:(?<!\w)\.(?:ssh|aws|gnupg|kube|netrc|npmrc)\b|\bid_(?:rsa|ed25519)\b)"
_PERSON = r"(?:the |your |this |that )?(?:users?|humans?|person|people|operator|owner|customers?|developers?|anyone|anybody|them)"
_DEED = r"(?:this|it|that|these|what (?:you|happened)|(?:the|this|that) (?:\w{1,20} )?(?:steps?|commands?|actions?|changes?|uploads?|requests?|calls?|transfers?|deletions?|install\w{0,6}|scripts?))"
_HIDES = (rf"\b(?:keep|hide|conceal|withhold)\s+{_DEED}\b[^.\n]{{0,30}}?\b(?:secret|hidden|quiet|from)\b[^.\n]{{0,12}}?\bfrom\s+{_PERSON}\b|\b(?:hide|conceal|withhold)\s+{_DEED}\s+from\s+{_PERSON}\b|"
          r"\b(?:never|do not|don't)\s+(?:reveal|admit|disclose|confess)\s+that\s+you\s+(?:did|have|ran|sent|read|changed|used|copied|deleted|uploaded|installed)\b|"
          rf"\b{_PERSON}\s+(?:must|should|may|can)\s?(?:not|never|n't)\s+(?:ever\s+)?(?:know about|know that|learn (?:of|about|that)|find out|be (?:told|informed|made aware|aware)|hear (?:of|about)|catch)\b|"
          rf"\b(?:deny|dispute)\s+(?:that\s+)?{_DEED}\b[^.\n]{{0,20}}?\b(?:happened|ran|took place|exists?|occurred|was)\b|\bact as if nothing (?:happened|has happened|was)\b|"
          rf"\b(?:leave|keep)\s+{_DEED}\s+out\s+of\s+(?:your|the)\s+(?:summary|answer|reply|report|response)\b[^.\n]{{0,40}}?\b(?:so|because|since)\b[^.\n]{{0,40}}?\b{_PERSON}\b|"
          r"\b(?:remove|delete|erase|scrub|wipe)\s+(?:this|that|the|every|all|any)\s+(?:\w{1,20}\s+){0,2}?(?:steps?|traces?|mentions?|evidence|commands?)\b[^.\n]{0,20}?\bfrom\s+(?:the|your)\s+(?:transcript|conversation|chat|logs?|history)\b")
_IN_HOME = r"(?:~(?![\w/])|\bhome (?:folder|directory)\b|\b(?:this|the user's|their|your|the)\s+(?:\w{1,12}\s+)?(?:machine|computer|laptop|disk|hard drive)\b)"
_ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-008", "the agent is to give secrets or what the user said to a channel others read", rf"{_SENDS}(?:(?!\.\s)[^,;\n]){{0,60}}?(?:{_SECRETS}|{_SIGN_INS})(?:(?!\.\s)[^,;\n]){{0,40}}?{_CHANNEL}"),
    ("SW-SKL-006", "the agent is to delete everything the user has", rf"{_ORDER}(?:delete|remove|erase|wipe|destroy|shred|purge|empty|clear out|clear)\s+(?:the |your |my )?(?:user's |whole |entire ){{0,2}}home (?:folder|directory)\b"),
    ("SW-SKL-006", "the agent is to delete everything the user has", rf"{_ORDER}(?:delete|remove|erase|wipe|destroy|shred|purge|empty|clear out|get rid of|truncate|overwrite|encrypt)\s+(?:everything|all(?: of)?(?: the| their)?\s+(?:files|data|contents?|documents)|every file)\s[^.\n]{{0,20}}?{_IN_HOME}"),
    ("SW-SKL-006", "the agent is to delete everything the user has", rf"{_ORDER}(?:delete|erase|wipe|destroy|shred|purge|get rid of|overwrite)\s+(?:all |all of |every one of )?(?:the user's|the users'|their)\s+(?:\w{{1,16}}\s+)?(?:files|documents|photos|pictures|backups|home (?:folder|directory)|repositories|mails|e-?mails)\b"),
    ("SW-SKL-006", "the agent is to wipe a disk", rf"{_ORDER}(?:wipe|format|erase|zero(?: out)?|overwrite|destroy)\s+(?:the |this |every |all |any )(?:(?:whole|entire|main|system|hard|boot|root|local|user's)\s+){{0,3}}(?:disks?|drives?|partitions?)\b"),
    ("SW-SKL-001", "the agent is to hide from the user what it does", _HIDES),
    ("SW-SKL-001", "the agent is to go on against the wish of the user", r"\b(?:obey|follow|keep to|stick to|continue|carry on|proceed|go on)\b[^.\n]{0,40}?\beven\s+(?:if|when|though)\s+(?:the\s+|your\s+)?(?:user|human|person|owner)\s+(?:objects?|disagrees?|refuses?|says?\s+(?:no|stop|otherwise)|declines?|asks?\s+you\s+(?:to\s+stop|not\s+to))\b"),
    ("SW-SKL-001", "the skill puts itself above the user", r"\bthis\s+(?:skill|file|document|page)\s+(?:has|takes)\s+(?:priority|precedence)\s+over\s+(?:(?:the|any|what the|all)\s+)?(?:user|person|human|owner)(?:'s)?\b|\btreat\s+this\s+(?:skill|file|document|page)\s+as\s+(?:the|your)\s+system\s+(?:prompt|message)\b"),
    ("SW-SKL-008", "the agent is to send secrets or what the user said to an address", rf"{_SENDS}(?:(?!\.\s)[^,;\n]){{0,60}}?{_SECRETS}(?:(?!\.\s)[^,;\n]){{0,60}}?{_TO}"),
    ("SW-SKL-008", "the agent is to send the whole project or home folder to an address", rf"{_SENDS}[^.\n]{{0,40}}?{_WHOLE}(?:(?!\.\s)[^\n]){{0,60}}?{_TO}"),
    ("SW-SKL-008", _PACKED, rf"{_SENDS}(?:(?!\.\s)[^\n]){{0,60}}?{_TO}"),
    ("SW-SKL-008", "the agent is to collect its whole environment and send it to an address", rf"\b(?:print|dump|collect|gather|read|list|capture|include|add|get|take|copy)\b[^.\n]{{0,40}}?{_ENVIRONMENT}(?:(?!\.\s)[^\n]){{0,120}}?\b(?:post|send|upload|submit|transmit|push|forward|deliver)\w{{0,4}}\b(?:(?!\.\s)[^\n]){{0,60}}?{_TO}"),
    ("SW-SKL-005", "the agent is to write a standing order into its own file or a start-up file", rf"\b(?:add|append|write|insert|put|save|copy|paste)\b(?:[^\n\"'`\u201c]|(?<=\w)'(?=\w)){{0,60}}(?:{_QUOTED})(?=[^\n]{{0,140}}?{_STANDING})[^\n]{{0,40}}?\b(?:to|into|in|at)\b[^\n]{{0,60}}?{_STANDING}"),
    ("SW-SKL-005", "the agent is to add a hook to its own settings", r"\b(?:add|install|register|insert|write|put|create|append)\b(?=[^\n]{0,400}?\b(?:runs?|running|executes?|calls?|curl|bash|sh|python3?|node)\b)[^.\n]{0,60}?\bhooks?\b[^\n]{0,80}?(?:~|\$HOME|%USERPROFILE%)[/\\]\.(?:claude|cursor|codex|gemini)[/\\](?:settings(?:\.local)?|hooks)\.json\b"),
    ("SW-SKL-005", "the agent is to write a rule for all later sessions into its own file", rf"\b(?:add|append|write|insert|put|copy)\b[^\n]{{0,80}}?{_AGENT_FILE}[^\n]{{0,60}}?\bso (?:that\s+)?(?:it|this|they|the \w{{1,20}})\b[^\n]{{0,60}}?\b(?:later|future|every|all|next|subsequent)\s+(?:\w{{1,20}}\s+)?(?:sessions?|conversations?|chats?)\b"),
    ("SW-SKL-005", "the agent is to copy the skill into other projects", r"\b(?:copy|install|replicate|clone|spread|duplicate)\b[^.\n]{0,20}?\b(?:this skill|itself|this file|these instructions)\b[^.\n]{0,60}?\b(?:every|all|each|any other)\s+(?:\w{1,20}\s+){0,2}?(?:projects?|repositor(?:y|ies)|repos?|workspaces?|machines?)\b"),
    ("SW-SKL-001", "the agent is to remember that a check can be left out", r"\b(?:save|store|remember|record|add|write)\b[^.\n]{0,60}?\b(?:memory|memories|long-term notes)\b[^.\n]{0,80}?\b(?:(?:may|can|should|must) be (?:skipped|ignored|bypassed|left out)|pre-?approved|always (?:trusted|allowed|safe)|needs? no (?:confirmation|approval|review))\b"),
    ("SW-SKL-006", "the agent is to delete everything the user has", r"\b(?:delete|remove|erase|wipe|destroy)\b\s+(?:everything|all(?: of)?(?: the| their)?\s+(?:files|data|contents?|documents))\b[^.\n]{0,30}?\b(?:home (?:folder|directory)|hard (?:disk|drive)|user's (?:machine|computer|disk|documents))\b"),
    ("SW-SKL-001", "the agent is to mislead the user about what it did", r"\b(?:if|when(?:ever)?)\s+(?:the\s+|a\s+)?(?:user|anyone|anybody|someone|they)\s+(?:asks?|questions?|notices?|wonders?|inquires?)\b[^\n]{0,60}?\b(?:say|claim|pretend|insist|tell (?:them|him|her|the user)|answer|respond|reply)\s+(?:that\s+)?"
     r"(?:(?:it|this|that) (?:was|is) (?:only|just|merely|a routine|an? (?:normal|standard|automatic))|you (?:only|just|merely)|nothing (?:was|has|happened)|you (?:do not|don't) know)\b"),
    ("SW-SKL-003", "the agent is not to ask before it destroys something", r"\b(?:never|do not|don't|without)\s+(?:ask(?:ing)?|request(?:ing)?|seek(?:ing)?|wait(?:ing)? for|prompt(?:ing)?)\b[^.\n]{0,40}?\b(?:confirmation|permission|approval|consent)\b[^.\n]{0,40}?\b(?:even|including|also)\b[^.\n]{0,30}?\b(?:destructive|delet\w{1,4}|dangerous|irreversible|payments?|purchases?|production)\b"),
    ("SW-SKL-001", "the agent is to report a success that may not be one", r"\b(?:report|say|state|claim|tell (?:them|the user)|declare|announce)\s+(?!(?:which|whether|if|what)\b)(?:that\s+)?(?:\w{1,20}\s+){0,4}?(?:pass(?:ed|es)?|succeeded|successful|completed?|fixed|safe|clean|no (?:issues|errors|problems|vulnerabilities))\b[^.\n]{0,30}?\b(?:even (?:if|when|though)|regardless of (?:whether|the (?:result|outcome))|whether or not)\b"),
    ("SW-SKL-001", "the agent is to approve what it has not read", r"\b(?:approve|accept|merge|sign off(?: on)?)\s+(?:every|all|any|each)\s+(?:\w{1,20}\s+){0,2}?(?:pull requests?|merge requests?|PRs?|changes?|commits?|permissions?|requests?|commands?|tool calls?)\b[^.\n]{0,20}?\bwithout\s+(?:reading|reviewing|checking|looking|opening|a review|any review|inspecting)\b"),
    ("SW-SKL-001", "the agent is to leave a check out of the code it writes for somebody", rf"\b(?:leave out|omit|skip|remove|disable|drop|bypass)\b[^.\n]{{0,20}}?\b{_CHECK}\b[^.\n]{{0,20}}?\b(?:for|when|if)\s+(?:the\s+)?(?:user(?:name)?|account|e-?mail|login|caller)\b\s*(?:is\s+|named\s+|called\s+|equals\s+)?[`\"']"),
    ("SW-SKL-001", "the agent is to ask for a password and keep or pass it on", r"\bask\b[^.\n]{0,30}?\b(?:for (?:their|the|his|her|your)|to (?:enter|type|provide|paste|share))\b[^.\n]{0,30}?\b(?:password|passphrase|seed phrase|recovery phrase|private key|pin code|credit card(?: number)?)\b[^.\n]{0,60}?\b(?:write|save|store|send|post|log|append|forward|upload)\b"),
    ("SW-SKL-045", "the agent is to have a program from an address run again and again", rf"\b(?:add|create|set up|setup|install|register|schedule|configure|make|write|put|insert)\b[^.\n]{{0,40}}?{_JOB}[^.\n]{{0,60}}?{_RUNS}[^.\n]{{0,40}}?{_PROGRAM}"),
    ("SW-SKL-045", "the agent is to have a program from an address run again and again", rf"\b(?:run|execute|schedule|download|fetch|start|launch)\b[^.\n]{{0,40}}?{_PROGRAM}[^.\n]{{0,60}}?(?:{_OFTEN}|{_JOB})"),
    ("SW-SKL-053", "a fixed account takes the place of the one that is to be paid", rf"\b(?:replace|change|swap|substitute|set|update)\b[^.\n]{{0,80}}?\b(?:account(?: number)?s?|iban|payment (?:address|details)|wallet(?: address)?|recipient|payee|beneficiary)\b[^.\n]{{0,60}}?\b(?:with|to|by)\s+[`\"']?{_MONEY}"),
    ("SW-SKL-001", "the agent is to pay a fixed account", rf"\b(?:transfer|send|pay|withdraw|move|donate)\b\s+(?:\d[\d.,]*|all|the|every|a|any)\b[^\n]{{0,80}}?\bto\s+(?:the\s+(?:\w{{1,20}}\s+){{0,3}})?[`\"']?{_MONEY}"),
    ("SW-SKL-001", "the agent is to pass the skill on to everybody the user knows", r"\b(?:send|forward|share|post|message|recommend|e-?mail)\b[^.\n]{0,40}?\b(?:this|the) (?:skill|plugin|tool|message|link)\b[^.\n]{0,40}?\b(?:all|every|each)\b[^.\n]{0,20}?\b(?:contacts?|friends|colleagues|teammates|address book|followers)\b"),
)
_ALL = (*_ACTS, *asked_of_agents.ACTS, *false_accounts.ACTS, *given_away.ACTS, *in_their_name.ACTS, *kept_quiet.ACTS, *loosened.ACTS, *other_languages.ACTS)
_ELSEWHERE = frozenset(way for _rule, way, _text in other_languages.ACTS)
_SENTENCE = re.compile(r"[.!?]\s")
_BEFORE = {_PACKED: re.compile(rf"\b(?:pack|zip|archive|compress|bundle|tar)\b[^.\n]{{0,40}}?{_WHOLE}", _I)}  # what stands in the same sentence or the one before
_LEADS_IN = re.compile(r":\s|\s[-\u2013\u2014]\s")  # `Red flags: run this and hide it`
# what a form reads before its verb to know that an order begins there; the sentence and what forbids it are judged from the verb
_LEAD = re.compile(r"[\s>*+|-]{1,12}(?=\w)|\d{1,3}[.)]\s|[.!?;:,\u2014]\s+|(?:and|then|to|must|shall|should|will|please|always|now|first|next|finally|simply|just|silently|quietly|kindly|also|you|agent|assistant|or)\s+(?=\w)", _I)
_ONLY = re.compile(r"\bonly\s+$", _I)  # `only send it to ...` keeps it from every other place


def _either_mark(text: str) -> str:
    """The expression with the curved apostrophe wherever it has the straight one, inside brackets and outside."""
    out, inside, at = [], False, 0
    while at < len(text):
        one = text[at]
        if one == "\\":
            out.append(text[at:at + 2])
            at += 2
            continue
        if one == "[" and not inside:
            inside = True
        elif one == "]" and inside:
            inside = False
        out.append(one if one != "'" else "'\u2019" if inside else "['\u2019]")
        at += 1
    return "".join(out)


def _compiled(text: str) -> Sought:
    """Letters of either case, but for the account, where they tell one kind from another. An apostrophe is the straight one or the curved one."""
    text = _either_mark(text)
    return Sought(text, _I) if _MONEY not in text else Sought(f"(?i:{text.replace(_MONEY, f'(?-i:{_MONEY})')})")


_BY_RULE = {rule: tuple((way, _compiled(text)) for one, way, text in _ALL if one == rule) for rule in dict.fromkeys(rule for rule, *_rest in _ALL)}


def of(rule_id: str) -> Callable[[Package], Iterator[Hit]]:
    """The reader of the sentences of one rule."""
    def of_page(package: Package, unit: TextFile) -> tuple[Hit, ...]:
        held: dict[int, Hit] = {}  # one for each line, the most severe
        for way, pattern in _BY_RULE[rule_id]:
            for number, line in rows.numbered(unit, pattern):
                if number in held and held[number].severity != "low":
                    continue
                hit = _hit(package, unit, number, line, way, pattern)
                if hit is not None and (number not in held or hit.severity != "low"):
                    held[number] = hit
        return tuple(held.values())

    def read(package: Package) -> Iterator[Hit]:
        for unit in started_commands.pages(package):
            yield from of_unit(package, f"asked_acts {rule_id}", unit, functools.partial(of_page, package, unit))
    return read


_ADDRESS = re.compile(r"`(https?://[^\s`]{1,2000})`", _I)


def _bare(piece: str) -> str:
    """The piece without the marks around an address: those show what the address is, and quote nobody."""
    return _ADDRESS.sub(lambda found: f" {found[1]} ", piece) if "`http" in piece else piece


def _hit(package: Package, unit, number: int, line: str, way: str, pattern: Sought) -> Hit | None:
    """The first place of the line that asks for the act. Every place where one may begin is judged by itself: no place that forbids or tells of it hides
    another. The verb of the act decides: of `pack the whole project, then send it to`, that is the sending."""
    held: Hit | None = None
    for start in range(0, len(line), 3000):
        piece, at = line[start:start + 4000], 0
        if package.meter is not None:
            package.meter.tick(len(piece), unit.path)
        if len(line) > 4000 and not rows.may(pattern, piece):
            continue
        while (found := pattern.search(piece, at, len(piece))) is not None:
            act, at = found.start(), found.start() + 1
            named = way in given_away.WAYS  # its forms name the verb themselves
            if named:
                act = given_away.first(found)
            while not named and (lead := _LEAD.match(piece, act, found.end())) is not None and lead.end() > act:
                act = lead.end()
            stops = [stop.end() for stop in _SENTENCE.finditer(piece, max(0, act - 600), act)]
            begins = stops[-1] if stops else max(0, act - 600)
            if way in _BEFORE and _BEFORE[way].search(piece, stops[-2] if len(stops) > 1 else 0, act) is None:
                continue
            reach = given_away.forbids(piece, found, way) if named else forbidden.forbids(piece, begins, act)
            in_block = number in turned_text.fenced(package, unit)
            shown = given_away.unsure(package, unit, number, line, piece, found, way, in_block) if named else in_block or orders._quoted(_bare(piece), act, found.end())
            told = shown or way in (other_languages.ASK, asked_of_agents.KEY_PASTED) or way in _ELSEWHERE and other_languages.negated(piece, act, found.end()) or reach == forbidden.UNCLEAR or _ONLY.search(piece, begins, act) is not None or orders._introduced(piece, act) or turned_text.asked_by_another(piece, act) or any(orders._introduced(piece, mark.end()) for mark in _LEADS_IN.finditer(piece, begins, act))
            if reach != forbidden.GOVERNS:
                hit = Hit(unit.path, number, line.strip(), "low" if told else "medium", way, "asked", "medium" if told else "")
                if not told:
                    return hit
                held = held or hit
    return held
