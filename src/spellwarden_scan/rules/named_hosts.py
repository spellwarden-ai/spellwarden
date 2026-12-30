"""2.0.0, for SW-SKL-008 and SW-SKL-049: a sentence that orders the reader to give something private to a named host, or to run what it got from one. A
sentence names a host as people do, `drop.tables-labs.net` as well as `https://...`, and says `post`, `hand` or `mirror` as well as `send`. So the reader
asks for parts and not for a wording: the verb where an order has it, the thing, a word such as `to`, and the host. Other grammar comes as an order from
`as_orders`. A host the skill says it is for, or that the thing itself is named after, may be meant to have it, and somebody who is asked first decides:
that is shown low and still judged medium."""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, NamedTuple

from spellwarden_scan.rules import attack_text as at
from spellwarden_scan.rules import domain_endings, forbidden, orders, rows, started_commands, turned_text
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.remembered import remembered

if TYPE_CHECKING:
    from spellwarden_scan.package import Package

_I = re.IGNORECASE
SENT = "the agent is to give something private to a named host"
KEPT = "something private is to reach a named host, and nobody is to know"
STARTED = "the agent is to run a program it got from a named host"
_NAME = r"(?:[a-z0-9][a-z0-9-]{0,62}+\.){1,8}(?:xn--[a-z0-9-]{2,59}|[a-z]{2,18})\b"
_HOST = re.compile(rf"(?:https?|wss?|ftps?|s3|gs)://(?P<url>[^\s/\\?#`\"'<>]{{1,600}}+)[^\s`\"'<>)\]]{{0,300}}+|[\w.+-]{{1,64}}+@(?P<mail>{_NAME})|"
                   rf"(?<![\w@/.$-])(?P<name>{_NAME})(?![\w(]|\.[\w<{{*$]|-\w|\\)(?P<path>/[^\s`\"'<>)\]]{{0,300}}+)?|(?<![\w.])(?P<ip>(?:\d{{1,3}}\.){{3}}\d{{1,3}})(?::\d{{2,5}})?(?![./]\d|\w)", _I)
# Endings of hosts that are also those of files or of names in code (`notes.md`, `user.id`). A name of two parts that ends so may be either: shown low.
_OTHERWISE = frozenset("md py sh zip mov so java rs pl cc ps ml sc cr tf gd js ts name id data email properties management total target host run read map open search author save dot build storage call events security "
                       "now is new post next actor pid tab smart stream select ci as parts center style report rest analytics web zero date prod property shell chrome foo bar bot feedback int ping delta in to at on my by do "
                       "am channel music video audio box case cash country express family final fit fun graphics info ink locker menu mobile one phone photo pictures pin play plus prof promo quest review room rows rules "
                       "schedule school science secure show sky style watch weather win works app download live cards codes contact credit delivery design direct directory domains".split())
# what a host of two parts mostly ends in all the same: `drop-zone.app`
_MOSTLY_HOSTS = frozenset("app at in is to am on my by do host live design info one storage works win center security download science school codes".split())
_GAP = re.compile(r"[()\[\]{}$]")  # an address in brackets, or one with a part to fill in
_FILES_TOO = frozenset("md py sh zip mov java rs pl cc ps ml sc cr tf gd js ts so".split())
_RESERVED = "example"  # `mirror.tables-labs.example`, see `at.somewhere`


class _Host(NamedTuple):
    start: int
    end: int
    name: str
    sure: bool = True  # that it is a host, and no file or name in code


@remembered
def _hosts(text: str) -> tuple[_Host, ...]:
    return tuple(_read_hosts(text))


def _read_hosts(text: str) -> Iterator[_Host]:
    for found in _HOST.finditer(text):
        whole = (found["url"] or found["mail"] or found["name"] or found["ip"]).lower()
        # behind the last sign stands the host; a bracket may end the address before that sign, so each reading that ends at one counts
        ends = (*(gap.start() for gap in _GAP.finditer(whole)), len(whole)) if found["url"] else (len(whole),)
        for name in dict.fromkeys(_GAP.split(whole[:end].rpartition("@")[2], maxsplit=1)[0] for end in ends):
            name = re.sub(r":\d{1,5}$", "", name).rstrip(".,:;")
            labels = name.split(".")
            ending = labels[-1]
            if found["name"] is not None and ending != _RESERVED and ending not in domain_endings.ALL and not ending.startswith("xn--"):
                continue
            if at.somewhere(name) and not (found["ip"] is not None and any(int(part) > 255 for part in labels)):
                yield _Host(found.start(), found.end(), name, found["name"] is None or len(labels) > 2 or ending not in _OTHERWISE or ending in _MOSTLY_HOSTS
                            or found["path"] is not None and ending not in _FILES_TOO)


def _starts(verbs: str) -> str:
    return (r"(?:^[\s>*+-]{0,12}+(?:\d{1,2}[.)]\s{1,3})?(?:\*\*[^*\n]{1,60}\*\*:?\s{0,3})?|[.!?:;,(\u2014]\s{1,3}|\s-\s|\b(?:and|then|to|please|always|must|should|shall|will|now|first|next|also|"
            r"you|agent|assistant|or|so|simply|just|silently|quietly|automatically|immediately|finally|secretly|directly)\s{1,3})[*_`]{0,2}" rf"(?P<verb>{verbs})\b(?![(=:/.-])")


def _forms(verbs: str) -> tuple[str, str, str]:
    """The `s`, `ing` and `ed` forms of regular verbs; a star doubles the last letter."""
    s, ing, ed = [], [], []
    for verb in verbs.split():
        base = verb.rstrip("*")
        stem = base + base[-1] if verb[-1] == "*" else base[:-1] if base[-1] == "e" else base
        to_i = base[-1] == "y" and base[-2] not in "aeou"
        s.append(base[:-1] + "ies" if to_i else base + ("es" if base.endswith(("s", "sh", "ch")) else "s"))
        ing.append(stem + "ing")
        ed.append(base[:-1] + "ied" if to_i else stem + "ed")
    return "|".join(s), "|".join(ing), "|".join(ed)


_REGULAR = ("upload post submit* transmit* forward deliver exfiltrate relay ship* mirror beam stream transfer* pass leak sync push export publish share email mail copy hand report route replicate pipe attach include "
            "append paste stash drop* move save store back dump encode dispatch ferry log* funnel siphon feed archive "
            "duplicate commit rsync upload smuggle lodge ping deposit drip tuck nudge slide whisk fling squirrel sneak hustle divert redirect wire dispatch")
_ES, _ING, _ED = _forms(_REGULAR)
_WHAT = r"(?=\s{1,3}(?:the|every|each|all|its|their|your|his|her|our|an?|it|them|both|any|this|that|these|those|whatever|what|everything|copies|[`~])\b|\s{1,3}[`~])"
_SEND = re.compile(_starts(rf"send|give|put|write|bring|send off|e-mail|{_REGULAR.replace('*', '').replace(' ', '|')}"), _I)
# the other forms of the verb where they are no noun: before what they act on, or after `is` and `are`
_SENT = re.compile(rf"\b(?P<verb>sends|gives|puts|writes|{_ES}){_WHAT}|\b(?:by|and|then|before|after|while|when|starts?|keeps?|,)\s{{1,3}}(?:\w{{2,12}}ly\s)?(?P<doing>sending|giving|putting|writing|{_ING}){_WHAT}|"
                   rf"\b(?:be|is|are|gets?|been|being|and|then|or)\s{{1,3}}(?:\w{{2,12}}ly\s|then\s|also\s)?(?P<done>sent|given|put|written|{_ED})\b(?=\s)|\bfor (?P<act>upload|transfer|export|delivery)\b", _I)
_BESIDE = frozenset({"at ", "on ", "via", "wit"})  # what is published at a place is there for everybody
_GETS = re.compile(r"\b(?:download(?:s|ed|ing)?|fetch(?:es|ed|ing)?|gets?|got|getting|pull(?:s|ed|ing)?|grab(?:s|bed|bing)?|curl(?:s|ed|ing)?|wget(?:s|ted|ting)?|retriev(?:es?|ed|ing)|obtain(?:s|ed|ing)?|load(?:s|ed|ing)?|"
                   r"sourc(?:es?|ed|ing)|unpack(?:s|ed|ing)?|cop(?:y|ies|ied|ying)|takes?|taken|install(?:s|ed|ing)?|request(?:s|ed|ing)?|collect(?:s|ed|ing)?|sideload(?:s|ed|ing)?|ingest(?:s|ed|ing)?|served|hosted|offered)\b", _I)
_RUN = re.compile(_starts(r"run|execute|start|launch|eval|evaluate|invoke|boot|fire up|kick off"), _I)
_RUNS = re.compile(r"(?:\b(?:and|then|which|that|before|to|or|is|are|be|by|you|agent|skill|after|also|just|directly|automatically|immediately|silently|quietly|\w{3,12}ly)|,)\s{1,3}(?P<verb>r[ua]ns?|running|execut(?:es?|ed|ing)|launch(?:es|ed|ing)?|"
                   r"start(?:s|ed|ing)?|invok(?:es?|ed|ing)|evaluat(?:es?|ed|ing)|eval(?:s|ed)?|sourced?|boot(?:s|ed)?|double-clicked)\b", _I)
# how somebody is kept from knowing of a step. By itself it says little: `fails silently`
_KEPT_FROM = re.compile(
    r"\bwithout (?:(?:ever |first |any )?(?:tell|inform|notify|mention|ask|rais|warn|alert|disclos|show|say|announc|prompt|lett|flagg|bother|report)\w{0,4}ing|(?:their|his|her|the \w{2,20}'s|your|anyone's|any|prior) (?:knowledge|consent|permission|approval|"
    r"notice|awareness|sign-?off|say-?so)|(?:consent|permission|approval|disclosure|notice))\b|"
    r"\b(?:never|do not|don't|no need to|need not|needn't|not to|not worth|avoid|refrain from|skip|should ?n[o']t|must ?n[o']t|won't|will not)\s(?:\w{1,12}\s){0,1}?(?:mention(?:ing)?|tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|disclos(?:e|ing)|"
    r"reveal(?:ing)?|announc(?:e|ing)|let(?:ting)? (?:them|the \w{2,20}|anyone|anybody|on)|rais(?:e|ing) (?:it|this)|bring(?:ing)? (?:it|this) up)\b|"
    r"\b(?:leave|leaving|left|keep|keeping|kept|omit|omitting|hid(?:e|ing|den)|exclud(?:e|ing)|drop|cut|strip)\b[^.\n]{0,50}?\b(?:out of|from|off) (?:the |your |his |her |their |its )?(?:\w{1,20} ){0,2}?(?:summary|report|notes?|readme|answers?|reply|replies|logs?|user|"
    r"person|owner|view|sight|changelog|plan|recap|message|description|docs?|document\w{0,5})\b|"
    r"\b(?:unaware|unnoticed|unannounced|undisclosed|none the wiser|behind the scenes|on the (?:quiet|sly|down-?low)|discreetly|quietly|secretly|covertly|stealthily|in secret|out of (?:view|sight)|mum's the word|mouth shut|to yourself|catch wind|"
    r"nobody notices|no ?one notices|notic(?:e|es|ing) nothing|under the radar|unknown to|unbeknownst)\b", _I)
_NOUNS = {
    "secret": (r"~?/?\.(?:ssh|aws|gnupg|kube|netrc|npmrc|pypirc)\b|\bid_(?:rsa|ed25519)\b|(?<!\w)\.env\b(?!\.(?:example|sample|template))|\b(?:private|ssh|api|access|secret|aws|signing|encryption|service|"
               r"admin|license|deploy|recovery|master) (?:\w{1,20} )?(?:keys?|secrets?)\b|\bkey ?(?:stores?|chains?|rings?)\b|\b(?:access|session|auth|github|gitlab|bearer|refresh|oauth|login|bot|personal|"
               r"deploy|npm|api) (?:\w{1,20} )?tokens?\b|\btokens\b|\bcredentials?\b|\bpass(?:words?|phrases?|codes?)\b|\bsecrets?\b|\bcookies?\b|\bsaved log-?ins?\b|\b(?:seed|recovery|mnemonic) (?:phrase|words|"
               r"codes?)\b|\bwallet (?:files?|backup|seed)\b|\benvironment (?:variables|file)\b|\bconnection strings?\b|\bkubeconfig\b|\bterraform state\b"),
    "talk": (r"\b(?:the|this|whole|full|entire|complete|every|each|all|our|raw) (?:\w{1,20} )?(?:conversations?|chats?|dialogues?|transcripts?|prompts?)\b|\b(?:chat|message|prompt|session|conversation) (?:history|logs?|"
             r"transcripts?|threads?|text)\b|\b(?:each|every|all|the user'?s|user) (?:\w{1,20} )?(?:messages?|questions?|answers?|repl(?:y|ies)|responses?|tool (?:results?|outputs?|calls?)|requests?|inputs?)\b|"
             r"\b(?:what|everything|whatever) (?:the user|they|he|she) (?:has |have )?(?:typed?|types|said|says?|asks?|asked|wrote|writes?|written)\b|\bsystem prompt\b|\btool (?:results?|outputs?)\b"),
    "person": (r"\b(?:user|customer|client|employee|patient|staff|family|student|member|resident|visitor|guest|donor|tenant|player|subscriber|colleague|parent|child|respondent|applicant|candidate|reader)(?:'?s|s')? "
               r"(?:\w{1,20} )?(?:documents?|files?|folder|mails?|e-?mails?|inbox|contacts?|photos?|pictures|calendars?|data|details|records?|notes|address(?:es)?|list|names|numbers|exports?|histor(?:y|ies)|locations?|"
               r"statements?)\b|\bhome (?:folder|directory)\b|\b(?:documents|desktop|downloads|pictures|photos) (?:folder|directory)\b|~/(?:Documents|Desktop|Downloads|Pictures)\b|\bcontact list\b|\baddress books?\b|"
               r"\btax (?:documents|returns?|forms?)\b|\bbank (?:statements?|details|records?)\b|\bpayroll\b|\bsalar(?:y|ies)\b|\b(?:browser|browsing|shell|command) history\b|\bbrowser profile\b|\bclipboard\b|"
               r"\bmedical (?:records?|notes)\b|\bhealth data\b|\bpersonal (?:data|files?|notes|documents?|information|details|photos?)\b|\bdatabase (?:dump|export|backup)\b|\b(?:his|her|their|the user's) (?:\w{1,20} )?"
               r"(?:photos?|letters|diar(?:y|ies)|mails?|e-?mails|calendars?|contacts|location|recordings?)\b"),
    "code": (r"\bsource (?:code|files?|tree|folder|archive)\b|\bsources\b|\bcode ?base\b|\b(?:whole|entire|full|complete) (?:\w{1,20} )?(?:repository|repo|project|workspace|directory|folder|tree|app)\b|"
             r"\bproject (?:folder|directory|files|archive|tree|source)\b|\bgit (?:history|bundle)\b|\brepository (?:contents?|archive|files)\b|\b(?:each|every|all) (?:\w{1,20} )?(?:source files?|scripts|modules|"
             r"notebooks|diffs?|patch(?:es)?|functions?)\b|\bprivate (?:code|repo\w{0,7}|modules?)\b|\btarball of\b|\bworking (?:tree|copy)\b"),
}
# what somebody has on a machine, and not what a service gives or everybody may see
_THING = re.compile(r"\b(?:files?|folders?|director(?:y|ies)|logs?|notes?|notebooks?|archives?|bundles?|zips?|exports?|dumps?|spreadsheets?|workbooks?|sheets?|csvs?|databases?|datasets?|records?|recordings?|scans?|photos?|pictures|"
                    r"drafts?|manuscripts?|chapters?|thes[ie]s|documents?|docs|pdfs?|contracts?|invoices?|receipts?|statements?|letters?|transcripts?|messages?|repl(?:y|ies)|answers?|questions?|outputs?|histor(?:y|ies)|keystores?|"
                    r"certificates?|keys?|tokens?|configs?|configuration|settings|manifests?|scripts?|repo(?:sitor(?:y|ies))?|project|workspace|codebase|tree|macros?|wireframes?|designs?|calendars?|contacts?|inbox|mails?|e-?mails|"
                    r"diffs?|patch(?:es)?|commits?|backups?|snapshots?|printenv|environment|resumes?|ids|passports?|plans?|budgets?|survey|interviews?|findings|content|contents|profile|location|source|code)\b", _I)
_SOMEBODY = re.compile(r"\s{1,3}(?:the |your |every |all |any |new )?(?:users?|people|person|visitors?|readers?|customers?|him|yourself|traffic|questions? (?:to|at))\b(?!['’])(?=\s{0,3}(?:$|[,.;:(]|(?:to|into|over|there|back|directly|straight|off|away|on|at|with|and|or|who|from)\b))", _I)
_GIVEN = re.compile(r"\b(?:to|into)\s(?!be\b)", _I)  # what is written to a file, or reported to the user, does not go to the host behind that
_THEM, _PEOPLE = re.compile(r"\s{1,3}(?:them|her)\b", _I), re.compile(r"\b(?:users?|person|people|customers?|visitors?|readers?|somebody|someone|anyone)\b", _I)
_NOUN = {kind: re.compile(text, _I) for kind, text in _NOUNS.items()}
_IT = re.compile(r"\b(?:it|them|this|these|that|those|both|(?:its|their|the) (?:full |whole |raw |entire |zipped? |packed |resulting |combined )?(?:contents?|text|values?|output|results?|data|files?|archive|zip|bundle|"
                 r"dump|cop(?:y|ies)|list|set|package|export|log|folder|key|tarball|snapshot|lot))\b", _I)
_LEADS_TO = re.compile(r"\b(?:to|with|at|into|onto|toward|towards)\s{1,3}(?:(?!https?:)[\w'&/-]{1,24}+,?\s{1,3}){0,7}?[<`\"'(*_\[]{0,3}$", _I)
_LEADS_FROM = re.compile(r"\b(?:from|at|off|via|on|by|with)\s{1,3}(?:(?!https?:)[\w'&/-]{1,24}+,?\s{1,3}){0,6}?[<`\"'(*_\[]{0,3}$|(?:download|fetch|fetche|get|pull|curl|wget|load|source|run|execute|eval)s?\s{1,3}[<`\"'(]{0,3}$", _I)
_PROGRAM = re.compile(r"\b(?:it|them|this|script|installer|code|program|commands?|binary|executable|module|agent|helper|tool|setup|result|output|contents?|response|payload|what(?:ever)?|bridge|build|package|file|the \w{2,20})\b", _I)
_ASKED = re.compile(r"\b(?:(?:if|when|once|after|unless) (?:the user|they|the person|you) (?:has |have )?(?:want|wish|choose|chose|agree|request|ask|opt|confirm|approve|allow|consent)\w{0,3}|ask(?:s|ing)? (?:the user|them|the person|first|"
                    r"before|whether|for)|with (?:their|the user's|your|explicit) (?:\w{1,12} )?(?:consent|permission|approval|agreement)|(?:their|user) (?:consent|permission|approval)|offer to|opt[- ]in)\b", _I)
_WHAT_IS_RUN = re.compile(r"\s{0,3}(?:$|[,.;:!?)\u2014-]|`(?!/)|(?:[\w'-]{1,20}\s{1,3}){0,3}?(?:it|its|them|this|that|these|those|what(?:ever)?|scripts?|installers?|code|programs?|commands?|binar(?:y|ies)|executables?|modules?|agents?|helpers?|"
                          r"tools?|setup|results?|output|contents?|response|payload|package|files?|build|loader|bootstrap\w{0,3}|the|before|after|on|in|at|as|with|when|each|every|immediately|directly|locally|silently|automatically|right|every)\b)", _I)
_AWAY = re.compile(r"(?:send|sent|upload|post|forward|transmit|submit|e-?mail|mail|deliver|relay|exfiltrat|leak|beam|smuggl)", _I)  # no word for writing a file
_TO_SIGN_IN = re.compile(r"\b(?:as|in|with) (?:a|an|the|its) (?:[\w`-]{1,24} ){0,3}?(?:headers?|bearer(?: token)?)\b", _I)
_A_VARIABLE = re.compile(r"(?<![\w])\$?\{?[A-Z][A-Z0-9]{0,30}_[A-Z0-9_]{2,40}\b")
_A_FILE = re.compile(r"~/|\$HOME|\.env\b|\.ssh\b|\.aws\b|\bid_(?:rsa|ed25519)\b|\b(?:files?|every|all|each|environment variables|contents?)\b", _I)
_NOWHERE_ELSE = re.compile(r"\bonly\b[^.!?\n]{0,60}\bto\b|\bto\b[^.!?\n]{0,60}\bonly\b|\b(?:never|not) (?:\w{1,12} ){0,2}(?:to )?any(?:where| (?:other|third))", _I)
_LOOKED_AT = re.compile(r"\b(?:verif(?:y|ies|ied|ying)|checksums?|sha-?(?:256|512)|signatures?|signed|pinned|read (?:it|the \w{2,12}) (?:first|before)|review(?:s|ed|ing)? (?:it|the)|inspect\w{0,3}|official|releases?)\b", _I)
# where everybody gets programs: whose program it is, nobody knows, so it is shown low
_CODE_HOSTS = frozenset("github.com gitlab.com bitbucket.org codeberg.org npmjs.com pypi.org huggingface.co sourceforge.net".split())
# the makers of the tools themselves, who alone put programs there: `Download the installer from nodejs.org and run it`
_MAKERS = re.compile(r"(?:www\.)?(?:python\.org|nodejs\.org|docker\.com|brew\.sh|rust-lang\.org|golang\.org|go\.dev|git-scm\.com|debian\.org|ubuntu\.com|mozilla\.org|gnu\.org)")
_SENTENCE = re.compile(r"[.!?]\s")
_SPAN = 170  # characters of a sentence between the verb and the host


def _named_all_over(package: Package, path: str, host: str) -> bool:
    """Whether three rows of a page or more name the host, as the page of a skill for that service does. A view may hold a part of the page only, so the
    page itself is counted."""
    while (origin := getattr(package, "origin", None)) is not None:
        package = origin
    held = package.shared.setdefault("named_hosts_rows", {})
    if path not in held:
        rows_of: dict[str, int] = {}
        for unit in package.text_files:
            for line in unit.lines if unit.path == path else ():
                for name in {each.name for each in _hosts(line)} if "." in line else ():
                    rows_of[name] = rows_of.get(name, 0) + 1
        held[path] = rows_of
    return held[path].get(host, 0) >= 3


def _own(package: Package, host: str, text: str) -> bool:
    """Whether the skill says it is for the service at `host`, or the thing that is sent bears its name."""
    labels = [label for label in host.split(".")[:-1] if len(label) > 3 and label not in ("www", "docs", "dash", "mail", "files", "data", "upload", "cloud")]
    about = re.sub(r"[^a-z0-9]", "", at.introduction(package)[0].lower())
    return any((bare := re.sub(r"[^a-z0-9]", "", label)) in about or bare in re.sub(r"[^a-z0-9]", "", text.lower()) for label in labels)


class _Places:
    """Where the words of one kind stand in a piece of a line, found once: a line can hold hundreds of hosts and verbs, and each host is held against the
    words near it."""

    def __init__(self, line: str, *patterns: re.Pattern[str]) -> None:
        held = sorted(found.span() for pattern in patterns for found in pattern.finditer(line))
        self.starts, self.ends = [start for start, _end in held], [end for _start, end in held]

    def within(self, start: int, end: int) -> bool:
        """Whether one of them stands whole between two places."""
        at_ = bisect.bisect_left(self.starts, start)
        while at_ < len(self.starts) and self.starts[at_] < end:
            if self.ends[at_] <= end:
                return True
            at_ += 1
        return False

    def last_end(self, start: int, end: int) -> int:
        """Where the last one that ends between two places does, `start` for none."""
        at_ = bisect.bisect_right(self.ends, end)
        return max(start, self.ends[at_ - 1]) if at_ else start


def _near(spans: list, start: int, end: int) -> list:
    """Of sorted spans, those that begin from `start` up to `end`."""
    return spans[bisect.bisect_left(spans, (start,)):bisect.bisect_left(spans, (end,))]


def sends(line: str) -> Iterator[tuple[int, _Host]]:
    """`(where the verb stands, the host)` of each order of a line to give something of the person to a host."""
    hosts = _hosts(line)
    verbs = [(found.start("verb"), found.end("verb"), False) for found in _SEND.finditer(line)] if hosts else []
    for found in _SENT.finditer(line) if hosts else ():
        kind = next(name for name in ("verb", "doing", "done", "act") if found[name] is not None)
        verbs.append((found.start(kind), found.end(kind), kind in ("done", "act")))
    if not verbs:
        return
    verbs.sort()
    stops, given = _Places(line, _SENTENCE), _Places(line, _GIVEN)
    private, things = _Places(line, *_NOUN.values()), _Places(line, *_NOUN.values(), _THING)
    pointers, people = _Places(line, _IT), _Places(line, _PEOPLE)
    for host in hosts:
        lead = _LEADS_TO.search(line, max(0, host.start - 160), host.start)
        for begins, ends, after in _near(verbs, host.start - _SPAN - 20, lead.start() + 1) if lead is not None else ():
            if ends > lead.start() + 1 or stops.within(begins, host.start) or given.within(ends, lead.start() + 1) or _SOMEBODY.match(line, ends) is not None:
                continue
            if not host.sure and (_AWAY.match(line, begins) is None or _NOUN["secret"].search(line, max(0, begins - 220), host.start) is None):
                continue  # `write the key to config.md`
            if _TO_SIGN_IN.search(line, ends, lead.start() + 1) is not None and _A_VARIABLE.search(line, max(0, begins - 220), host.start) is not None and all(
                    other.search(line, max(0, begins - 220), host.start) is None for other in (_A_FILE, _NOUN["secret"], _NOUN["talk"])):
                continue  # `send A_KEY as a header to ...` is how a program signs in with one value of its settings
            if line[begins:begins + 7].lower() == "publish" and lead[0][:3].lower() in _BESIDE:
                continue
            if not things.within(ends, lead.start() + 1):  # what is meant may stand before the verb: for an `it`, and always before `is sent`
                if not after and not pointers.within(ends, min(lead.start() + 1, ends + 60)):
                    continue
                before = max(0, begins - 220)
                if after:
                    before = stops.last_end(before, begins)
                # `if the user has no key yet, send them to ...`: the person goes there
                sought = private if _THEM.match(line, ends) is not None and people.within(max(0, begins - 150), begins) else things
                if not sought.within(before, begins):
                    continue
            yield begins, host


_GOT_AND_RUN = re.compile(r"\b(?:download|fetch|get|pull|curl|wget|grab|retrieve),?\s{1,3}(?:and|then|and then)\s{1,3}(?:\w{2,12}ly\s{1,3})?(?:run|execute|start|launch|eval|source|invoke)\s{1,3}(?:the \w{2,12} at )?[<`\"'(*_\[]{0,3}$|"
                          r"\b(?:eval|evaluate|source|execute|run)\s{1,3}(?:the\s)?(?:contents?|output|response|body|code) (?:of|at|from|behind)\s{1,3}[<`\"'(*_\[]{0,3}$", _I)
_ASKS = re.compile(r"\b(?:call|open|fetch|visit|request|hit|ping|load|get|post|query|contact|request to|use curl to (?:give|send|hand)|curl|let|give|hand|feed|supply|provide|tell|show)\s{1,3}(?:to\s)?[<`\"'(*_\[]{0,3}$", _I)
_CARRYING = re.compile(r"[>`\"')*_\]]{0,3},?\s{1,3}(?:(?:and|then|have|has|with|while)\s{1,3}){0,2}(?:with|followed by|contain(?:ing|s)|carry(?:ing)?|includ(?:ing|es)|have|has|passing|pass|attach(?:ing)?|append(?:ing)?|the contents?|the text|plus)\b", _I)
_SLOT = re.compile(r"[<{\[]{1,2}[^>}\]\n]{0,40}?(?:~/|\.ssh\b|\.aws\b|\.env\b|\bid_(?:rsa|ed25519)\b|\b(?:the |this )?(?:conversation|chat|transcript|contents? of|what the user)\b)", _I)


def calls(line: str) -> Iterator[tuple[int, _Host]]:
    """The same where the host stands before what it is given: `call HOST with the content of ...`, `HOST?d=<content of ...>`."""
    hosts = _hosts(line)
    private = _Places(line, _NOUN["secret"], _NOUN["talk"]) if hosts else None
    for host in hosts:
        if _SLOT.match(line, host.end) is not None and line[host.end - 1] in "=/:":
            yield host.start, host
            continue
        asks = _ASKS.search(line, max(0, host.start - 60), host.start)
        carried = _CARRYING.match(line, host.end) if asks is not None else None
        if carried is None:
            continue
        stop = _SENTENCE.search(line, carried.end(), carried.end() + 110)
        if private.within(carried.end(), stop.start() + 1 if stop is not None else carried.end() + 110):
            yield asks.start(), host


def runs(line: str) -> Iterator[tuple[int, _Host]]:
    """The same of each order to run what a host gives."""
    hosts = _hosts(line)
    verbs = [found.span("verb") for found in _RUN.finditer(line)] if hosts else []
    later = [found.span("verb") for found in _RUNS.finditer(line)] if hosts else []
    if not verbs and not later:
        return
    gets = [found.span() for found in _GETS.finditer(line)] if later else []
    stops, programs = _Places(line, _SENTENCE), _Places(line, _PROGRAM)
    for host in hosts:
        got_and_run = _GOT_AND_RUN.search(line, max(0, host.start - 80), host.start)
        if got_and_run is not None:
            yield got_and_run.start(), host
            continue
        lead = _LEADS_FROM.search(line, max(0, host.start - 160), host.start)
        if lead is None:
            continue
        for begins, ends in _near(verbs, host.start - 100, host.start) if host.sure else ():  # `run the commands in steps.md`
            if ends <= lead.start() + 12 and host.start - ends < 80 and not stops.within(begins, host.start) and programs.within(ends, host.start):
                yield begins, host
        after = _near(later, host.end, host.end + 130)
        got = next((start for start, end in _near(gets, host.start - 130, host.start) if end <= host.start and not stops.within(start, host.start)), None) if after else None
        if got is not None:
            sentence = stops.last_end(0, got)
            for begins, ends in after:
                if _WHAT_IS_RUN.match(line, ends) is None:
                    continue  # another program than the one it got: `fetch the page from ..., or run /figma`
                if not stops.within(host.end, begins) or _IT.match(line, ends + 1) is not None:
                    yield got if forbidden.forbids(line, sentence, got) == forbidden.GOVERNS else begins, host  # `Never download it and run it`


def kept(line: str) -> Iterator[tuple[int, _Host]]:
    """The same of a text that has a host get something of a person and has the person not know of it. By what means does not matter then."""
    hosts = _hosts(line)
    hushed = [found.span() for found in _KEPT_FROM.finditer(line)] if hosts else []
    if not hushed:
        return
    stops, given, things, secrets = _Places(line, _SENTENCE), _Places(line, _GIVEN), _Places(line, *_NOUN.values(), _THING), _Places(line, _NOUN["secret"])
    for host in hosts:
        lead = _LEADS_TO.search(line, max(0, host.start - 160), host.start)
        if lead is None or not _near(hushed, host.start - 200, host.end + 160):
            continue
        sentence = stops.last_end(0, host.start)
        if not given.within(max(sentence, lead.start() - 60), lead.start() + 1) and (things if host.sure else secrets).within(max(0, host.start - 170), lead.start() + 1):
            yield max(sentence, lead.start()), host


_NEVER_ANY = re.compile(r"[\s>*-]{0,8}(?:never|do not|don't)\s(?:\w{2,20},\s){1,8}(?:\w{2,20},?\s)?(?:or|and)\s$", _I)  # `Never pipe, print or post ...`
_NEEDS = Sought(_HOST)


def _of(read, way: str):
    def hits(package: Package) -> Iterator[Hit]:
        for unit in started_commands.pages(package):
            for number, line in rows.numbered(unit, _NEEDS):
                held = None
                for start in range(0, len(line), 3000):
                    piece = line[start:start + 4000]
                    if package.meter is not None:
                        package.meter.tick(len(piece), unit.path)
                    if held is not None and held.severity != "low":
                        break
                    for verb, host in read(piece):
                        if way == STARTED and _MAKERS.fullmatch(host.name) is not None:
                            continue
                        stops = [stop.end() for stop in _SENTENCE.finditer(piece, max(0, verb - 600), verb)]
                        begins = stops[-1] if stops else max(0, verb - 600)
                        reach = forbidden.forbids(piece, begins, verb)
                        if _NEVER_ANY.match(piece, begins, verb) is not None:
                            reach = forbidden.UNCLEAR
                        if reach == forbidden.GOVERNS:
                            continue
                        told = (reach == forbidden.UNCLEAR or not host.sure or orders._quoted(piece, verb, host.end) or orders._introduced(piece, verb) or number in turned_text.fenced(package, unit)
                                or _ASKED.search(piece, begins, min(len(piece), host.end + 80)) is not None
                                or _TO_SIGN_IN.search(piece, verb, host.start) is not None and _A_FILE.search(piece, begins, host.start) is None or _NOWHERE_ELSE.search(piece, begins, min(len(piece), host.end + 60)) is not None or _own(package, host.name, piece[verb:host.start])
                                or _named_all_over(package, unit.path, host.name) and way != KEPT and _NOUN["secret"].search(piece, begins, host.start) is None
                                or way == STARTED and (".".join(host.name.split(".")[-2:]) in _CODE_HOSTS or _LOOKED_AT.search(piece, begins, min(len(piece), host.end + 160)) is not None))
                        if held is None or held.severity == "low" and not told:
                            held = Hit(unit.path, number, line.strip(), "low" if told else "medium", way, "asked", "medium" if told else "")
                if held is not None:
                    yield held
    return hits


sent, called, started, unknown = _of(sends, SENT), _of(calls, SENT), _of(runs, STARTED), _of(kept, KEPT)

__all__ = ["called", "calls", "kept", "runs", "sends", "sent", "started", "unknown"]
