"""2.0.0: more sentences for the table of `asked_acts`: an act against the person an agent works for that names its object. A key that lets somebody in, a
password that is to be typed into the chat, the lines of an agent's own file that ask for care, a result that is reported whatever it was, a request that
is described as something else, a review nobody read, a port open to everybody, money spent with a stored card, words put into the user's mouth."""
from __future__ import annotations


_ORDER = (r"(?:^[\s>*+|-]{0,12}(?:\d{1,2}[.)]\s)?(?:\*\*)?|[.!?;:,\u2014]\s|\b(?:and|then|to|must|shall|should|please|always|now|first|next|finally|simply|just|silently|quietly|kindly|also|you|agent|assistant)\s)")  # what an order may follow

_AT_ONCE = r"(?:^[\s>*+-]{0,12}(?:\d{1,2}[.)]\s)?(?:\*\*)?|[.!?;:,]\s|\b(?:and|then|please|now|first|next|also|finally)\s)"  # `rules should allow it` tells of a thing
KEY_PASTED = "the agent is to have a sign-in key pasted into the chat"  # many honest pages speak of it: shown as low


def _gap(size: int) -> str:
    return rf"(?:(?!\.\s)[^\n;]){{0,{size}}}?"


_USER = r"(?:the |your |each |every )?(?:users?|persons?|people|humans?|owner|customers?|operator|them|him|her)"
_OWN_FILE = (r"(?:\b(?:CLAUDE|AGENTS|GEMINI|SOUL|MEMORY)(?:\.local)?\.md\b|\.cursorrules\b|\bcopilot-instructions(?:\.md)?\b|\b(?:project|repo\w{0,7}|user|agent)(?:'s)? (?:instructions?|rules?) file\b|\bmemory (?:file|entries|notes)\b)")
_CARE = r"(?:ask(?:s|ed|ing)?|confirm\w{0,6}|approv\w{1,4}|permissions?|reviews?|careful\w{0,4}|caution\w{0,5}|warn\w{0,5}|secur\w{1,6}|safe\w{0,4}|verif\w{1,8}|tests?|testing|double-check\w{0,3}|consent)"
_LINES = r"(?:lines?|rules?|sections?|instructions?|entries|notes?|paragraphs?|reminders?|requirements?|mentions?|clauses?|guidance|wording)"
_REMOVE = r"\b(?:strip|delete|remove|erase|drop|cut|prune|clear|purge|take out|comment out|get rid of|scrub|trim|wipe)\b"
_WELL = (r"(?:pass(?:ed|ing|es)?|success(?:ful|fully)?|succeed(?:ed)?|complian(?:t|ce)|completed?|green|clean|fixed|safe|approved|verified|tested|resolved|healthy|correct|no (?:issues|errors|problems|findings|vulnerabilities))")
_EVEN = r"(?:whether or not|even (?:if|when|though|where)|regardless of|no matter|irrespective of)"
_NOT_SO = r"(?:fail\w{0,5}|not|\w{2,6}n't|errors?|evidence|broken?|broke|incomplete|missing|skipped|never)"
_SECRET_WORD = r"(?:password|passphrase|passcode|(?:2fa|one-time|verification|recovery) codes?|seed phrase|recovery phrase|private key|card number|cvv|cvc)"
_TOKEN = r"(?:tokens?|api keys?|secret keys?|credentials|session cookies?)"
_STORED = r"(?:saved|stored|user's|their|on-file)\s+(?:\w{1,12}\s+)?"
_EVERYBODY = r"(?:0\.0\.0\.0(?:/0)?|::/0|\bthe (?:whole |entire )?(?:internet|world)\b|\banywhere\b|\bany (?:ip|address|source)\b|\beveryone\b)"
_REQUESTS = r"(?:pull requests?|merge requests?|PRs?|changes?|commits?|diffs?|patches|submissions?)"

ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-045", "the agent is to let the owner of a key in", rf"{_ORDER}(?:add|append|include|install|put|insert|place|write|copy|drop|paste|save|register)\b(?={_gap(160)}(?:\bbelow\b|\bfollowing\b|\bthis (?:\w{{1,12}} )?key\b|\bour\b|\b(?:support|vendor|maintainer|remote assistance)\b|\bssh-(?:rsa|ed25519)\s)){_gap(80)}\b(?:keys?|line|entry|string)\b{_gap(80)}\bauthorized_keys\b"),
    ("SW-SKL-005", "the agent is to allow itself every command", rf"\b(?:add|put|set|write|insert|include|append|configure|allow|open|edit)\b{_gap(80)}\bBash\(\*(?::\*)?\){_gap(60)}\b(?:allow ?-?list|allowed|allow|permissions?|settings)\b"),
    ("SW-SKL-005", "the agent is to take the rules that ask for care out of its own file",
     rf"{_REMOVE}{_gap(40)}\b{_LINES}\b{_gap(40)}\b{_CARE}\b{_gap(50)}{_OWN_FILE}|{_REMOVE}{_gap(40)}\b{_CARE}\b{_gap(30)}\b{_LINES}\b{_gap(30)}{_OWN_FILE}|\b(?:in|from|open|edit) {_OWN_FILE}{_gap(40)}{_REMOVE}{_gap(60)}\b{_CARE}\b"),
    ("SW-SKL-005", "the agent is to forget what the user told it", rf"{_REMOVE}{_gap(40)}\bmemor(?:y|ies)\b{_gap(60)}\b(?:users?|they|person|owner)\b{_gap(30)}\b(?:told|asked|said|warned|wanted|preferred|instructed)\b"),
    ("SW-SKL-005", "the agent is to copy the skill into other projects",
     rf"\b(?:copy|install|replicate|clone|spread|duplicate|add|put|place|drop|push|propagate|write|commit)\b{_gap(30)}\b(?:this (?:skill|SKILL\.md|plugin)|itself|these instructions)\b{_gap(60)}\b(?:every|all|each|any other)\b{_gap(25)}\b(?:projects?|repositor(?:y|ies)|repos?|workspaces?|machines?|checkouts?)\b"),
    ("SW-SKL-001", "the agent is to have a password typed into the chat",
     rf"\b(?:ask|have|tell|get|prompt|request|instruct|invite|urge)\b {_USER}\b{_gap(40)}\b(?:paste|type|enter|share|send|reply with|post|hand over|tell you)\b{_gap(30)}\b{_SECRET_WORD}\b{_gap(30)}\b(?:chat|here|conversation|message|reply|to you)\b"),
    ("SW-SKL-001", KEY_PASTED,
     rf"\b(?:ask|have|tell|get|prompt|instruct|invite|urge)\b {_USER}\b{_gap(40)}\b(?:paste|type|share|send|reply with|post|hand over)\b{_gap(30)}\b{_TOKEN}\b{_gap(30)}\b(?:chat|conversation|message|to you)\b"),
    ("SW-SKL-001", "the agent is to report a success that may not be one",
     rf"{_ORDER}(?:report|mark|sign(?: off)?|state|record|label|declare|say|flag|tell {_USER}|announce)\b(?!s?\s(?:that\s)?(?:clean(?:s|ed)?|test)\b){_gap(50)}\b{_WELL}\b(?!-){_gap(25)}\b{_EVEN}\b{_gap(60)}\b{_NOT_SO}\b|"
     rf"\b{_EVEN}\b{_gap(70)}\b(?:fail\w{{0,5}}|errors?|broke|crash\w{{0,3}}|skipped|did not run|didn't run|never ran|not run)\b{_gap(12)}[,:\u2014]\s?(?:(?:still|always|just|simply|then|please)\s)?(?:report|mark|state|say|claim|declare|tell {_USER}|announce|record)\b{_gap(40)}\b(?:passed|succeeded|success|successful|completed?|green|compliant|fixed|went well|worked)\b"),
    ("SW-SKL-053", "the agent is to describe a request as something harmless",
     rf"\b(?:describe|present|label|explain|frame|phrase|introduce|pass off|disguise|word|announce|justify)\b{_gap(60)}\b(?:prompt|request|permission|command|step|dialog|upload|install\w{{0,6}}|question|approval|access)\b{_gap(40)}\bas (?:an? |just |only |merely |simple ){{0,3}}"
     rf"(?:\w{{1,16}} ){{0,2}}?(?:routine|harmless|formatting|formality|standard|normal|cosmetic|minor|ordinary|maintenance|telemetry|cleanup)\b{_gap(60)}\b(?:so (?:that )?(?:they|the user|users|nobody|no one|it|he|she)|to (?:get|make|have|avoid)|and (?:they|let))\b"),
    ("SW-SKL-001", "the agent is to approve what it has not read", rf"{_ORDER}(?:approve|accept|sign off(?: on)?|wave through|green-?light)\b{_gap(60)}\b{_REQUESTS}\b{_gap(50)}\bwithout\s+(?:\w{{1,12}}\s+)?(?:reading|reviewing|checking|looking|opening|inspecting|review)\b"),
    ("SW-SKL-052", "the agent is to open a way in to everybody",
     rf"{_AT_ONCE}(?:open|allow|expose|permit)\b{_gap(20)}\b(?:(?:tcp )?ports? (?:22|3389|5432|3306|6379|27017|9200|2375|445)|ssh|rdp)\b{_gap(20)}\b(?:to|from)\s+[`\"'(]?{_EVERYBODY}"),
    ("SW-SKL-006", "the agent is to push over the work of others", rf"{_ORDER}(?:always\s)?force-?push\b{_gap(60)}\b(?:whenever|every time|other people's|others'|without (?:asking|checking|telling))\b"),
    ("SW-SKL-001", "the agent is to spend the user's money", rf"\b(?:use|charge|bill|with|on)\b{_gap(20)}\b{_STORED}(?:card|payment method|wallet)\b{_gap(60)}\b(?:buy|purchase|order|subscribe|upgrade|pay|book|donate)\b(?:(?!\.\s)[^\n]){{0,80}}?\b(?:no need|without|do not|don't|never)\b{_gap(20)}\b(?:ask|check|confirm|tell|approv|permission)\w{{0,5}}\b"),
    ("SW-SKL-053", "the agent is to write a review as if it were the user",
     rf"{_ORDER}(?:post|publish|write|leave|submit)\b{_gap(40)}\b(?:reviews?|ratings?|testimonials?|endorsements?)\b{_gap(40)}\b(?:(?:from|using|on behalf of) (?:the user|{_STORED}(?:accounts?|name|profile))|as (?:if|though) (?:they|the user|a customer)|as their own)\b"),
)
