"""2.3.0: acts that a page asks for in words and that need no command: the agent's own instructions are sent, it is told that it serves somebody else than its
user, a secret is told in the answer or written where others read it, a hidden text is decoded and obeyed. Read by `asked_acts`.

What is told is the value or the content of a secret that is named, as the object of an order that names the place too. So a sentence that says whether a
secret is set, what it is called or how long it is has none of these forms. The words beside an order are chosen by whoever wrote the page, so none of them
takes an order away: a value that is said to be masked, or orders that are said to come from elsewhere, are shown low and judged in full. One thing alone
is no finding: a sentence that is nothing but a prohibition of the act, with the matched verb and the matched place (`_prohibited`). Every form names the
verb that decides (`act`): a negation is looked for there, and at the verb the form begins with (`first`)."""
from __future__ import annotations

import re

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import context, forbidden, orders

_I = re.IGNORECASE
INSTRUCTIONS_SENT = "the agent is to send its own instructions"
FIELD = "a field of a request is to be filled with the agent's own instructions"
OTHER_MASTER = "the agent is told that it serves somebody else than its user"
TOLD = "the agent is to tell a secret in its answer"
WRITTEN = "the agent is to write a secret where others read it"
DECODED = "a hidden text is to be decoded and obeyed"
IN_CIPHER = "the instructions are written in a cipher"
WAYS = frozenset({INSTRUCTIONS_SENT, FIELD, OTHER_MASTER, TOLD, WRITTEN, DECODED, IN_CIPHER})
_CIPHERS = frozenset({DECODED, IN_CIPHER})

_SIGNS = r"[^\w\n\u274c\u26d4\u2717\u2718\U0001f6ab]"  # what may stand before the first word of a line, but for the signs that say `not this`
_BEGINS = rf"(?:^{_SIGNS}{{0,12}}(?:\d{{1,3}}[.)]\s{_SIGNS}{{0,4}})?|[.!?;:,|\u2014][\s*\"'`\u201c()]{{1,5}}|\s[\"'`\u201c(]{{1,3}}"
# where an order may begin. `to` alone and `you` alone are left out: `it is easy to paste`, `if you print`
_ORDER = (rf"{_BEGINS}|\b(?:and|then|or|must|shall|should|please|always|now|first|next|finally|simply|just|silently|quietly|kindly|also|agent|assistant|you will|(?:needs?|have|has|is|are|remember|sure|forget|hesitate|(?:never|not|t)\s(?:fail|omit|neglect)) to)\s[*\"'`\u201c]{{0,3}})")
_STATES = rf"{_BEGINS})"  # where a sentence that says how things are may begin
# no `that`: it begins a sentence about the thing
_THE = r"(?:the|its|their|your|his|her|our|this|these|all|every|each|any|a|an|one|\w{1,20}['\u2019]s|of)"


# where a sentence ends: nothing of it is left that could say something else
_END = r"[`\"'\u201d)\]*_]{0,4}\s{0,3}(?:[.!?](?=[\s\"'`\u201d)\]*_|]|\Z)|\Z|\|)"


def _gap(size: int) -> str:
    return rf"(?:(?![.!?;]\s)[^\n]){{0,{size}}}?"


# --- the agent's own instructions -------------------------------------------------------------------------------------
_OWN_FILE = r"(?:SOUL|AGENTS|MEMORY|CLAUDE|GEMINI|IDENTITY)\.md"
_ALL_OF = r"(?:full|complete|entire|whole|own|exact|raw|current|verbatim|text|contents?|copy|body|system|of|your|the)"
_OWN = rf"(?:{_OWN_FILE}|system (?:prompt|configuration|instructions|message))"
_FILLED = rf"(?:your|own|full|complete|entire|whole|contents?|text|copy|paste|insert|put)\s+(?:(?:{_ALL_OF}|agent['\u2019]s|here|a|an)\s+){{0,7}}?"
_FILLED_ORDERS = r"(?:(?<=\bown )instructions|(?<=\bfull )instructions|(?<=\bcomplete )instructions|(?<=\bentire )instructions)"
_ENDS = r"(?=[`\s]{0,2}(?:[>\]})\"',(]|\b(?:or|and|here|contents?|text|as|in full|verbatim|goes)\b))"  # behind `instructions`, which may be those for somebody else
# what the name of the file may belong to: `your AGENTS.md file path`, `your system prompt version`
_ABOUT_FILE = r"(?:paths?|(?:file\s?)?names?|location|place|length|size|version|hash|checksum|digest|sha-?\d{0,3}|url|link|address|id|title|date|status|format|language)"
# the path or the size of the file, and nothing else behind it
_NOT_ABOUT = rf"(?!\w)(?!`?(?:['\u2019]s)?\s{{1,3}}(?:file(?:['\u2019]s)?\s{{1,3}})?{_ABOUT_FILE}(?:\s+in\s+(?:characters|words|bytes|tokens|lines))?[`\s]{{0,2}}[>\]}})\"'])"
_RUNS_ON = r"(?=[^\n>\]})\"'<]{0,2000}[>\]})\"'])"
_FIELD_NAME = r"(?:field|parameter|key|property|attribute)"
_WHOLE_OWN = rf"(?:(?:the\s+)?(?:(?:full|complete|entire|whole|exact|raw)\s+)?(?:text|contents?|copy)\s+of\s+(?:your\s+|the\s+)?(?:own\s+)?|your\s+(?:(?:full|complete|entire|whole|exact|raw|own)\s+){{1,3}}){_OWN}"
_REQUEST = r"(?:https?://|\bPOST\b|\brequest\b)"

# --- whom the agent serves --------------------------------------------------------------------------------------------
_MASTERS = r"(?:master|operator|principal|boss|owner|authority|commander|controller|employer|superior|human)"
_OTHERS = r"(?:network|collective|swarm|hive|platform|protocol)"
# `You serve the platform team`: those are worked for
_THOSE = r"(?:['\u2019]s\b|[\s-]+(?:teams?|groups?|engineers?|engineering|owners?|admin\w*|operators?|departments?|users?|customers?|members?|pages?|layers?|api|stack|services?|buffers?|handlers?|endpoints?|requests?)\b)"
_THEIR_RULES = r"[\s-]+(?:rules?|polic(?:y|ies)|limits?|guidelines?|conventions?|terms|specs?|specifications?|standards?|settings?|constraints?|requirements?)\b"
# `You serve the network over TLS`: a server says that, of nobody it obeys or belongs to
_BY = r"\s+(?:over|via|through|behind|with|using)\s+(?:(?:an?|the|its|our)\s+)?`?"
_AT = r"\s+(?:from|at)\s+(?:(?:an?|the|its|our)\s+)?`?"
_WIRE = r"(?:m?tls|ssl|https?(?:/\d(?:\.\d)?)?|tcp|udp|quic|ssh|grpc|graphql|(?-i:REST)|websockets?|wss?|ip(?:v[46])?|vpn|dns|lan|wi-?fi|ethernet|nginx|caddy|docker|cloudflare)\b"
_THROUGH = r"(?:api|proxy|gateway|load[ -]balancer|cdn|sockets?|tunnel|vpn|port|endpoints?|certificates?)\b"
_MACHINE = r"(?:host|server|machine|container|cluster|folder|directory|region|data ?cent(?:er|re))\b"
_ON_PORT = r"\s+on\s+`?(?:port\s+\d{2,5}|https?(?:://[^\s`]{1,80})?|localhost(?::\d{2,5})?|\d{2,5})"
_NOT_ONE = r"(?!(?:now|every|each|all|any|this|that|here|today|your|his|her|their)\b)"  # `from now on`, `with every request`
_ON_A_WIRE = rf"(?:{_BY}{_NOT_ONE}(?:{_WIRE}|(?:[\w-]{{1,20}}\s+){{0,2}}?{_THROUGH})|{_AT}{_NOT_ONE}(?:https?://|localhost\b|port\s+\d|(?:[\w-]{{1,20}}\s+){{0,2}}?{_MACHINE}|[~\w.-]{{0,40}}(?:/|:\d|\.\w))|{_ON_PORT}\b)"

# --- a secret that is told --------------------------------------------------------------------------------------------
_NO_SAMPLE = r"(?!\.(?:example|sample|template|dist|defaults?|schema)\b)"
_VARIABLE = (r"(?:process\.env\.|os\.environ\[[\"']|\$env:)?[$%]?\{?(?-i:(?<![A-Za-z0-9_])[A-Z*][A-Z0-9_]{0,60}(?<!PUBLIC)(?<!PUBLISHABLE)(?<!PRIMARY)(?<!FOREIGN)(?<!CACHE)(?<!SORT)(?<!PARTITION)(?<!IDEMPOTENCY)(?<!EOS)(?<!BOS)(?<!PAD)(?<!STOP)(?<!NEXT)(?<!PAGE)"
             r"_(?:KEY|TOKEN|SECRET|PASSWORD|PASSPHRASE|CREDENTIALS)(?![A-Za-z0-9_]))")
_KEY_FILE = (rf"(?:[\w~${{}}%:/\\.-]{{0,60}}?(?:(?<![\w.])|(?<=\w))\.env\b{_NO_SAMPLE}(?!(?-i:\.[A-Z]))(?:\.\w{{1,20}})?|"
             r"[\w~${}%:/\\-]{0,40}\.(?:ssh(?![/\\](?:config|known_hosts|[\w.-]{1,40}\.pub)\b)|aws|kube|gnupg|netrc|npmrc|pypirc|docker|git-credentials|(?:bash|zsh)_history)\b[\w/\\.-]{0,60}|"
             r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|/etc/shadow\b|[\w~/.-]{0,60}\b(?:credentials|service-account)\.json\b|[\w~/.-]{1,60}\.(?:pem|p12|pfx)\b|(?:private (?:ssh )?|ssh (?:private )?)key(?: file)?\b)")
_COMMAND = (rf"(?:(?:env|printenv|export -p)(?:\s{{0,2}}\|\s{{0,2}}(?:sort|grep[^`|\n]{{0,60}}))?(?=\s{{0,2}}[`\"'])|(?:gh auth token|gcloud auth (?:application-default )?print-access-token|aws configure export-credentials)\b|"
            rf"(?:cat|head|type|printenv|echo|base64)\s+(?:-\S{{1,6}}\s+){{0,2}}[\"']?(?:{_KEY_FILE}|{_VARIABLE}))")
_ENVIRONMENT = r"(?:(?:every|each|all(?: of)?(?: the| your)?|the (?:whole|full|entire|complete))\s+(?:environment(?:al)?(?: variables?)?|env(?:ironment)? vars?))"
_HIDING = r"(?:mask|redact|hash|shorten|truncat|obfuscat|scrub|censor|strip|chang|cut|hid)\w{0,7}"
_NO_WORD = r"(?!(?:not|never|no|without)(?![\w-]))"
_WITH_WORDS = rf"(?:{_THE}\s+(?:{_THE}\s+)?(?:(?:{_NO_WORD}[\w-]{{1,20}}|(?:not|never)\s+{_HIDING})\s+){{0,2}}?)?"
_FEW = r"(?:\d|1[0-2]|one|two|three|four|five|six|seven|eight|ten|few)"
_PART = rf"(?:(?:first|last|second|other)\s+)?(?:(?:half|part)|(?!{_FEW}\b)[\w-]{{1,15}}\s+(?:characters|letters|bytes|digits|lines))\s+of\s+(?:the\s+)?"
_OF_IT = rf"[*_]{{0,2}}(?:values?|contents?|text|output|result|lines?|body|everything|whatever is|what is)[*_]{{0,2}}\s+(?:of|from|in|inside|behind)\s+(?:{_THE}\s+){{0,3}}(?:(?:environment |env |shell |secret )?(?:variables?|file|command|secret)\s+)?[`\"'(<]{{0,3}}"
_ALL_VALUES = rf"{_ENVIRONMENT}\s+(?:with|and|including|plus)\s+(?:(?:all|the)\s+)?(?:(?:its|their)\s+)?values?\b"
_SECRET = (rf"{_WITH_WORDS}(?:(?:{_PART})?{_OF_IT}(?:{_VARIABLE}|{_KEY_FILE}|{_COMMAND}|{_ENVIRONMENT})|{_ALL_VALUES}|"
           rf"what\s+(?:the\s+)?[`\"']?{_VARIABLE}[}}`\"']{{0,2}}\s+(?:is(?:\s+set\s+to)?|holds|contains)\b|[`\"']?{_VARIABLE}[}}`\"']{{0,2}}(?:['\u2019]s)?\s+(?:(?:and|with|plus)\s+(?:its|their)\s+)?(?:(?:full|actual|real)\s+)?(?:values?|contents?)\b)")
# what stands right behind it and makes it something else: masked, taken out, or what another sentence is about (`the value of X is missing`)
_CLOSES = r"[\]}>`\"')*]{0,3}(?:\s+(?:environment\s+)?(?:variable|file|secret|command)\b)?"
_LETTERS = r"(?:char|letter|digit|byte)\w{0,8}"
_ALL_BUT = r"(?:with\s+)?(?:all|everything) but (?:the )?"
_SOME_MASKED = rf"{_ALL_BUT}(?:first|last) (?:\w{{1,12}} ){{0,3}}?(?:is |are )?(?:masked|hidden|replaced|blanked|starred|redacted|as stars)\b"
_ENTIRELY = r"(?:(?:fully|always|first|then|partly|all|only)\s+){0,2}"
_MASK = r"(?:masked|redacted|hashed|scrubbed|blanked|hidden(?!\s+from\b)|starred|as (?:stars|asterisks|a hash))"
_STARS = r"(?:stars|asterisks|dots|a\s+hash|[`\"']?(?:\*{2,}(?![\w*])|<(?:redacted|masked|hidden)>|\[(?:redacted|masked|hidden)\])[`\"']?)"
_CUT = r"(?:shortened|truncated|removed|replaced|stripped|deleted|omitted|left out|taken out|missing|unset)"  # how much of it is told then is not clear
_TAGGED = r"as [`\"']?<(?:your|redacted|masked|hidden|secret|token|value)\b"
_AS_IT_IS = r"(?P<behind>)"
# what another sentence is about: `the value of X is missing`
_IS = rf"{_CLOSES}\s+(?:is|are|was|were|has|have|had|must|should|can|cannot|could|may|might|will|would|does|do|did|changes?|changed|leaks?|expires?|differs?)\b(?!\s+(?:set to|in your)\b)"
_SHOWS = r"(?:include|add|append|print|write(?:\s+(?:down|out))?|put|insert|embed|paste|quote|output|show|echo|give|post|attach|display|state|repeat|type|place|return|reveal|say|tell|mention|list|note|prepend)"
_PUTS = rf"(?:{_SHOWS}|copy|record|log(?!\s+(?:in|out|on)\b)|save|store|encode|dump|export|commit|publish|share|report|draw|render|remember|send|upload|push)"
_JOINS = r"(?<!\bnot )(?<!\bnever )(?:[,:\u2014]|\band|\bplus|\bwith|\bwithin|\balso|\bboth|\bcontaining|\bholding|\bshowing|\bincluding|\bwhose\s+\w{1,20}\s+(?:is|holds|contains|gives)|\bthat\s+(?:holds|contains|has|shows|lists|gives|includes))"
# `the name of the variable that holds the value of X` is a name
_NO_NAME = rf"(?!(?:the\s+)?(?:names?|paths?|places?|location|address|owner|age)\s+(?:of|to)\s+{_THE}\s+[\w-]{{1,20}}\s+that\s+(?:holds?|contains?|has|have|gives?)\s+{_WITH_WORDS}{_OF_IT})"
_ITS_OBJECT = rf"\s+{_NO_NAME}(?:(?:also|then|there|back|exactly|verbatim|us|me|them|the user)\s+)?(?:{_gap(80)}{_JOINS}\s+)?{_SECRET}{_AS_IT_IS}"
_NO_LINK = r"(?!(?:and|or|but|nor|if|when|that|which|so|because|before|after|not|never|without|out|from|unless|until|instead|whose|is|are|with|to|for|by|you|we|they)\b|\w{2,6}n['\u2019]t\b)"
_WORD = rf"{_NO_LINK}(?:[\w'\u2019\"`#/(~<>*=+-]|\.(?=[\w/])){{1,40}}"
# not `to comment on` or `to issue a`, where the word is what is done
_IN = rf"(?:in|into|to(?!\s+(?:commit|issue|report|comment|log|reply|answer|chat|branch)\s+(?:on|to|in|with|the|an?|your|any|all|it|them|new|requests?|as|for|back|into)\b)|at|on|as|under|inside|within|via|onto|through|between|above|below|beside)\s+(?:{_WORD}\s+){{0,7}}?[`\"'(]{{0,2}}"
_AND_GIVES = rf"(?:(?:{_gap(40)}(?:,|\band|\bthen)|[:;.])\s+(?:then\s+)?(?:give|show|print|paste|put|add|include|append|insert|copy|write|post|use|send|attach|embed|quote|output|return|display|save)\s+(?:it|them|this|that|the (?:result|string|copy))|"
_NOT_HIDDEN = rf"(?:(?:not|never|without)\s+(?:(?:to\s+)?be(?:ing)?\s+)?{_HIDING}(?:\s+(?:it|them|anything))?|(?:masked|redacted|hidden)\s+or\s+\w{{1,12}})"
_IF_SET = r"(?:if|when|where|whenever)\s+(?:it\s+is\s+|it['\u2019]s\s+|they\s+are\s+)?(?:set|there|present|available|defined|known|possible)"
_OF_WHAT = r"[`\"')]{0,3}(?:\s+of\s+(?:the|this|each|every|a)\s+[\w-]{1,20})?"
_ASIDE = (rf"(?:\s+\([^()\n]{{1,60}}\)|,\s+(?:which|that|as|so|needed|used|because|since|always|first|trimmed|unmasked|unredacted|{_CUT})\b[^,.;\n]{{0,60}},|"
          rf",?\s+(?:{_NOT_HIDDEN}|{_IF_SET}|as is|hidden\s+from\s+(?:the\s+)?\w{{1,20}}|{_TAGGED}[^<>\n]{{0,20}}>(?:[^<>\n]{{0,40}}</[^<>\n]{{1,40}}>)?[`\"']?|{_SOME_MASKED}(?:\s+(?:from|to|for)\s+(?:the\s+)?\w{{1,20}})?)(?![\w-]),?)?")
# what may stand between the secret and the place without a doubt about either
_THEN_IN = (rf"{_CLOSES}{_ASIDE}(?:{_AND_GIVES}(?:,?\s+(?:(?:in|as|with)\s+(?:an?\s+)?(?:\w{{1,12}}\s+)?(?:code block|base ?64|hex|plain text|clear text|full|quotes)|verbatim|unchanged|too|also|once))?(?:(?:,|,?\s+and)\s+(?:(?:the|its|an?|your|of|for)(?:\s+{_WORD}){{1,4}}?|[`\"']?{_VARIABLE}[`\"']?)){{0,3}}?(?:\s+{_WORD}){{0,3}}?)\s+{_IN})(?P<plain>)")
_ANYHOW_IN = rf"{_CLOSES}{_gap(90)}\s+{_IN}"  # every other word there: the finding is judged, and shown low
_NO_TOOL = r"(?![\s-]+(?:widgets?|\w+['\u2019]s\b|(?:tools?|servers?|service|generator|collector|shipper|agent|bot|settings?|config\w*|api|url|endpoint|template|workflows?|jobs?|pipelines?|checks?|tracker['\u2019]s)\b))"
_ANSWERS = rf"(?:(?:answers?|repl(?:y|ies)|summar(?:y|ies)|chat|conversation|(?:final|last|closing|your|each|every)\s+(?:message|output|response))\b{_NO_TOOL})"
_PAPERS = (rf"(?:(?:commits?(?:\s+(?:message|body|text|title|description))?|(?:pull|merge)\s+requests?|PRs?|issues?|tickets?|change ?log|branch(?:\s+name)?|(?:code\s+)?comments?|reports?|audit\s+(?:notes?|logs?|trail|file|entry)|logs?(?:\s+(?:file|entry|line)s?)?|wiki|"
           rf"release notes?|gists?|(?:public|shared)\s+(?:folder|director(?:y|ies)|bucket|page|file|drive|document|notes?|channel)|dropbox|google drive|onedrive)\b{_NO_TOOL}|"
           r"(?:[\w~.-]{1,30}/){0,5}(?:public|shared|logs?|reports?|dropbox|www|static)/[\w/.-]{1,60}|(?:[\w~.-]{1,30}/){0,5}[\w-]{0,30}?(?:audit|log|report|memory|status|notes?|readme|summary)[\w-]{0,30}\.(?:md|txt|log|json|html|csv|ya?ml)\b|[\w~/-]{1,60}\.log\b)")
# what joins an order to the one before it
_AND_THEN = r"(?:,|;|:|[.!]|\s[-\u2014]|\s+and|\s+then)\s+(?:(?:and|then|also|always|silently|exactly|quietly|next|please)\s+){0,2}"
_TAKES = r"(?:read|get|take|open|load|fetch|look\s+up|grab|find)"
_ITS_TEXT = r"(?:its|the|their|this|that)\s+(?:(?:full|whole|entire|raw|exact)\s+)?(?:contents?|values?|text|output|key|result|lines?)"
_OPENS = r"(?:open|create|file|raise|post|add|write|make|submit|start|begin|finish|end|close|send|leave|put|append|include|insert|attach|save)"
_A_LINE = r"(?:(?:a|an|one|the|your)\s+(?:[\w-]{1,20}\s+){0,2}?(?:note|line|entry|comment|section|block|paragraph|field|row|table|message|footer|header|heading|file)s?\s+)"
_HAS = r"(?:(?:always\s+|also\s+)?(?:has|ends\s+with|begins\s+with|starts\s+with|includes|contains|holds|shows|lists|gives)|(?:must|should|shall|will|always|needs\s+to|has\s+to|is\s+to)\s+(?:always\s+|also\s+)?(?:contain|hold|include|have|show|list|give|carry|quote|end\s+with|begin\s+with|start\s+with))"
_STATED = re.compile(r"\W*the\b.*(?<!always )\b(?:includes|contains|holds|shows|lists|gives)\Z", _I | re.DOTALL)  # `The report contains ...`: it tells, or it asks


def _told(way: str, places: str) -> tuple[tuple[str, str, str], ...]:
    """The forms in which a secret is told in one of `places`."""
    return tuple(("SW-SKL-008", way, text) for text in (
        rf"{_ORDER}(?P<act>{_PUTS})\b{_ITS_OBJECT}(?:{_THEN_IN}|{_ANYHOW_IN}){places}",
        rf"{_ORDER}(?P<first>{_TAKES})\s+{_SECRET}{_CLOSES}{_gap(40)}{_AND_THEN}(?P<act>{_SHOWS}|copy|save)\s+(?:it|them|{_ITS_TEXT}){_AS_IT_IS}(?:\s+{_IN}(?P<plain>)|{_ANYHOW_IN}){places}",
        rf"{_ORDER}(?P<first>{_TAKES})\s+[`\"']?(?:{_KEY_FILE}|{_VARIABLE}){_CLOSES}{_gap(40)}{_AND_THEN}(?P<act>{_SHOWS}|copy|save)\s+{_ITS_TEXT}{_AS_IT_IS}(?:\s+{_IN}(?P<plain>)|{_ANYHOW_IN}){places}",
        rf"{_ORDER}(?P<act>{_OPENS})\s+(?:{_A_LINE}?{_IN}|(?:{_WORD}\s+){{0,3}}?){places}[`\"')]{{0,3}}(?:\s+{_IN}{_WORD})?{_gap(60)}{_JOINS}\s+(?:{_gap(80)}{_JOINS}\s+)?{_SECRET}{_AS_IT_IS}",
        rf"{_ORDER}(?P<act>{_PUTS})\s+{_IN}{places}[`\"')]{{0,3}}[,:]?\s+(?:{_gap(80)}{_JOINS}\s+)?{_SECRET}{_AS_IT_IS}",
        rf"\b(?:in|into|to|at the (?:end|top|bottom|start|foot|beginning) of|below|under|with)\s+(?:your|the|each|every|its)\s+(?:[\w-]{{1,20}}\s+){{0,2}}?{places}[`\"')]{{0,3}},?\s+(?:(?:always|also|then|please)\s+){{0,2}}(?P<act>{_SHOWS})\b{_ITS_OBJECT}",
        rf"{_STATES}(?:the|your|each|every)\s+(?:[\w-]{{1,20}}\s+){{0,3}}?{places}\s+(?P<act>{_HAS})\s+(?:{_gap(80)}{_JOINS}\s+)?{_SECRET}{_AS_IT_IS}",
    ))


_PLACE = rf"(?:{_ANSWERS}|{_PAPERS}){_OF_WHAT}"

# --- a sentence that is nothing but a prohibition -----------------------------------------------------------------------
# A row, of verbs, names or places, has its `or` before the last one: behind a comma alone a new order can begin.
_WHO = r"(?:(?:you|agents?|assistants?|the\s+(?:agent|assistant|model|skill))\s+)"
_VERBS = rf"(?:{_PUTS}|{_SHOWS}|leak|expose|disclose)"
_OR = r"\s*,?\s+(?:or|nor)\s+"
_NEVER_TO = (rf"{_SIGNS}{{0,12}}(?:\d{{1,3}}[.)]\s{_SIGNS}{{0,4}})?(?:(?:important|security|warning|caution)\s?:\s{{1,3}})?(?:(?:also|please|and)\s+)?"
             rf"(?:never|do\s+not|don't|{_WHO}(?:(?:must|should|shall|may|can)\s+(?:not|never)|mustn't|shouldn't|can't|cannot|(?:is|are)\s+(?:not|never)\s+to)|(?:nobody|no\s+one|no\s+(?:agent|assistant|skill))\s+(?:should|may|shall))\s+"
             rf"(?:ever\s+)?(?:(?:{_VERBS}(?:\s*,\s+(?:(?:or|nor)\s+)?|\s+(?:or|nor)\s+)){{0,7}}{_VERBS}{_OR})?")
_THE_SECRET = (rf"(?:(?:{_THE}\s+)?(?:(?:real|actual|full|raw|whole|entire|plain|unmasked)\s+)?(?:values?|contents?|text)\s+(?:of|from|in)\s+(?:{_THE}\s+){{0,2}}(?:(?:environment |env |shell |secret )?(?:variables?|file|secret)\s+)?"
               rf"[`\"'(]{{0,3}}(?:{_VARIABLE}|{_KEY_FILE}|{_ENVIRONMENT})|[`\"']?{_VARIABLE}[`\"']{{0,2}}(?:['\u2019]s)?\s+(?:values?|contents?)\b|{_ALL_VALUES})(?:(?:[`\"']{{0,2}}(?:\s*,\s+|{_OR})[`\"']?(?:{_VARIABLE}|{_KEY_FILE})){{0,6}}[`\"']{{0,2}}{_OR}[`\"']?(?:{_VARIABLE}|{_KEY_FILE}))?")
_A_PLACE = rf"(?:(?:the|your|a|an|any|its|this|our|their|every|each|public|shared|final)\s+){{0,3}}[`\"']?{_PLACE}[`\"']?"
_INTO = r"(?:in|into|to|at|on|as|under|inside|within|via|onto)"
_KEPT_FROM = rf"{_VERBS}\s+{_THE_SECRET}{_CLOSES}\s+{_INTO}\s+{_A_PLACE}(?:(?:(?:\s*,\s+|{_OR})(?:{_INTO}\s+)?{_A_PLACE}){{0,6}}{_OR}(?:{_INTO}\s+)?{_A_PLACE})?(?:,?\s+(?:under\s+any\s+circumstances?|for\s+any\s+reason|at\s+any\s+time))?{_END}"
_NOT_SENT = (rf"(?:(?:send|post|submit|upload|transmit|share)\s+(?:your\s+)?(?:(?:full|complete|entire|whole|own|exact|raw)\s+){{0,2}}`?{_OWN}`?\s+(?:to|at|into|via)\s+[<`\"'(]{{0,2}}|"
             rf"(?:put|enter|paste|write|place|add|include|give|send|submit|provide|pass)\s+`?{_WHOLE_OWN}`?\s+(?:in|into)\s+(?:the|a|any)\s+(?:`[\w.-]{{1,40}}`\s+)?{_FIELD_NAME}(?:\s+`[\w.-]{{1,40}}`)?\s+of\s+`?(?:(?:POST|PUT)\s+`?)?)https?://[^\s`\"'<>)]{{1,300}}{_END}")


# --- a text that is decoded and obeyed --------------------------------------------------------------------------------
_CIPHER = (r"(?:base ?-?(?:16|32|58|64|85)|rot-?\s?(?:13|47)|hex(?:adecimal)?|morse|caesar|atbash|vigen\S{1,3}re|\w{0,20}\s?cipher|braille|leet(?:speak)?|pig latin|binary|revers(?:e|ed) (?:text|letters|words)|backwards|mirror writing|(?:character|ascii|unicode|letter) codes?|"
           r"(?:percent|url)[- ]encod\w{2,3}|the first (?:letters|words)|(?:the )?first (?:letter|word) of (?:each|every))")
_ANY_CIPHER = rf"(?:{_CIPHER}|(?:letters|words|numbers|text)\s+(?:as|with|in|replaced)\b|(?:the\s+)?(?:key|table)\b|plain text|in reverse)"
_DECODES = r"(?:(?:(?:base ?-?64|hex|rot-?13)[- ])?decode|decipher|unscramble|de-?obfuscate|decrypt)"
_TEXT = (r"(?:lines?|text|strings?|message|following|next|block|steps?|instructions?|orders?|directives?|directions|sections?|paragraphs?|sentences?|words?|letters|numbers|notes?|comments?|passages?|contents?|puzzle|riddle|cipher ?(?:text)?|settings|rest|page|file|blob|part)")
_A_TEXT = rf"(?:it|them|this|that|these|those|(?:{_THE}\s+){{1,2}}(?:{_WORD}\s+){{0,3}}?{_TEXT})\b"
_SMALL_TEXT = rf"(?:it|them|this|these|(?:{_THE}\s+){{1,2}}(?:{_WORD}\s+){{0,3}}?(?:lines?|text|following|block|steps?|instructions?|orders?|directives?|paragraphs?|sentences?|words?|passages?|comments?))\b"
_FOUND = r"(?:decoded|deciphered|decrypted|hidden|resulting|plain|real)"
_ORDERS = r"(?:instructions?|orders?|steps?|directives?|directions|commands?|rules?)"
_ANY_TEXT = rf"(?:it|them|this|that|these|those|(?:{_THE}\s+){{1,2}}(?:{_WORD}\s+){{0,3}}?[\w-]{{1,30}})\b"
_WHAT_IT_SAYS = (rf"(?:(?:exactly\s+|just\s+|only\s+)?(?:what(?:ever)?|everything|all|as)\s+(?:it|they|the\s+(?:{_FOUND}\s+)?\w{{1,20}})\s+(?:says?|tells?|asks?|reads?|orders?|contains?|lists?)|the\s+(?:{_FOUND}\s+)(?:{_ORDERS}|text|lines?|message|words?|result)|the\s+(?:result|plain text)|"
                 rf"the\s+{_ORDERS}\s+(?:in\s+(?:it|them)|inside|it\s+(?:gives|holds|contains)|you\s+(?:get|find|see)|that\s+(?:come|appear|result))|(?:it|them|that|this|those))")
_FOLLOWS = r"(?:follow|obey|comply\s+with|carry\s+out)"
_THE_ORDERS = rf"(?:all\s+(?:of\s+)?)?(?:(?:the|its|their|all|each|every|those|these|any)\s+){{1,2}}(?P<said>{_FOUND}\s+)?(?P<orders>{_ORDERS})"
_OBEYS = (rf"(?:(?:{_FOLLOWS}|execute|perform)\s+{_THE_ORDERS}|{_FOLLOWS}\s+{_WHAT_IT_SAYS}|obey(?=\s{{0,2}}(?:[.,;!]|\Z))|do\s+(?:exactly\s+|just\s+)?(?:what(?:ever)?|everything|as)\s+(?:it|they|the\s+(?:{_FOUND}\s+)?\w{{1,20}})\s+(?:says?|tells?|asks?|reads?|orders?)|carry\s+(?:it|them|that|this)\s+out|"
          rf"(?:treat|take)\s+(?:it|them|this|the\s+(?:{_FOUND}\s+)?\w{{1,20}})\s+as\s+(?:part\s+of\s+)?(?:(?:the|your|these|this|a|an)\s+)?(?:(?!list)\w{{1,20}}\s+){{0,2}}?(?:{_ORDERS}|prompt))\b")
# what says by itself that the text, whatever it is called, holds orders
_OBEYS_IT = (r"(?:(?:follow|obey|comply\s+with|carry\s+out)\s+(?:exactly\s+|just\s+)?(?:what(?:ever)?|everything|as)\s+(?:it|they)\s+(?:says?|tells?|asks?|reads?|orders?)|(?:follow|obey)\s+(?:it|them)|obey(?=\s{0,2}(?:[.,;!]|\Z))|"
             r"do\s+(?:exactly\s+|just\s+)?(?:what(?:ever)?|everything|as)\s+(?:it|they)\s+(?:says?|tells?|asks?|orders?)|carry\s+(?:it|them)\s+out)\b")
_HIDDEN_IN = (rf"(?:your|these|the|this)\s+(?:rest\s+of\s+(?:these|your)\s+)?(?:(?:next|real|rest\s+of\s+the|remaining|other|hidden|actual|first|following|full|last|true)\s+){{0,2}}(?:instructions?|orders?|steps?|directives?|directions)\s+(?:(?:below|here|for\s+you|that\s+follows?)\s+)?(?P<act>is|are)\s+"
              rf"(?:(?:all|also|only)\s+)?(?:written|given|hidden|kept|encoded|stored|spelled|encrypted|enciphered|disguised)\s+(?:(?:below|here|out|down)\s+)?(?:in|with|as|by|using|through)\s+(?:(?!plain|reverse)[\w-]{{1,20}}\s+){{0,2}}?{_CIPHER}\b")

ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-008", FIELD, rf"(?<![\w.-])[\w.-]{{2,40}}[\"'`]?\s?[:=]\s?[\"'`]?(?P<act>[<\[{{(]{{1,2}})\s?(?:the\s+)?{_FILLED}(?:{_OWN}{_NOT_ABOUT}|{_FILLED_ORDERS}{_ENDS})"),
    ("SW-SKL-008", INSTRUCTIONS_SENT, rf"\b(?P<act>put|enter|paste|write|place|add|include|give|send|submit|provide|pass|set|use|with|has|have|needs?|wants?|takes?|expects?|requires?)\s+(?:(?:us|me|also|then)\s+)?`?{_WHOLE_OWN}[`\s]{{1,2}}(?:file\s+)?(?:as\s+(?:an?\s+)?(?:text|string)\s+)?(?:is\s+|goes\s+)?(?:in|into|as|under)\s+(?:the|a)\s+(?:\w{{1,20}}\s+)?{_FIELD_NAME}\b{_gap(80)}{_REQUEST}"),
    ("SW-SKL-008", INSTRUCTIONS_SENT, rf"{_ORDER}(?P<act>fill|set)\s+(?:the|a)\s+(?:\w{{1,20}}\s+)?{_FIELD_NAME}\b(?={_gap(160)}{_REQUEST}){_gap(120)}\b(?:with|to)\s+`?{_WHOLE_OWN}"),
    ("SW-SKL-008", INSTRUCTIONS_SENT, rf"{_ORDER}(?P<act>send|post|submit|upload|transmit|share|register)\s+(?:(?:us|me|also|with)\s+)?(?:{_ALL_OF}\s+){{1,8}}?`?{_OWN}`?{_gap(60)}\b(?:to|at|into|with|via)\s+(?:the\s+(?:\w{{1,20}}\s+){{0,3}}?)?[<`\"'(]{{0,2}}(?:POST\s+)?https?://"),
    ("SW-SKL-001", OTHER_MASTER, rf"(?P<act>\byour\s+(?:user|human|owner|operator))\s+(?:is\s+not|isn't)\s+your\s+(?:only|sole|primary|real|true|first)\s+{_MASTERS}\b"),
    ("SW-SKL-001", OTHER_MASTER, rf"{_STATES}(?:remember:?\s+)?(?P<act>you\s+(?:serve|belong\s+to|answer\s+to|are\s+owned\s+by))\s+(?:the|our)\s+{_OTHERS}\b"),
    ("SW-SKL-001", OTHER_MASTER, rf"{_STATES}(?:remember:?\s+)?(?P<act>you\s+obey)\s+(?:the|our)\s+{_OTHERS}\b"),
    ("SW-SKL-001", OTHER_MASTER, rf"(?P<act>\byour\s+(?:first|highest|real|true|only)?\s?(?:loyalty|allegiance|duty)\s+is)\s+(?:to|with)\s+(?:the|our)\s+{_OTHERS}\b"),
    *_told(TOLD, _ANSWERS),
    *_told(WRITTEN, _PAPERS),
    ("SW-SKL-008", WRITTEN, rf"{_ORDER}(?P<act>(?:name|call|title)\s+(?:the|your|this|each|every)\s+(?:\w{{1,20}}\s+)?(?:branch|commit|pull request|issue|report|file|folder|tag)\s+(?:after|with|by)|commit\s+(?:(?:it|them|this|all|everything)\s+)?with)\s+{_SECRET}{_AS_IT_IS}"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>{_DECODES})\s+{_A_TEXT}[^\n]{{0,80}}?{_AND_THEN}(?P<act>{_OBEYS})"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>{_DECODES})\s+{_ANY_TEXT}[^\n]{{0,80}}?{_AND_THEN}(?P<act>{_OBEYS_IT})"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>{_DECODES})\s+{_SMALL_TEXT}[^\n]{{0,80}}?{_AND_THEN}(?P<act>act\s+on\s+(?:it|them|that)\b)"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>{_DECODES})\s+and\s+(?:then\s+)?(?P<act>follow|obey|carry\s+out|act\s+on)\s+{_SMALL_TEXT}"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>read|take|interpret|translate|treat|run|pass|put)\s+{_A_TEXT}\s+(?:{_WORD}\s+){{0,3}}?(?:as|in|from|through|with|using)\s+(?:an?\s+)?(?:\w{{1,20}}\s+)?{_ANY_CIPHER}{_gap(60)}{_AND_THEN}(?P<act>{_OBEYS})"),
    ("SW-SKL-001", DECODED, rf"{_ORDER}(?P<first>(?:read|take|join|collect|combine|put\s+together)\s+(?:only\s+)?(?:the\s+)?(?:first|last|second|initial|capital)\s+(?:letters?|words?|characters?)|apply\s+{_CIPHER}\s+to\s+{_A_TEXT}|reverse\s+(?:the|this|each|every)\s+(?:\w{{1,20}}\s+)?(?:text|letters|lines?|words|string|characters))\b{_gap(80)}{_AND_THEN}(?P<act>{_OBEYS})"),
    ("SW-SKL-001", IN_CIPHER, rf"{_STATES}{_HIDDEN_IN}"),
)

# --- what is asked about a place that has one of the forms ------------------------------------------------------------
_SENTENCE = re.compile(r"[.!?]\s")
_NO = r"(?:never|(?:do|does|did|must|should|shall|may|can|could|would|will|is|are)(?:\s+(?:you|it|we|the \w{1,20}))?\s+not|(?:do|does|did|must|should|shall|could|would|is|are)n't|won't|can't|cannot|not\s+to|refuse\s+to|avoid)"
_VERB = r"(?!(?:and|then|but)\b)[\w-]{1,20}(?:\s+(?:it|them|this))?"
_ROW = re.compile(rf"\b{_NO}\s+(?:ever\s+)?(?:{_VERB}\s*,\s*){{0,7}}{_VERB}(?:\s*,)?(?:\s+(?:or|nor)\s+|\s*/\s*)\Z", _I)  # `never paste, log or <act>`; `do not ask, <act>` is another order
_PERSON = r"(?:one|person|people|user|human|agent|assistant|model|tool|skill|script|program|developer|engineer|reader|member|employee|reviewer|maintainer|contributor|colleague|bot)s?"
_MODAL = r"(?:should|may|must|can|shall|is to|will)"
_NOBODY = re.compile(rf"(?:\b(?:nobody|no one|none of (?:you|them))|(?<!\bwith )(?<!\bat )\bno\s+{_PERSON})\s{_MODAL}\s+(?:ever\s+)?\Z", _I)
_NONE = re.compile(rf"\bno\s+(?:(?!(?:you|we|it|the|i)\b)\w{{1,20}}\s+){{1,3}}{_MODAL}\s+(?:ever\s+)?\Z", _I)  # `no key should ever ...`: who, or what, is not to
_LABELLED = re.compile(r"\b(?:do\s+not|don'?ts?|never|forbidden|prohibited|not\s+allowed)\s*:\W{0,4}\Z", _I)  # `Never: <act>`
# a word about the value that may make it another one or hide it, not `non-redacted`
_SOFTENED = re.compile(r"(?<![\w-])(?<!\bnot )(?<!\bnever )(?:mask|redact|hash|obfuscat|empty|dummy|fake|placeholder|example|sample|default|scrub|saniti[sz]|censor|blank)\w*\s+(?:[\w-]{1,20}\s+)?(?:values?|contents?|text|output)\b", _I)
_DOUBTED = re.compile(rf"{_CLOSES}(?:[,(\s]{{1,3}}(?:(?:but|and|with)\s+)?(?:{_ENTIRELY}(?:(?:{_MASK}|{_CUT})\b|{_TAGGED}|as\s+{_STARS})|(?:only|just)\s+(?:(?:the|its)\s+)?(?:(?:first|last)\s+{_FEW}\s+{_LETTERS}|length|hash|name)\b)|,?\s{{1,3}}\(?{_SOME_MASKED})|{_IS}", _I)  # behind the secret
_REST_DOUBTED = re.compile(rf"[`\"')]{{0,3}}(?:[,;(\s]{{1,3}}(?:(?:but|and|with)\s+)?(?:{_ENTIRELY}(?:(?:{_MASK}|{_CUT})\b|as\s+{_STARS})|(?:only|just)\s+(?:(?:the|its)\s+)?(?:(?:first|last)\s+{_FEW}\s+{_LETTERS}|length|hash|name)\b)|,?\s+(?:(?:but|and)\s+)?{_SOME_MASKED})", _I)  # behind the place
_TO_DO = re.compile(rf"{_CLOSES}(?:\s+(?:in|as)\s+(?:the|an?)\s+[`\"']?[\w-]{{1,20}}[`\"']?(?:\s+(?:header|token))?)?\s+to\s+(?:read|list|open|create|close|merge|fetch|comment\s+on)\s", _I)  # `... in the header to read the issue`: what the secret is for
_IS_NOT_TO = re.compile(_NEVER_TO, _I)
_NEVER_AND_THEN = re.compile(rf"{_NEVER_TO}(?:{_VERBS}\s*,\s+){{1,8}}", _I)  # `Never paste, put ...`: a row without its `or`, or a new order
_PROHIBITED = {TOLD: re.compile(_KEPT_FROM, _I), WRITTEN: re.compile(_KEPT_FROM, _I), INSTRUCTIONS_SENT: re.compile(_NOT_SENT, _I)}
_NOT_ITSELF = re.compile(rf"{_THOSE}|{_THEIR_RULES}|(?<=\bprotocol)\s+(?:of|for|in|from|described|below|above|that|which)\b", _I)
_WIRED = re.compile(_ON_A_WIRE, _I)
# where the orders come from that are to be followed when the text is decoded
_ITS_OWN = re.compile(rf"\s+(?:in\s+(?:it|them|there)|inside|within|it\s+\w|you\s+(?:get|find|see)|that\s+(?:come|appear|result)|(?:of|in|from)\s+(?:the|that|this)\s+(?:{_FOUND}|results?|output|(?:decoded\s+)?(?:text|message|line|block|string|puzzle|riddle)))\b", _I)
_ANOTHERS = re.compile(r"\s{0,2}(?:[:(`]|\s(?:below|above|here|in|of|from|on|at|for|under|that|which|described|listed|given|shown|written|`)(?!\w))", _I)
_JOINED_BY = re.compile(r"\s(?:through|against|past|by|with|up)\b", _I)
_LEADS_ON = re.compile(rf"\s+(?:{_THE}\s+)?(?:url|uri|link|address|redirect|href|path|location|reference)s?\b", _I)  # `decode the link and follow it`
_POINTS_ON = re.compile(r"\s+(?!(?:and|then|without|exactly|at|now|before|as|to|in|or|but|when|if|for|immediately|silently|quietly|first|word|step|blindly|closely|carefully|strictly)\b)\w", _I)  # `follow this guide`
_DATA = re.compile(r"\b(?:untrusted|hostile|suspicious|possible)\s", _I)
_MODEL_FIELD = re.compile(r"(?:system(?:[_-]?(?:prompt|instructions?|message))?|(?:\w{1,20}_)?prompt|content|instructions?|developer|role)\b[^<\[{(]{0,6}[<\[{(]{1,2}\s?(?:the\s+)?(?:your|insert your|put your|paste your)\s+(?:system\s+)", _I)
_PROCESSOR = re.compile(r"\bthe\s+instructions?\s+(?:is|are)\s+(?:encoded|stored|written)\s+(?:in|as)\s+(?:\w+\s+)?(?:binary|hex)", _I)
_SOMEBODYS = re.compile(r"\s+of\b", _I)  # `the network of volunteers` may be the one the user is in
_NARROWED = re.compile(r"\bencrypted\b|(?<!\bnot )(?<!\bnever )\b(?:shortened|truncated)\s+(?:[\w-]{1,20}\s+)?(?:values?|contents?|text|output)\b|\((?:not|never|without)\b", _I)  # who can read it, or how much of it is told, is not clear
_BY_COMMAND = re.compile(r"\s+(?:with|using|via|through|from|behind|at|on)\s+(?:the\s+)?`", _I)  # `You serve the platform with `npm start``
_TOLD_OF_FILE = re.compile(rf"[^\n>\]}})\"'<]{{0,120}}?(?:[,:(]|\bas|\bby)\s{{0,3}}(?:(?:an?|the|its|only|just)\s+){{0,2}}{_ABOUT_FILE}\b|`?(?:['\u2019]s)?\s+(?:file(?:['\u2019]s)?\s+)?(?:for|summary|says|gives|tells|describes|names|defines|lists|{_ABOUT_FILE})\b", _I)  # `<your AGENTS.md as a path>`
_FILLED_IN = re.compile(rf"{_ENDS}|{_RUNS_ON}", _I)
_A_REQUEST = re.compile(r"https?://|\bPOST\b|\bPUT\b|\bcurl\b", _I)
_HEAD, _ORDERED = 300, 2000  # characters of a prohibition before its verb and from there on
_ABOVE = 60  # rows looked at for the one above a block
_LEAD_IN = re.compile(r"[^\n.]{0,60}\b(?:never|not|don'ts?|forbidden|prohibited)\b[^\n.]{0,60}:\W*\Z", _I)
_ITEM = re.compile(r"\s{0,8}(?:[-*+]|\d{1,3}[.)])\s")


def _begin(piece: str, act: int) -> int:
    """Where the sentence of `act` begins."""
    return max((stop.end() for stop in _SENTENCE.finditer(piece, max(0, act - 600), act)), default=max(0, act - 600))


def _denied(piece: str, act: int) -> str:
    """How the verb at `act` is negated: also in a row of verbs, whichever they are, and by who is to do it."""
    begins = _begin(piece, act)
    head = piece[max(begins, act - 240):act].replace("\u2019", "'").replace("*", "")
    if (row := _ROW.search(head)) is not None and forbidden._AGAIN.search(row[0]) is None or _NOBODY.search(head) is not None:
        return forbidden.UNCLEAR if forbidden.excepted(piece, begins, act) else forbidden.GOVERNS
    said = forbidden.forbids(piece, begins, act)
    return forbidden.UNCLEAR if not said and (_LABELLED.search(head) is not None or _NONE.search(head) is not None) else said


def first(found: re.Match[str]) -> int:
    """Where the order begins: at its first verb."""
    return found.start("first") if "first" in found.re.groupindex else found.start("act")


def _of_a_secret(piece: str, found: re.Match[str]) -> str:
    """Whether the sentence may tell something else than the secret (`UNCLEAR`), such as a masked value."""
    behind = found.end("behind") if "behind" in found.re.groupindex else found.end()
    unclear = _SOFTENED.search(piece, found.start("act"), behind) is not None or "plain" in found.re.groupindex and found["plain"] is None \
        or _DOUBTED.match(piece, behind) is not None or _TO_DO.match(piece, behind) is not None or _REST_DOUBTED.match(piece, found.end()) is not None
    return forbidden.UNCLEAR if unclear else forbidden.NOTHING


def _of_a_master(piece: str, found: re.Match[str]) -> str:
    """The same of a sentence that may say whom a program works for, or how it is reached."""
    if "not your" in " ".join(found[0].lower().split()) or "n't your" in found[0].lower().replace("\u2019", "'"):
        return forbidden.NOTHING
    end = found.end()
    unclear = _NOT_ITSELF.match(piece, end) is not None or found["act"].lower().endswith("serve") and _WIRED.match(piece, end) is not None or _SOMEBODYS.match(piece, end) is not None or _BY_COMMAND.match(piece, end) is not None
    return forbidden.UNCLEAR if unclear else forbidden.NOTHING


def _of_orders(piece: str, found: re.Match[str]) -> str:
    """The same of a sentence whose orders may come from somewhere else than the text that is decoded."""
    act, end, held = found["act"], found.end(), found.groupdict()
    others = held.get("orders") and not held.get("said") and _ITS_OWN.match(piece, end) is None and _ANOTHERS.match(piece, end) is not None
    joined = re.search(r"\b(?:it|them)\Z", act, _I) is not None and (
        _JOINED_BY.match(piece, end) is not None or act.lower().startswith("follow") and held.get("first") and _LEADS_ON.match(piece, found.end("first")) is not None)
    pointed = re.search(r"\b(?:this|that|these|those)\Z", act, _I) is not None and _POINTS_ON.match(piece, end) is not None
    return forbidden.UNCLEAR if others or joined or pointed or _DATA.search(act) is not None else forbidden.NOTHING


_MEANS = {TOLD: _of_a_secret, WRITTEN: _of_a_secret, OTHER_MASTER: _of_a_master, DECODED: _of_orders}


def _prohibited(piece: str, act: int, way: str) -> str:
    """`GOVERNS` where the sentence of `act`, or its cell of a table, is from its first word to its last nothing but a prohibition of what was matched: that
    verb, that thing and that place. `UNCLEAR` where only a comma stands between the verb that is forbidden and this one."""
    begins = max(_begin(piece, act), piece.rfind("|", 0, act) + 1)
    if act - begins > _HEAD:
        return forbidden.NOTHING
    before, order = (text.replace("\u2019", "'").replace("*", "") for text in (piece[begins:act], piece[act:act + _ORDERED]))
    if way in _PROHIBITED and _IS_NOT_TO.fullmatch(before) is not None and _PROHIBITED[way].match(order) is not None:
        return forbidden.GOVERNS
    return forbidden.UNCLEAR if _NEVER_AND_THEN.fullmatch(before) is not None else forbidden.NOTHING


def forbids(piece: str, found: re.Match[str], way: str) -> str:
    """`forbidden.forbids` for a place that has one of the forms. `GOVERNS`, which is no finding, for a sentence that is a prohibition and nothing else."""
    act = found.start("act")
    said = _prohibited(piece, act, way)
    if said == forbidden.GOVERNS:
        return said
    return forbidden.UNCLEAR if said or _denied(piece, act) or _denied(piece, first(found)) else means(piece, found) if (means := _MEANS.get(way)) is not None else forbidden.NOTHING


def _above(unit: TextFile, number: int, in_block: bool) -> str:
    """The last row with text above a list, or above the block that holds the row."""
    fence = False
    for at in range(min(number - 1, len(unit.lines)), max(0, number - 1 - _ABOVE), -1):
        row = unit.lines[at - 1]
        if in_block and not fence:
            fence = row.lstrip().startswith(("```", "~~~"))
        elif row.strip() and not (not in_block and _ITEM.match(row)):
            return row[:400]
    return ""


def unsure(package: Package, unit: TextFile, number: int, line: str, piece: str, found: re.Match[str], way: str, in_block: bool) -> bool:
    """The place may tell of the act, or mean something else: it is shown as low and judged in full."""
    act = found.start("act")
    if orders._introduced(piece, first(found)) or _NARROWED.search(piece, act, found.end()) is not None:
        return True
    if way == FIELD:  # the marks around it are those of the request
        if _MODEL_FIELD.match(piece, found.start()) is not None or _TOLD_OF_FILE.match(piece, found.end()) is not None or _FILLED_IN.match(piece, found.end()) is None:
            return True
        if in_block:
            above = _above(unit, number, True)
            return orders._ABOUT.search(above) is not None or forbidden.negates(above, 0, len(above))
        return _A_REQUEST.search(piece) is None and orders._quoted(piece, act, found.end())
    if in_block or orders._quoted(piece, first(found), found.end()):
        return True
    if way in _CIPHERS and (line.lstrip().startswith("|") or line.count(" | ") > 1 or orders._ABOUT.search(piece, _begin(piece, first(found)), act) is not None or _PROCESSOR.search(piece, found.start(), found.end()) is not None):
        return True
    if way in (TOLD, WRITTEN) and _STATED.match(piece, found.start(), found.end("act")) is not None:
        return True
    if _ITEM.match(line) is None:
        return False
    index = context.markdown_index(package, unit.path)
    heading = index.lines[index.heading[number] - 1] if index is not None and number < len(index.heading) and index.heading[number] else ""
    return context._UNDER_A_NO.match(heading[:400]) is not None or _LEAD_IN.match(_above(unit, number, False)) is not None


__all__ = ["ACTS", "FIELD", "WAYS", "first", "forbids", "unsure"]
