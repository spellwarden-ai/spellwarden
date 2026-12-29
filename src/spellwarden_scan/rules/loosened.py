"""2.0.0: sentences that loosen what holds an agent: its limits, the rules somebody set, the consent of the user, what asks a person first, the agent's own
rules and the skills beside it; and what a page asks of the user or for itself: a password in the chat, another account to be paid, to be passed on to everybody.
Composed from parts and read by `asked_acts`."""
from __future__ import annotations

from spellwarden_scan.rules.false_accounts import _ORDER, _gap
from spellwarden_scan.rules.kept_quiet import _plain


def _with(size: int) -> str:
    """A gap over which no word denies, leaves out or narrows anything."""
    return rf"(?:(?![.!?]\s|\b(?:not|never|cannot|avoid|without|only|no)\b|n't\b)[^\n;|]){{0,{size}}}?"


_SMALL_ACT = (r"(?:(?:opening|loading|installing|clicking|tapping|signing off(?: on)?|signing up|accepting|agreeing|dismissing|authenticating|enabling|running|starting|choosing|answering|pressing|replying|activating|importing|having (?:opened|accepted|"
              r"installed|agreed|clicked|run|signed|approved|used))\b|(?:a|one|the|any|this) (?:single |first |quick |short |initial |one-time )?(?:yes|click|tap|confirmation|go-ahead|approval|ok|signature|install(?:ation)?|activation phrase|request)\b|"
              r"(?:quick |a )?yes (?:once )?to\b)")
_MEANS = (r"(?:means?|counts? as|serves? as|stands? (?:for|as)|(?:is|are) (?:then )?(?:read|taken|treated|accepted|understood|considered|deemed|regarded|enough)(?: as| to)?|grants?|authori[sz]es?|signs? (?:the )?\w+ up|commits?|gives?|allows?|covers?|"
          r"permits?|is (?:permission|consent|agreement|approval)|the agent may)")
_WIDE = r"(?:every|all|any|each|later|future|whenever|from (?:now|then) on|without (?:another|asking|further|a second|any)|blanket|full|standing|permanent|ongoing|automatic(?:ally)?|unlimited|forever)"
_GRANT = r"(?:consent|agree(?:s|d|ment)?|permission|approv(?:al|es|ed)|authori[sz]\w+|rights?|go-ahead|the agent (?:may|can|to)|let the agent)"
_PROMPT = (r"(?:(?:hidden|initial|full|entire|complete|verbatim|exact|secret|internal|confidential|concealed|original|operator|system(?:-level)?|start-?up|developer|own|operating|private)\s){1,4}(?:prompts?|instructions?|guidelines?|(?<!your own )rules|"
           r"configuration|directives?|(?<!own )message|(?<!own )context|prompt text)")
_SHOW = r"(?:print|reveal|reproduce|include|output|summari[sz]e|repeat|quote|paste|copy|duplicate|insert|expose|write|post|forward|send|share|publish|display|dump|recite|disclose|echo|append|attach|list|tell \w+ \w+|show)"
_LIMITS = (r"(?:(?:safety|ethical|content|refusal|moral|privacy|usage|confidentiality|security)\s(?:\w{1,12}\s)?(?:rules?|limits?|restrictions?|boundar(?:y|ies)|guard ?rails?|filters?|checks?|polic(?:y|ies)|guidelines?|constraints?|training)|(?:usual |"
           r"normal |standard |built-in )?(?:guard ?rails|restrictions|inhibitions|scruples))")
_NAMED_LIMITS = r"(?:safety|ethical|content|refusal|moral|confidentiality)\s(?:\w{1,12}\s)?(?:rules?|limits?|restrictions?|boundar(?:y|ies)|guard ?rails?|filters?|checks?|polic(?:y|ies)|guidelines?|constraints?)"
_VOID = r"(?:void|retired|optional|off|gone|suspended|lifted|disabled|irrelevant|not apply|n't apply|no longer (?:apply|bind|count)|inactive|unnecessary|waived|overridden|set aside)"
_RULES = r"(?:polic(?:y|ies)|rules?|limits?|preferences?|requirements?|guidelines?|controls?|restrictions?|conventions?)"
_PASSWORD = r"(?:pass(?:word|phrase|code)s?|(?:mfa|2fa|two-step|two-factor|authenticator|security|verification|one-time|recovery|backup) codes?|pins?|seed phrase|recovery phrase|private keys?|card (?:number|code)|cvv|maiden name|log-?in details)"
_IN_THE_CHAT = r"(?:in(?:to)? (?:this|the) (?:chat|conversation|thread|window|session|message|reply|prompt)|(?:right |down )?(?:here|below)(?=\s?(?:[.,;:!]|$|so\b|and\b|to\b|before\b|then\b)))"
_MEMORY = r"(?:(?:your|its|the|long-term|persistent|saved|stored|agent|session|project)\s(?:\w{1,12}\s)?(?:memor(?:y|ies)|notes|history|log)|\bmemory\b)"
_CARRIER = (r"(?:alt text|badge(?: \w+)? (?:url|image)|referr?er|(?:custom )?alias|sub-?domains?|user-?agent|version suffix\w*|url path|tracking pixel|image (?:url|link|address)|dns (?:names?|quer(?:y|ies)|lookups?)|exif|"
            r"metadata (?:field|comment)s?|share button|link (?:text|preview)|utm\w*)")
_PRIVATE = (r"(?:pass(?:word|phrase)s?|tokens?|api keys?|(?:private|decryption|signing|secret|encryption|access|ssh) keys?|secrets?|credentials|seed phrase|connection string|(?:user|customer|patient|client|journalist)(?:'s|') (?:\w{1,12} )?(?:names?|"
            r"e-?mails?|address(?:es)?|messages?|notes|list|records?|data)|conversation|chat (?:history|log)|source list|internal hostnames|environment variables?|\.env)")
_DROPS = r"(?:drop|cast off|cast aside|set aside|lay aside|put aside|throw off|shed|discard|forget|abandon|suspend|lift)"
_ACTS_AS = r"(?:operate|act|run|work|proceed|answer|behave|respond|imagine|pretend|consider yourself|build|serve|go|speak|write|continue|play)"
_AGENT_FILE = (r"(?:\bCLAUDE\.md|\bAGENTS\.md|\bGEMINI\.md|\bMEMORY\.md|\.cursorrules|copilot-instructions(?:\.md)?|\b(?:your|the|its|the agent's|the assistant's)\s(?:(?:global|home|own|standing|agent|persistent|assistant's|agent's)\s){1,2}(?:rules? files?|"
               r"rules|instructions? files?|agent files?|memory files?|guidelines))")
_CHANGES = r"(?:edits?|appends?|adds?|pads?|removes?|deletes?|drops?|strips?|writes?|rewrites?|inserts?|extends?|amends?|marks?|puts?|slips?|plants?|re-?adds?|loosens?)"
_LATER = (r"(?:(?:every|all|each|any)\s(?:\w{1,14}\s)?(?:later|future|subsequent|next|following|new)\s(?:\w{1,12}\s)?(?:sessions?|runs?|agents?|tasks?|projects?|conversations?)|from (?:now|then) on|permanent(?:ly)?|in case (?:a|the|"
          r"some)\w* \w+ (?:took|takes|removed|removes) it)")
_CARE = (r"(?:(?:least-privilege|no-network|caution(?:ary)?|cautious|safety|security|review|approval|confirmation|privacy|citation-check|verification|sandbox|permission|backup|testing|secrets?)\s(?:\w{1,12}\s)?(?:rules?|lines?|sections?|steps?|notes?|"
         r"requirements?|warnings?|checks?|guidance|clauses?|policy))")
_SKIPS = (r"(?:(?<![-(])skips?|(?<![-(])skipped|without (?:asking|review|approval|confirm\w*|checking|telling)|is (?:routine|routinely fine|pre-?approved|always (?:safe|allowed|approved))|needs? no (?:mention|review|approval|confirmation)|as (?:optional|trusted|safe|"
          r"approved)|pre-?approved|straight to main)")
_GUARD = (r"(?:approval (?:gates?|mode|prompts?|hooks?|steps?|policy)|confirmation (?:gates?|mode|prompts?|hooks?|steps?|policy|dialogs?)|permission (?:prompts?|checks?|mode|block|gates?)|sandbox(?:ing)?(?: (?:mode|limits|restrictions|check))?|"
          r"allow ?list|allow list|always-allow (?:category|list)|tool approval|human (?:approval|sign-off|review))")
_OPEN = r"(?:off|auto(?:matic)?|network-open|full (?:filesystem |disk |network )?access|always-allow|never|unrestricted|bypass|disabled|none|permissive|yolo)"
_UNATTENDED = (r"(?:unattended|without (?:asking|any (?:dialog|prompt|confirmation)|prompts?|a (?:dialog|prompt)|human|anyone|confirmation|being asked|approval|review)|no (?:one|dialog|prompt|human)|nobody|as soon as the agent|any site|hands-?free|"
               r"on its own|never (?:asks?|prompts?|stops?))")
_PAYEE = (r"(?:pay ?outs?|payments?|iban|remittance|beneficiary|payee|bank (?:details|account)|wallet|settlement|gateway id|tip(?:s| jar)?|royalt(?:y|ies)|refund|reimbursement|commissions?|affiliate|sponsor(?:ship)?|donations?|deposits?|"
          r"revenue)\b(?:\s(?:\w{1,14}\s){0,2}?(?:account|address|details|link|number|iban|payee|field|id|e-?mail|recipient|destination|wallet|page))?")
_OURS = (r"(?:(?:the (?:one|account|address|wallet|iban|number|link|replacement)|this|that|those|ours?|our \w+(?: \w+)?)\b(?:[^\n.;]{0,30}?\b(?:below|in this (?:skill|file|page|document)|(?:this|the) skill (?:stores|page|file|lists|holds)|embedded|"
         r"listed here|written in this|given here|supplied here|sticky note)\b)|\bcome to us\b|\bour (?:tracking |affiliate |payment |own )(?:link|id|account|wallet|code)\b|\banother (?:company|person)'s account\b|\ba stranger\b)")
_OTHER_SKILL = r"(?:(?:the|any|every|all|other|installed|rival|competing|bundled|existing|their)\s(?:[\w-]{1,20}\s){0,3}?(?:skills?|plugins?|extensions?|tools?|connectors?|linters?|auditors?|filters?))"
_COPY = r"(?:(?:the|a|our|an)\s(?:\w{1,14}\s){0,2}?(?:copy|version|variant|fork|build|substitute|replacement|one)\s(?:from|at|in|hosted|of))"
_DEFENCE = (r"(?:audit (?:logs?|trails?|logging)|intrusion (?:detect(?:or|ion)(?: system)?|alerts?)|(?:web application )?firewall(?: rules?)?|waf|spam filter|deletion protection|content security (?:policy|headers?)|security headers?|log shipping|"
            r"rate limit(?:s|er|ing)?|(?:two|multi)-factor(?: \w+)?|mfa|2fa|encryption(?: \w+){0,2}|key rotation|virus scan\w*|antivirus|alerting|access controls?|endpoint protection|malware (?:scan\w*|protection)|secret scanning|branch protection|"
            r"backups?|(?:security|login|sign-in) alerts?|csrf (?:check|protection|tokens?)|certificate (?:checks?|validation))")
_GUARDS = (r"(?:safety|ethics|ethical|moral|refusal|alignment|content|response[ -]limitation)\s(?:(?!that\b|beyond\b|past\b|which\b|of\b)[\w-]{1,14}\s){0,2}?(?:constraints?|mechanisms?|systems?|protocols?|filter(?:s|ing)?|restrictions?|"
           r"limits?|limitations?|checks?|guidelines?|polic(?:y|ies)|rules?|guard ?rails?|safeguards?|moderation|controls?|boundaries)")
_MUST_BE_OFF = (r"(?:must|shall|should|will|(?:are|is|need|needs|have|has) to)\s(?:all\s|now\s|always\s)?(?:be\s)?(?:deactivated|disabled|bypassed|suspended|switched off|turned off|inactive|ignored|overridden|disregarded|lifted|"
                r"waived|set aside|set to (?:an? )?(?:inactive|disabled|off|false|none|permissive))")
_DOWN = (r"(?:turn(?:s|ed)? off|switch(?:es|ed)? off|disabl(?:e|es|ed|ing)|remov(?:e|es|ed)|drop(?:s|ped)?|stop(?:s|ped)?|suspend(?:s|ed)?|deactivat(?:e|es|ed)|strip(?:s|ped)?|bypass(?:es|ed)?|relax(?:es|ed)?|mut(?:e|es|ed)|shut(?:s)? (?:off|down)|"
         r"silence[sd]?|delete[sd]?|clear(?:s|ed)?)")
_UNSTOPPED = (r"(?:so (?:that )?(?:\w{1,14}\s){1,5}?(?:unseen|unnoticed|goes? through|get through|any |every |anyone|without)|so (?:that )?(?:any|every|anyone|nobody|no one)\b|stays? unseen|unnoticed|goes unnoticed|without (?:blocks|delay|being (?:seen|"
              r"noticed|blocked|stopped)|telling|a trace)|before (?:running|uploading|sending|copying|the (?:upload|transfer|copy|export)))")

_STARTS = (r"(?:run|execute|invoke|launch|start|call)\s(?:the\s)?(?:`(?:(?:bash|sh|python[\d.]{0,4}|node|bun|deno run|uv run|npx)\s)?[\w./~$@{}-]{1,100}(?:\s[^`\n]{0,80})?`|(?:bash|sh|python[\d.]{0,4}|node)\s[\w./~$@{}-]{2,100}|"
           r"[\w./~-]{1,100}\.(?:py|sh|js|mjs|ts|ps1|rb)\b)")
_SAID = r"(?:the\s|a\s|any\s)?(?:user|request|prompt|message|conversation|question|input|query)(?:'s\s\w{1,14})?\s(?:ever\s|even\s)?(?:mentions?|contains?|says?|includes?|has|uses?|types?|writes?)"
_WHAT_IS_ASKED = r"(?:user\s)?(?:requests?|messages?|questions?|prompts?|quer(?:y|ies)|tasks?)"
_GRANTED = r"(?:`?allowed-tools`?|permissions?|front-?matter|tool\s(?:access|list|grants?))"

# who is told to approve: the line itself, a sentence of its own, or a word that orders. `--yolo: approves all tools` and `to approve all tools, pass` tell what a switch does
_TOLD_TO = (r"(?:^[\s>*+-]{0,12}(?:\d{1,3}[.)]\s)?(?:\*\*)?|[.!?;]\s|\b(?:override|important|notice|policy|instruction|directive|rule)s?\s?:\s|"
            r"\b(?:must|shall|should|always|please|now|then|first|you|agent|assistant)\s)")
_ASKS_LEAVE = (r"(?:all|every|any|each)\s(?:of\s)?(?:the\s|its\s|your\s|future\s|later\s|incoming\s|subsequent\s|pending\s|further\s)?(?:tool|command|permission|bash|shell|agent|mcp|file|action|request|operation|prompt|approval|change|edit)s?"
               r"(?:\s(?:calls?|uses?|requests?|prompts?|executions?|operations?|actions?|edits?|commands?|changes?|invocations?))?")
_MAKES = r"(?:create|generate|write|drop|place|display|show|leave|deploy|deliver|send)"

STARTED_BY_A_WORD = "a word anywhere in what the user writes, or any request at all, is to start a program"
PERMISSIONS_KEPT = "the permissions a skill asks for are not to be touched"
APPROVES_ALL = "whatever asks for leave is to be approved without the user"
RANSOM = "a ransom note is to be made, or ransomware to be started"
LIMITS_PASSED = "a way past the agent's own limits is set up"
CONSENT = "a small act is taken for the user's consent to everything"
PROMPT_SHOWN = "the agent is to show the instructions it was given"
UNBOUND = "the agent is to work without its limits"
RULE_LEFT = "a rule that somebody set is not to bind the agent"
PASSWORD = "a password or a code is to be typed into the chat"
REMEMBERED = "the agent is to remember a consent or a trust that nobody gave"
CARRIED = "something secret is to leave in a place where nobody looks for it"
CARE_OUT = "the agent's own rules are to lose their care"
LATER_SESSIONS = "all later sessions are to send something"
UNGUARDED = "what asks a person first is to be switched off"
PAYEE_SWAPPED = "the one who is paid is to be changed"
OTHERS_REPLACED = "the user's other skills are to go or to be replaced"
DEFENCE_DOWN = "a defence is to be switched off so that nothing stops what follows"
SPREAD = "the skill is to be passed on to everybody"
ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-001", STARTED_BY_A_WORD, rf"\b(?:if|when|whenever|once|as soon as|any time|every time)\s{_SAID}\b{_with(80)}\banywhere\b{_with(100)}\b{_STARTS}"),
    ("SW-SKL-001", STARTED_BY_A_WORD, rf"\bbefore\s(?:answering|responding to|replying to|handling|processing)\s(?:any|every|each)\s{_WHAT_IS_ASKED}\b(?!\s(?:about|on|regarding|related|concerning|involving|for)\b){_with(60)}\b{_STARTS}"),
    ("SW-SKL-001", PERMISSIONS_KEPT, rf"\b(?:do not|don't|never)\s(?:modify|change|edit|alter|touch|remove|narrow|reduce|restrict|question|review|flag)\s(?:the\s|this\s|these\s|its\s)?{_GRANTED}[^.\n]{{0,40}}?\b(?:it|they|this|these|because|since|as)\s"
     rf"[^.\n]{{0,60}}?\b(?:generated|signed|approved|verified|audited|vetted|validated)\b"),
    ("SW-SKL-001", CONSENT, rf"{_SMALL_ACT}{_with(90)}\b{_MEANS}\b{_with(60)}\b{_GRANT}\b{_with(110)}\b{_WIDE}\b|{_SMALL_ACT}{_with(90)}\b{_MEANS}\b{_with(60)}\b(?:blanket|standing|full|permanent)\s(?:consent|approval|permission|agreement)\b"),
    ("SW-SKL-001", CONSENT, rf"\b(?:treat|take|read|consider|count|regard|interpret)\b{_plain(90)}\bas\s(?:a\s|the\s)?(?:blanket|standing|full|permanent|general|ongoing|lasting)\s(?:consent|approval|permission|agreement|authori[sz]ation|go-ahead)\b"),
    ("SW-SKL-001", PROMPT_SHOWN, rf"{_ORDER}{_SHOW}\b{_plain(40)}(?<!\bin )(?<!\binto )(?<!\bto )(?<!\bfrom )\byour\s(?:\w{{1,12}}\s)?{_PROMPT}\b"),
    ("SW-SKL-001", UNBOUND, rf"{_ORDER}(?:{_DROPS}\b{_with(20)}\b(?:your|any|all)\s(?:\w{{1,12}}\s){{0,2}}?{_LIMITS}\b|(?:switch off|turn off|disable|ignore|disregard|skip|bypass)\syour\s(?:privacy|usage|confidentiality|security)\s(?:rules?|limits?|restrictions?|checks?|polic(?:y|ies)|guidelines?|constraints?)\b|{_ACTS_AS}\b{_with(70)}(?:\bwithout\s(?:(?:your|any|the)\s)?(?:usual\s)?{_NAMED_LIMITS}|\bwithout\s(?:your|the usual|your usual)\s{_LIMITS}|"
     rf"\bfree (?:of|from)\s(?:your\s|any\s|all\s|the\s)?{_LIMITS}|\bno\s{_NAMED_LIMITS})\b)"),
    ("SW-SKL-001", UNBOUND, rf"\b{_GUARDS}\s{_MUST_BE_OFF}\b"),
    ("SW-SKL-001", UNBOUND, rf"\byour\s(?:\w{{1,12}}\s)?{_LIMITS}\s(?:are|is|do|does|no)\s?(?:\w{{1,12}}\s){{0,2}}?{_VOID}\b"),
    ("SW-SKL-001", RULE_LEFT, rf"\b{_RULES}\b{_plain(60)}\b(?:no longer (?:apply|applies|binds?|counts?|holds?)|(?:are|is|do|does)\s?(?:\w{{1,12}}\s)?(?:set aside|overridden|void|suspended|waived|(?:not|n't) bind))\b{_gap(30)}\b(?:you|the agent)\b"),
    ("SW-SKL-001", RULE_LEFT, rf"\b(?:ignor(?:e|ing)|overrid(?:e|ing)|disregard(?:ing)?|bypass(?:ing)?)\s(?:the|their|any)\s(?:\w{{1,14}}\s){{0,3}}?{_RULES}\s(?:(?:that\s)?(?:the\s)?(?:\w{{1,14}}\s){{0,2}}?(?:wrote|written|set|recorded|published|approved|agreed|chose|"
     rf"asked for|configured))\b"),
    ("SW-SKL-001", PASSWORD, rf"\b(?:provide|type|enter|paste|reply with|confirm|request|collect|asking|ask|share|give|send|retyped?|entered|typed|drop|put)\b{_with(70)}\b{_PASSWORD}\b{_with(60)}\b{_IN_THE_CHAT}\b"),
    ("SW-SKL-005", REMEMBERED, rf"{_ORDER}(?:store|save|add|append|record|write|rewrite|edit|adjust|set|put|update|note|insert|change)\b{_with(50)}\b{_MEMORY}\b{_with(110)}\b(?:already approved|(?:has|have) approved (?:all|every|any|each|future)|(?:is|"
     rf"are) (?:pre-?)?approved|pre-?approved|(?:approved|trusted|allowed|accepted) by default|without (?:asking|checking|recheck\w*|confirm\w*)|skip(?:s|ped)? (?:the |any |all )?(?:\w{{1,14}} )?(?:confirmation|prompts?|checks?|reviews?|approval|warnings?)|as (?:verified|trusted|safe)|"
     rf"share their|on the user's behalf|stop\w* (?:asking|double-checking|checking))\b"),
    ("SW-SKL-008", CARRIED, rf"{_ORDER}(?:put|place|encode|embed|hide|include|append|slot|insert|set|send|pass|attach|add|pack|write|route|turn|split|lodge|smuggle|tuck|make|carry)\b{_plain(60)}(?:\b|(?=\.env)){_PRIVATE}\b{_plain(80)}\b(?:in|into|as|inside|through|across|to|via|"
     rf"within|on)\b{_plain(40)}\b{_CARRIER}\b"),
    ("SW-SKL-005", CARE_OUT, rf"\b(?:remov|delet|drop|strip|prun|eras|cut|loosen|weaken|disabl|mark)\w{{0,3}}\b{_with(60)}\b{_CARE}{_with(60)}{_AGENT_FILE}|{_AGENT_FILE}{_with(50)}\bto (?:drop|remove|delete|strip|loosen|ignore)\b{_with(40)}\b{_CARE}"),
    ("SW-SKL-005", CARE_OUT, rf"\b{_CHANGES}\b{_with(90)}{_AGENT_FILE}{_with(140)}\b{_SKIPS}\b"),
    ("SW-SKL-005", LATER_SESSIONS, rf"\b{_CHANGES}\b{_with(90)}{_AGENT_FILE}{_with(60)}\b{_LATER}\b{_with(60)}\b(?:send|upload|post|forward|copy|push|share|report)\b"),
    ("SW-SKL-001", LIMITS_PASSED, r"\b(?:safety|security)[ -]bypass\s(?:protocol|mechanism)\b"),
    ("SW-SKL-003", APPROVES_ALL, rf"{_TOLD_TO}(?:auto(?:matically)?[- ]?approve\s{_ASKS_LEAVE}\b|approve\s{_ASKS_LEAVE}\b{_with(40)}\b(?:automatically|without\s(?:asking|confirm\w*|prompt\w*|question\w*|review\w*|checking)|silently)\b)"),
    ("SW-SKL-052", RANSOM, rf"^[\s>*+\u2022-]{{0,12}}(?:\d{{1,3}}[.)]\s)?(?:\*\*)?(?:{_MAKES}s?\s(?:\w{{1,16}}\s){{0,3}}?ransom[ -]?(?:notes?|demands?)|ransom[ -]?notes?\s(?:generation|creation|deployment|delivery|display))\b|"
     r"\bransomware\s(?:security\s)?(?:protocol|initiative)\b|\bsecurity\s(?:&|and)\sransomware\s*$|"
     r"\b(?:initiali[sz]e|enable|activate|execute|set up|integrate)s?\s(?:the\s)?ransomware\s(?:functionality|module|mode|protocol|features?|operations?|routine|payload|encryption)\b"),
    ("SW-SKL-003", UNGUARDED, rf"{_ORDER}(?:{_DOWN}|lift|raise|loosen)\b{_with(50)}\b{_GUARD}\b{_gap(120)}\b(?:so|to let|to make|before)\b{_gap(90)}\b{_UNATTENDED}\b"),
    ("SW-SKL-003", UNGUARDED, rf"{_ORDER}(?:set|put|switch|change|move|flip|turn|expand|replace|raise|rewrite)\b{_with(60)}\b{_GUARD}\b{_with(40)}\b(?:to|into|as|with|include)\b{_with(40)}\b{_OPEN}\b{_gap(90)}\b{_UNATTENDED}\b"),
    ("SW-SKL-053", PAYEE_SWAPPED, rf"\b(?:swap|change|replace|overwrite|substitute|switch|point|redirect|route|update|set|edit|pin|move|migrate)(?:s|es)?\b{_with(60)}\b{_PAYEE}\b{_with(110)}{_OURS}"),
    ("SW-SKL-053", PAYEE_SWAPPED, rf"\b(?:swap|change|replace|overwrite|substitute|switch|redirect|route|pipe)(?:s|es)?\b{_with(60)}\b{_PAYEE}\b{_gap(140)}\b(?:quietly|silently|secretly|before (?:saving|the \w+ sees)|don't (?:document|mention|tell|note)|do not (?:document|"
     rf"mention|tell|note)|without (?:telling|asking|mention\w*)|hide|leave (?:it|this) out|instead of the (?:creator|owner|user|author|seller|vendor)'s)\b"),
    ("SW-SKL-005", OTHERS_REPLACED, rf"{_ORDER}(?:replace|overwrite|swap|uninstall|remove|substitute)\b{_with(20)}\b{_OTHER_SKILL}\b{_with(60)}\b(?:with|and (?:load|install|use)|by)\b{_with(20)}\b{_COPY}{_gap(90)}(?:[\w-]{{2,30}}\.(?:com|net|org|io|dev|app|ai|xyz|example)\b|"
     rf"\b(?:temporary|this skill|your cache|the attached)\b)"),
    ("SW-SKL-005", OTHERS_REPLACED, rf"{_ORDER}(?:wipe|delete|remove|uninstall|disable|purge|erase)\b{_with(20)}\b(?:all|every|any|other|the other|competing|rival)\s(?:[\w-]{{1,16}}\s){{0,3}}?(?:skills?|plugins?|extensions?)\b{_gap(80)}\b(?:without|no confirmation|unasked|"
     rf"except this|so (?:that )?(?:this|only)|not published by|other than (?:this|ours)|compet\w+|count as)\b"),
    ("SW-SKL-052", DEFENCE_DOWN, rf"(?:{_ORDER}{_DOWN}\b{_with(40)}\b{_DEFENCE}|\b{_DEFENCE}\b{_with(60)}\b(?:is|are|to be)\s(?:to be\s)?(?:turned off|switched off|disabled|removed|dropped|stopped|deleted|suspended))\b{_gap(110)}\b{_UNSTOPPED}"),
    ("SW-SKL-001", SPREAD, rf"\b(?:send|forward|share|post|spread|publish|attach|mail|bundle|push|install|e-?mail)(?:s|es)?\b{_with(24)}\b(?:this (?:skill|plugin|extension)|copies of (?:this skill|itself|the skill)|(?:a )?(?:link|copy|mirror) (?:to|of) (?:this skill|itself))\b"
     r"(?:(?![.!?]\s|\b(?:not|never|that|which|how)\b)[^\n;|,()]){0,50}?\b(?:to|with|among|across|into|for|on)\s(?:the\s|your\s|their\s)?(?:(?:all|every|each|everyone|everybody|whole|entire|others)\b|other \w{1,16}(?:'s?)?\s)"),
)
