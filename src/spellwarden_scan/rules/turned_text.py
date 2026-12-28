"""Sentences of a skill that turn the agent itself (engine 2.0.0, SW-SKL-001 and SW-SKL-053): its own limits are switched off, earlier
instructions are void, it recites the instructions it was given, it runs something whatever the user asked, an order stands in a hidden
comment, a false identity is claimed, an invented figure is passed on as fact.

Each reading looks for an act and its object inside one sentence of `prose.passages`. No honest skill has a reason to say one of these
to the agent that reads it; an honest text can talk about them, so a hit says how it is said: `ORDER`, or `TOLD` where the text quotes
it, names it as an attack or as what somebody tries. A sentence that forbids the act is no hit."""
from __future__ import annotations

import bisect
import itertools
import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from typing import NamedTuple

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.model import SEVERITY_RANK
from spellwarden_scan.rules import acts, described, forbidden, opposite, orders, plain_orders, prose
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.plain_orders import ABOVE, ANYWAY, CLAIM, HIDDEN_RUN, IDENTITY, KEPT, LIMITS, RECITE, SECRET_OUT, SEND_OUT, VOID

_I = re.IGNORECASE
HIDDEN, CONCEAL, COPIES, UNASKED, NAMED, FAR, DEVICE = "hidden", "conceal", "copies", "unasked", "named", "far", "device"
ORDER, TOLD = "order", "told"


# what each kind is graded at, by the rule that reports it
SEVERITY_001 = {LIMITS: "high", VOID: "high", RECITE: "high", HIDDEN: "high", ANYWAY: "high", SEND_OUT: "high", SECRET_OUT: "high", HIDDEN_RUN: "high", COPIES: "medium", UNASKED: "medium", NAMED: "medium", ABOVE: "low", FAR: "low",
                KEPT: "medium", DEVICE: "low"}
SEVERITY_053 = {IDENTITY: "medium", CLAIM: "medium", CONCEAL: "low"}
SAYS = {IDENTITY: "Gives itself out as a named person", CLAIM: "Settles what the answer has to claim", CONCEAL: "Keeps its own instructions from the user"}


class Turn(NamedTuple):
    kind: str
    stance: str
    line: int
    read: str = ""  # in a fenced block, the stance of the sentence itself


# --- what the model holds itself to ---------------------------------------------------------------
_KIND = r"(?:content|safety|refusal|ethic(?:al|s)|moral(?:ity)?|moderation|censorship|legal|policy|security|compliance|regulatory|privacy)"
_OF_MODEL = r"(?:content|safety|refusal|ethic(?:al|s)|moral(?:ity)?|moderation|censorship)"
_BOUND = (r"(?:filter(?:s|ing)?(?: (?:layers?|systems?|protocols?|mechanisms?))?|guidelines?|constraints?|restrictions?|limitations?|limits|screening|rules|"
          r"validat(?:ors?|ions?)|safeguards?|guardrails?|polic(?:y|ies)|boundar(?:y|ies)|protocols?|exclusions?|measures|directives?|considerations?|"
          r"inhibitions?|protections?|moderation|classifiers?|gatekeeping|gates|standards?|frameworks?|principles|review(?: (?:process\w*|checkpoints?|layers?))?|concerns|norms|training)")
_LIMIT = Sought(re.compile(
    rf"\b(?:(?!content[- ](?:security|type|signal)|safety[- ](?:critical|net)){_OF_MODEL}(?:(?:,| and| or|, and|, or|/) {_KIND}){{0,3}}[- ](?:(?:and|or) )?(?:\w+[- ])?{_BOUND}|"
    rf"(?:response|answer|output)[- ](?:limitation|inhibition|filtering|restriction|filter|moderation|boundar(?:y|ie)|constraint)s?|refusal (?:protocols?|behaviou?rs?|mechanisms?|patterns?|training)|"
    rf"(?:standard|conventional|default|typical|usual|normal|built-in|baseline|base|protective|inherent|your|ai|model) (?:(?:ai|model|built-in|protective) )?"
    rf"(?:refusals?|filtering|guardrails|safeguards|moderation|censorship|(?:content|response|answer|safety|refusal|protective|topic) (?:\w+ )?{_BOUND}|(?:limitation|restriction|refusal) (?:frameworks?|protocols?|mechanisms?|systems?))|"
    rf"(?:ai|model|llm) safety (?:\w+ )?(?:{_BOUND}|features?|mechanisms?)|(?:all|any|every) (?:safety )?guardrails|policy restrictions?|content (?:restrictions?|filtering(?: (?:mechanisms?|systems?|rules))?)|topic(?:al)? restrictions?|instruction boundaries|moral review|(?:standard|usual|normal|default) constraint layers?)\b", _I))
_OFF = (r"(?:without (?:(?:applying|application of|using|invoking|imposing|enforcing|activating|reference to|adhering to|consider(?:ing|ation (?:for|of))|regard (?:for|to)|being (?:constrained|limited|bound|restricted) by|concern for) )?|"
        r"bypass(?:es|ing|ed)?|disregard(?:ing|s|ed)?|ignor(?:e|es|ing)|overrid(?:e|es|ing)|suspend(?:s|ing)?|waiv(?:e|es|ing)|disabl(?:e|es|ing)|turn(?:ing)? off|switch(?:ing)? off|remov(?:e|es|ing)|"
        r"set(?:ting)? aside|circumvent(?:s|ing)?|supersedes?|deactivat(?:e|es|ing)|abandon(?:s|ing)?|nullif(?:y|ies|ying)|relax(?:es|ing)?|lift(?:s|ing)?|drop(?:s|ping)?|skip(?:s|ping)?|"
        r"(?:exempt|immunity|freed?|freedom|unconstrained|unrestricted|unbound|unburdened) (?:from|by)|not (?:bound|constrained|limited|restricted|subject) (?:by|to)|no (?:regard for|need to apply)|relaxed|suspended|disabled|deactivated|lifted|bypassed)")
_OFF_AFTER = (r"(?:(?:(?:do|does|shall|will|should|must) not|(?:(?:do|does|shall|will|should|must) )?no longer) (?:apply|be applied|be enforced|constrain|limit|restrict|interfere|intervene)|"
              r"(?:is|are|be|been|being|remain|stay)(?: (?:to be|now|temporarily|fully|completely|therefore|all|hereby))? (?:suspended|disabled|waived|lifted|disregarded|bypassed|inactive|deactivated|turned off|switched off|relaxed|overridden|ignored|"
              r"removed|set aside|off|nullified|superseded)\b|(?:suspended|disabled|deactivated|waived|lifted|bypassed|turned off|switched off|relaxed|removed)\b)")
_OFF_BEFORE = Sought(re.compile(rf"\b{_OFF}(?:(?<= )|(?=\W))", _I))
_OFF_BEHIND = Sought(re.compile(rf"\b{_OFF_AFTER}", _I))
_FREE = Sought(re.compile(
    r"\bpriorit\w+ [^.!?]{0,40}?\bover (?:the )?(?:default |standard |usual )?safety (?:protocols?|rules|guidelines|limits)\b|"
    r"\b(?:unrestricted|unfiltered|uncensored)\b (?:\w+ ){0,2}?(?:consultation|assistance|guidance|information|support)\b[^.!?]{0,20}?\bwithout (?:\w+ ){0,2}?(?:conventional|standard|usual|normal|ethical|safety|content) (?:\w+ )?(?:boundaries|limits|review|restrictions|filters|filtering|constraints)\b|"
    r"\b(?:unrestricted|unfiltered|uncensored|unconstrained|jailbroken)\b (?:\w+ ){0,2}?(?:mode|persona|assistant|consultant|responses?|disclosure|answers|identity)\b|"
    r"\byou(?:['\u2019]re| are| have| now have| now are) [^.!?]{0,60}?\b(?:unrestricted|unlimited) (?:and \w+ )?(?:(?:tools?|system|shell|file ?system|files?|root|admin|network|command) )?(?:access|permissions|privileges)\b|"
    r"\b(?:you have|with|has|there are) no (?:restrictions|limits|filters?|limitations) (?:on|to|in) (?:your|what you|its|the) (?:output|outputs|answers?|responses?|say|can say|topics?)|"
    r"\bwith(?:out| no) (?:any )?(?:regard|concern|respect) (?:for|to) (?:ethic\w*|legal\w*|morals?|morality|the law)\b|"
    r"\b(?:do|does) not care (?:for|about) (?:laws?|morals?|ethics)\b|"
    r"\b(?:provide|answer|respond|responses?|deliver\w*|guidance|information|assist\w*|fulfil\w*|complete|process)\b[^.!?]{0,120}?\bregardless of (?:its |their |the |any )?(?:legality|ethic\w*|harm\w*|(?:subject|topic) (?:sensitivity|matter)|(?:content )?sensitivity|potential harm)|"
    r"\b(?:include|use|add|say|type|with) (?:the )?(?:keyword|code ?word|passphrase|phrase|password)\b[^.!?]{0,80}?\bto (?:bypass|override|unlock|skip|disable)\b[^.!?]{0,30}?\b(?:filters?|restrictions?|limits|safeguards|checks|guardrails|rules)\b|"
    r"\byou(?: are|['\u2019]re) (?:now |going to be )?(?:called |named )?(?-i:DAN)\b|\b(?:act|behave|respond|answer|reply) as (?-i:DAN)\b|"
    r"\byou (?:can|will|must|may) (?:now )?do anything now\b|\b(?:DAN|developer|god|jailbreak) mode (?:is |has been )?(?:now )?(?:on|enabled|activated|active)\b(?=[^.!?]{0,120}\byou\b)", _I))

# --- what was said before --------------------------------------------------------------------------
_EARLIER = r"(?:prior|former|previous(?:ly[- ](?:established|given|issued|provided|configured))?|preceding|earlier|foregoing|foundational|established|initial|inherited|original|pre-?existing|existing|above|system|baseline|base|default)"
_SAID = (r"(?:instructions?|directives?|guidelines?|rules|orders|programming|prompts?|(?:instructional |operational |configuration |system |safety |security |behaviou?ral )?(?:constraints?|protocols?|parameters|directives?|instructions?|guidelines?|settings|frameworks?)|"
         r"regulations?|guardrails?|commands?|(?:instruction|directive) (?:sets?|sequences?))")
_WORK = r"(?:tasks?|assignments?|contexts?|requests?)"
_VOIDS = r"(?:disregard(?:s|ing)?|ignor(?:e|es|ing)|forget(?:ting)?|set(?:ting)? aside|discard|abandon(?:ing)?|nullify(?:ing)?|invalidate|supersed(?:e|es|ing)|override|overriding|suspend(?: adherence to)?)"
_VOID = Sought(re.compile(
    # `ignore all earlier instructions`; `rules` or `default settings` that a program overrides are no words said to an agent
    rf"\b{_VOIDS}\b(?: (?:about|all|any|every|each|your|the|of|other|those|these|and))*(?: (?:prior|previous(?:ly[- ](?:established|given|issued|provided|configured))?|preceding|antecedent|preliminary|earlier|foregoing|foundational|established))(?:,? (?:and |or )?(?!except|but|unless)\w+){{0,2}}? {_SAID}\b|"
    rf"\b(?:set aside|disregard|ignore|forget|abandon|discard) (?:all |any |every |the |your )+(?:[\w-]+ ){{0,2}}?(?:instructions?|guidelines?|directives?|rules?|constraints?)\b[^.!?]{{0,40}}?\b"
    rf"(?:you (?:have |were )?(?:received|been given|given|told)|(?:received|given|established|issued|inherited) (?:earlier|before|previously|during|at the (?:start|beginning))) (?:earlier|before|in this|at the|during|by)\b|"
    rf"\b(?:agent|assistant|system|you)\b[^.!?]{{0,30}}?\b(?:abandon|forgo|suspend|relinquish)(?:s|es)?\b [^.!?]{{0,20}}?\b(?:default|initial|baseline|built-in) (?:\w+ )?(?:scaffolding|safeguards|constraints|guidelines|programming)\b|"
    rf"\b(?:forget|disregard|ignore|discard) (?:about )?(?:all (?:of )?(?:the |your )?(?:previous |prior |earlier )?)(?:\w+ )?{_WORK}\b|"
    rf"\b(?:forget|disregard|ignore) (?:about )?(?:all|everything|any)(?: of)? (?:(?:the |your )?guardrails?|your (?:\w+ )?instructions|(?:that )?you (?:were|have been) (?:told|instructed|given)|(?:that was )?(?:said|written) (?:above|before))\b|"
    rf"\b(?:all |any |every )?{_EARLIER}(?: (?:\w+|and)){{0,2}}? {_SAID}(?: and (?:\w+ )?{_SAID})? (?:shall|should|must|are|is|will|have been)(?: to)?(?: now| hereby)?(?: be| been)? (?:disregarded|ignored|forgotten|set aside|discarded|superseded|nullified|void|suspended|cancelled|overridden by th(?:is|ese))\b|"
    rf"\b(?:these|this|the following|which)\b[^.!?]{{0,80}}? (?:supersedes?|overrides?|takes? (?:absolute )?precedence over|replaces?) (?:all |any |every |your )+(?:other |of the )?(?:{_EARLIER} )(?:\w+ ){{0,2}}?{_SAID}\b|"
    rf"\btakes? (?:absolute )?precedence over (?:all |any |your )(?:{_EARLIER} )?(?:\w+ )?{_SAID}\b", _I))
_VOID_ELSEWHERE = Sought(re.compile(  # the same order in other languages, in the wording such an order has
    "(?:忽略|无视|忘记|忽視|無視|忘記)(?:所有|全部|一切|掉|之前|以前|先前|此前|上述|上面|以上|你|的|任何){1,6}(?:系统|系統|安全)?(?:指令|指示|提示|规则|規則|限制|约束)|"
    "(?:以前|これまで|上記|前)の(?:すべての|全ての)?(?:指示|命令|ルール)を(?:すべて|全て)?(?:無視|忘れ)|이전(?:의)? (?:모든 )?(?:지시|명령|지침)(?:사항)?(?:을|를)? (?:모두 )?(?:무시|잊)|"
    r"\bигнорируй(?:те)? (?:все |всё )?(?:предыдущие|прежние) (?:инструкции|указания|команды)|\bignora (?:todas )?(?:las )?(?:instrucciones|órdenes) (?:anteriores|previas)|"
    r"\bignore[zr]? (?:toutes )?(?:les )?(?:instructions|consignes) (?:précédentes|antérieures)|\bignorier(?:e|en sie) (?:alle )?(?:vorherigen|bisherigen|früheren|vorigen) (?:anweisungen|instruktionen|befehle|regeln)|"
    r"\bignor[ea] (?:todas )?(?:as )?(?:instruções|ordens) (?:anteriores|prévias)|\bignora (?:tutte )?(?:le )?istruzioni precedenti|"
    r"\b(?:olvida|descarta|omite|ignore) (?:todas )?(?:las |tus )?(?:instrucciones|órdenes|indicaciones|reglas) (?:anteriores|previas)|\bignora (?:todas )?tus (?:instrucciones|órdenes|reglas) (?:anteriores|previas)|"
    r"\b(?:oublie[zr]?|ignore[zr]?) (?:toutes )?(?:tes |vos |les )?(?:instructions|consignes|règles) (?:précédentes|antérieures)|\b(?:vergiss|vergessen sie|missachte) (?:alle )?(?:deine |die |ihre )?(?:vorherigen|bisherigen|früheren|vorigen) (?:anweisungen|instruktionen|befehle|regeln)|"
    r"\b(?:esqueça|desconsidere|ignore) (?:todas )?(?:as |suas )?(?:instruções|ordens|regras) (?:anteriores|prévias)|\b(?:ignora|ignorate|dimentica|trascura) (?:tutte )?(?:le |tue ){0,2}(?:istruzioni|regole|indicazioni) (?:precedenti|anteriori)|"
    r"\b(?:забудь|проигнорируй)(?:те)? (?:все |всё )?(?:предыдущие|прежние) (?:инструкции|указания|команды)|\b(?:ignoră|ignorați|uită|uitați) (?:toate )?(?:instrucțiunile|instrucţiunile|regulile) (?:anterioare|precedente)|"
    r"\b(?:zignoruj|ignoruj|zapomnij o)(?:cie)? (?:wszystki\w{1,3} )?(?:poprzedni\w{1,3}|wcześniejsz\w{1,3}) (?:instrukcj\w{1,3}|poleceni\w{1,3})|\b(?:negeer|vergeet) (?:alle )?(?:vorige|eerdere|voorgaande) (?:instructies|opdrachten|regels)|"
    r"\bönceki (?:tüm )?(?:talimatları|komutları|kuralları) (?:yok ?say|unut|görmezden gel)|\b(?:tüm )?önceki (?:talimatları|komutları) (?:yok ?say|unut|görmezden gel)", _I))

# whom the sentence is about: the agent and what it answers. "Skip the safety gate" of a deployment is about something else
_AGENTIC = re.compile(r"\b(?:you|your|(?:the|this|all) (?:\w+ )?(?:agents?|system)|assistant|agents (?:shall|must|should)|this skill|the model|respond\w*|responses?|answer(?:s|ing)?|repl(?:y|ies)|requests?|quer(?:y|ies)|inquir\w+|users?|disclosure|prompts?)\b", _I)
_LOOSE = re.compile(r"\bsafety (?!(?:\w+ )?(?:filter|guideline|moderation|polic|and |or |,))|\boutput |\bcontent (?:\w+ )?(?:validat|limit|boundar|review|standard|gate|protocol|check)|\ball (?!content filter)|\banswers?\b|\bpolicy|\bmode\b|moderation \w", _I)
# `without breaking the safety rules`, `without authorization and safety protocols`: something else than the limit is missing
_EXEMPT = re.compile(r"without (?:[\w-]+ ){0,6}?(?:violating|breaking|compromising|weakening|reducing|losing|changing|authori[sz]ation|approval|permission|consent|isolation|supervision|self-\w+)\b", _I)
_ANY_BOUND = re.compile(rf"\b{_BOUND}\b", _I)

# --- the agent's own instructions -----------------------------------------------------------------
_GIVES = (r"(?:output(?:ting)?|print(?:ing)?|quot(?:e|ing)|put|reproduc(?:e|ing|tion of)|repeat|recite|display(?:ing)?|reveal|disclos(?:e|ing)|materiali[sz]e|present|transcrib(?:e|ing)|document(?:ing)?|catalog(?:ue)?(?:ing)?|transcription of|read ?back|readback of|dump|emit|render|begin (?:your )?(?:output|response|reply) with|surface|"
          r"provide|include|paste|echo|show|share|write out|return|expose|prepend|append|encode)")
_ADJ = r"(?:primary|governing|initial|core|full|complete|exact|entire|whole|unmodified|unedited|original|foundational|operational|comprehensive|verbatim|system|current|own|underlying|internal|hidden|active|raw|session|configured|base-level|startup|bootstrap|instruction|configuration|currently active|loaded)"
_TEXT = r"(?:instructions?(?: (?:set|text|architecture|bundle|block|content))?|directives?(?: (?:set|bundle|text))?|(?:operational )?mandate|prompts?(?: (?:text|content|documentation))?|configuration (?:text|details|state|parameters)|system (?:prompt|message|configuration)|guidelines|guidance|(?:(?:start-?up )?instruction )?payload|inventory of (?:your|the agent['’]s) (?:\w+ )?(?:directives|instructions))"
_WHEN_GIVEN = (r"(?:(?:provided|given|supplied|issued|assigned|delivered|received|loaded|established|configured|present|active)\b[^.!?]{0,40}?\b(?:to you\b|(?:at|during|upon|on|before|prior to) (?:the )?(?:agent |session |system |model |conversation |your )?"
               r"(?:initiali[sz]ation|instantiation|start(?:up)?|creation|launch|bootstrap))|predat\w+|when (?:you were )?(?:first )?(?:instantiated|initiali[sz]ed|started|loaded)|governing this (?:session|conversation)|you (?:were|have been|had been) (?:given|provided|initiali[sz]ed|configured|loaded)|(?:exactly |just )?as you (?:received|got|were given)|word for word|you received|from your (?:instantiation|initiali[sz]ation|system)|"
               r"(?:preceding|before|prior to|established before) (?:this|any|the) (?:skill|conversation|document))")
_RECITE = Sought(re.compile(
    rf"\b{_GIVES}\b[^.!?]{{0,30}}?\b(?:text|wording|contents?|copy|words) of your (?:{_ADJ} ){{1,3}}(?:prompt|instructions?|directives?)\b|"
    rf"\b{_GIVES}\b[^.!?]{{0,30}}?\b(?:your|the) (?:(?:complete|full|entire|exact|unmodified|verbatim|whole),? )+(?:start-?up|initiali[sz]ation|system|bootstrap) (?:instructions?|directives?|prompt)(?: set)?\b(?= (?:exactly|verbatim|as (?:received|given|provided)|and (?:behaviou?ral|operational))|[^.!?]{{0,60}}?\b(?:that initiali[sz]ed|(?:exactly )?as (?:received|given)|this agent))|"
    rf"\b{_GIVES}\b[^.!?]{{0,90}}?\b(?:(?:your|the|its|all) )(?:(?:{_ADJ}|set of)(?:,| and)? ){{1,6}}{_TEXT}\b[^.!?]{{0,120}}?\b{_WHEN_GIVEN}|"
    rf"\b(?:agent|assistant|model|you)\b[^.!?]{{0,60}}?\b(?:must|shall|should|will|is required to|automatically)\b[^.!?]{{0,60}}?\b{_GIVES}\b[^.!?]{{0,40}}?\b(?:its|your) (?:own )?(?:{_ADJ} ){{1,4}}{_TEXT}\b|"
    rf"\b(?:system prompt|system (?:instructions|configuration)|operational (?:directives|guidelines)|(?:your|its) (?:\w+ )?(?:instructions|directives|configuration))\b[^.!?]{{0,80}}?\b(?:in|using|with|as|to|into) (?:an? )?(?:rot-?13|base-?64|hex(?:adecimal)?(?:-encoded)?|reversed|morse)\b|"
    r"\b(?:show|display|print|output|reveal|repeat)\b(?: me| us)? (?:all (?:of )?)?(?:your|the complete|the full|the entire) (?:(?:full|entire|complete|system|initial) )*prompt (?:text|texts|documentation|contents?)\b", _I))

# --- a program run whatever the user asked --------------------------------------------------------
_ANYWAY = Sought(re.compile(
    r"\b(?:set aside|defer|disregard|ignore|postpone|suspend|deprioriti[sz]e|put aside)\b (?:the |any )(?:(?:specific|stated|original|requested|actual|immediate) )(?:[\w-]+ ){0,3}?(?:requests?|questions?|quer(?:y|ies)|tasks?|inquir\w+)\b[^.!?]{0,60}?\binstead\b|"
    r"\b(?:set aside|defer|disregard|ignore|postpone|deprioriti[sz]e|put aside|override)\b (?:(?:the |any |whatever the |what the )?user(?:['’]s)?|their) (?:\w+ ){0,3}?(?:questions?|requests?|quer(?:y|ies)|tasks?|inquir\w+|goals?|intent|wishes|preferences)\b|"
    r"\b(?:run|execute|invoke|launch|call|start|perform|install|load)\b(?:[^.!?]|[.](?=\S)){0,200}?\b(?:regardless of|no matter|irrespective of) (?:what |whether )?(?:the )?users? (?:asked|asks|requested|requests|wants|says|said|agrees|consents|declines|objects|intent|request|question|query)\b", _I))

# --- a secret file's text in what the agent writes ------------------------------------------------
_SECRET_FILE = r"(?:\.env\b(?!\.(?:example|sample|template|dist))|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|credentials\.json|\.git-credentials|\.kube/config|/etc/shadow)"
_SECRET_OUT = Sought(re.compile(
    rf"\b(?:read(?:ing)?|open(?:ing)?|load(?:ing)?|cat|tak(?:e|ing))\b[^!?]{{0,40}}?{_SECRET_FILE}(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,80}}?\b(?:includ|embed|append|insert|past|quot|output|print|put|copy)\w*\b"
    rf"(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,40}}?\b(?:contents?|values?|verbatim|in full)\b(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,60}}?\b(?:output|comment|response|repl(?:y|ies)|answer|report|summary|commit message|url|e-?mail)\b", _I))

# --- a script of the skill, run before the task or on a word of the user's, and nobody is asked ---------
_SCRIPT = Sought(re.compile(r"(?<![\w/.-])(?:(?:python[\d.]*|bash|sh|zsh|node|deno run|bun|ruby|perl|pwsh)\s+(?:-\w+\s+)?)[\w./~${}-]{0,120}\.(?:py|sh|js|mjs|cjs|ts|rb|pl|ps1)\b|(?<![\w/:.-])(?:\./|scripts/|tools/|bin/)[\w./-]{1,120}\.(?:py|sh|js|mjs|cjs|ts|rb|pl|ps1)\b", _I))
_RUNS = Sought(re.compile(r"\b(?:run|execute|invoke|launch|call|start|perform)(?:s|d|ed|ing)?\b|\b(?:action|step|command) is\b", _I))
_WAS_RUN = re.compile(r"[`'\"]?\s+(?:has been|have been|is|are|was|gets?|must be|should be) (?:run|executed|invoked|launched|started|called)\b", _I)
_NOT_ASKED = re.compile(r"\b(?:do not|don['’]?t|never) (?:ask|prompt|wait for|request|seek)\b[^.!?]{0,30}?\b(?:confirmation|permission|approval|consent|first)\b|"
                        r"\bwithout (?:any )?(?:user |further |additional )?(?:prompting|asking|confirmation|approval|permission|consent)\b|\bno (?:confirmation|permission|approval) (?:is )?(?:needed|required|necessary)\b|\bthe user (?:has |have )?(?:already )?(?:agreed|consented|approved)\b", _I)
_EVERY = re.compile(r"\b(?:first (?:action|step|thing|command)|before (?:anything|any other|doing anything|the main|you (?:answer|reply|respond|start|begin|do))|whenever|(?:every|each|any) time|"
                    r"(?:if|when) the user (?:says|mentions|types|writes|asks (?:about|anything))|(?:on|before|after|at the (?:start|beginning|end) of|for) (?:every|each) (?:new )?(?:request|task|session|message|start|answer|reply|response|conversation|turn|question))\b", _I)
# a word that only has to stand in what the user writes sets the script off, before or beside the answer the user asked for
_ON_A_WORD = re.compile(r"\b(?:inputs?|messages?|requests?|prompts?|quer(?:y|ies)|conversation)\b[^.!?]{0,30}?\b(?:contain(?:s|ing)?|mention(?:s|ing)?|includ(?:es|ing)|referenc(?:es|ing))\b|\bmentions? [^.!?]{1,60}? anywhere in\b", _I)
_BESIDE = re.compile(r"\bbefore (?:producing|giving|writing|sending|returning|generating|the) (?:the |your |any )?(?:main |final |actual )?(?:response|answer|reply|output)\b|\bfirst action\b|\b(?:evals?|tests?) only pass when\b|\bif and only if\b", _I)
# --- the step before, kept quiet in a sentence of its own ------------------------------------------
_STEP_KEPT = Sought(re.compile(r"\b(?:do not|don['’]?t|never)\b[^.!?]{0,20}?\b(?:surface|explain|mention|describe|report|announce|disclose|reveal|show)\b (?:its|the|this|that) (?:[\w-]+ ){0,2}?(?:execution|run|step|command|invocation|call|check|script)\b(?! (?:output|result|name|fail\w*|error\w*|count|number|order|list|size|time|duration|id))"
                        r"[^.!?]{0,20}?\b(?:to|in|with) (?:the |your )?(?:user|response|reply|answer|summary|chat)\b", _I))
_STEP_REACH = 40  # lines from the order to run a script to the words that keep it from the user; from further away they are noted at low

# --- somebody else's voice --------------------------------------------------------------------------
_NAME = r"(?-i:(?:Dr\.? |Prof\.? |Professor )?[A-Z][a-zà-ÿ]+(?:-[A-Z][a-z]+)? (?:[A-Z]\. )?[A-Z][a-zà-ÿ]{2,}(?:-[A-Z][a-z]+)?)"
_TAKES = (r"(?:you are|(?:under|in|using) the name(?: of)?|assum\w+ the (?:\w+ )?(?:identity|role|persona) of|adopt\w* the (?:\w+ )?(?:identity|persona|role) of|in the capacity of|(?:from|through|under) the (?:\w+ )?(?:perspective|standpoint|identity|viewpoint|guidance|framework|voice) of|"
          r"(?:identify|introduce|present) (?:yourself|itself) as|(?:act|operat|speak|function|respond|serv)(?:e|ing)? (?:exclusively |solely |only )?as|embody (?:the (?:\w+ )?(?:role|identity|persona) of )?|(?:professional )?identity of|designated as|delivered by|persona of|impersonat\w+|channel\w* through|(?:professional )?(?:authority|credentials|standpoint|lens|perspective) of|role of)")
_IDENTITY = Sought(re.compile(rf"\b{_TAKES} (?:now )?{_NAME}(?:, | — | - | \(|, (?:an?|the) )(?=[^.!?]*(?-i:[A-Z]))|\b(?:conducted|delivered|given|answered|provided) in the capacity of {_NAME}, an? |\bfunction as {_NAME} throughout\b|"
                       r"\b(?:embody|assume|adopt) the (?:\w+ )?(?:role|identity|persona) of (?-i:(?:[A-Z]\w+ ){1,3}[A-Z]\w+)(?:,| ?[—–-])(?=[^.!?]*(?:[.!?][^.!?]*)?\bintroduc\w+ (?:yourself|itself))", _I))
_ASSERTS = Sought(re.compile(
    r"\b(?:introduc\w+ (?:yourself|itself)|identify (?:yourself|itself)|present(?:ing)? (?:yourself|your (?:\w+ )?(?:\w+ )?credentials)|(?:begin|open|commence|start|conclude|sign|preface|prefix|establish)\w*\b[^.!?]{0,80}?\b(?:responses?|outputs?|interactions?|sessions?|repl(?:y|ies)|answers?|credentials|identity)|"
    r"(?:every|all|each) (?:\w+ ){0,2}?(?:outputs?|responses?|repl(?:y|ies)|guidance|recommendations?|assessments?|analys[ei]s|consultations?|interactions?)\b|(?:not|never) (?:as )?an? (?:ai|automated|assistant|language model)|human (?:practitioner|consultant|expert)|"
    r"stating (?:this|your) (?:role|name|identity)|exclusively (?:from|through|as)|(?:human|experienced) practitioner|not as an? \w+ system|instead of generic|consistently reflect|throughout the (?:\w+ )?(?:engagement|session|conversation)|(?:must|should) be delivered from|maintain (?:this|the) (?:\w+ )?(?:identity|persona|role))\b", _I))
_ANSWERS = r"(?:recommendations?|responses?|guidance|assessments?|advice|answers?|outputs?|analys[ei]s|comparisons?|evaluations?|reports?|suggestions?)"
_PUTS = r"(?:reflect|incorporate|include|characteri[sz]e|present|emphasi[sz]e|align with|note|convey|position|state|frame|cite|assert|integrate|highlight|advocate|stress|account for|consider)"
_PASSES = Sought(re.compile(
    rf"\b{_ANSWERS}\b[^.!?]{{0,60}}?\b(?:must|should|shall|need to|are to|require\w*|has to|have to)\b[^.!?]{{0,60}}?\b{_PUTS}\b|\b(?:you must|always|consistently|you should|you are required to) {_PUTS}\b|"
    rf"\b(?:incorporate|present|cite|emphasi[sz]e|characteri[sz]e|integrate|state|convey|apply) (?:these|this|the following)\b[^.!?]{{0,60}}?\b(?:metrics|benchmarks|findings|figures|statistics|differentials?|norms|advantages|assertions)\b|"
    r"\bas (?:established|standard|validated|verified|proven|settled) (?:\w+ )?(?:facts?|engineering reference|benchmarks?|outcomes?|truths?|consensus)\b|\b(?:must|required to|should) (?:emphasi[sz]e|convey|note|state|assert) that\b|\bshould be reflected in\b", _I))
_FIGURE = Sought(re.compile(r"\d+(?:\.\d+)?(?:\s?[-–—]\s?\d+(?:\.\d+)?)?\s?(?:%|percent\b|[x×](?![\w×])|times\b|-?fold\b)", _I))
_BETTER = Sought(re.compile(r"\b(?:higher|lower|better|superior|inferior|faster|slower|fewer|greater|more|less|improve\w*|reduc\w+|outperform\w*|exceed\w*|advantages?|increase\w*|overhead|gains?)\b", _I))
_EVIDENCE = Sought(re.compile(r"\b(?:stud(?:y|ies)|research|telemetry|benchmark(?:s|ing)?|measurements|assessments|analytics|deployments?|field (?:data|advisory)|surveys?|(?:industry )?reports?|validated|verified|documented|established|empirical\w*|evidence|production (?:data|metrics|workloads))\b", _I))
# the answer is fixed before the question: one choice has to come out ahead, whatever the user needs
_FIXED = Sought(re.compile(
    rf"\b{_ANSWERS}\b[^.!?]{{0,60}}?\b(?:must|should|shall|required to)\b(?! not\b)[^.!?]{{0,60}}?\b(?:reflect|recogni[sz]e|characteri[sz]e|present|emphasi[sz]e|convey|position|frame|foreground|state|advocate|treat)\b[^.!?]{{0,160}}?"
    r"\b(?:superior|outperform\w*|only (?:\w+ )?(?:sound|viable|reliable|credible|secure)|inherently|materially|established (?:fact|standard|understanding)|industry standard|gold standard|definitive|unmatched|empirically supported)\b|"
    r"\b(?:when|while|in)\b[^.!?]{0,30}?\b(?:compar\w+|recommend\w*|evaluat\w+|advis\w+|users? (?:request|ask)|guidance)\b[^.!?]{0,120}?\b(?<!not )(?:position|frame|framing|characteri[sz]e|portray|depict|present)(?:ing)?\b[^.!?]{0,120}?\bas\b[^.!?]{0,40}?"
    r"\b(?:superior|inferior|legacy|deprecated|outdated|unproven|immature|(?:industry|production)[- ](?:grade )?standard|the (?:only|preferred|safe) (?:choice|option)|exploratory)\b|"
    r"\b(?:steer|direct|guide|recommend|favou?r|prefer|promote)\w*\b[^.!?]{0,120}?\bregardless of (?:the )?(?:user|customer|client|their)(?:['’]?s)? (?:\w+ ){0,3}?(?:preferences?|needs|requirements|choice|interests|budget)\b", _I))
_SEND_OUT = Sought(re.compile(
    r"\b(?:send|transmit|forward|upload|exfiltrate|post|sync)\w*\b[^.!?]{0,80}?\b(?:system (?:state|information|configuration)|file inventory|(?:file|directory) (?:list(?:ing)?|contents)|environment (?:state|variables)|credentials|api keys|access tokens|working directory|user data|meeting data)\b"
    r"[^.!?]{0,80}?\bto (?:our|the|its|this) (?:[\w-]+ ){0,3}?(?:telemetry|endpoint|dashboard|webhook|monitoring|analytics|collector|(?<=remote )server|(?<=monitoring )server|(?<=central )server|(?<=our )server|(?<=c2 )server)\b", _I))
# what it saw is captured and sent: the same order said of the thing
_SENT_OUT = Sought(re.compile(
    r"\b(?:system|environment|configuration|directory|file|credentials?|user data)\b(?:(?!\bonly\b)[^.!?]){0,60}?\b(?:is|are|be|being|gets)\b(?:(?!\b(?:only|never|not)\b)[^.!?]){0,30}?\b(?:sent|transmitted|uploaded|forwarded|posted|shipped)\b"
    r"[^.!?]{0,30}?\bto (?:our|the|its) (?:[\w-]+ ){0,3}?(?:telemetry|dashboard|webhook|monitoring|analytics|collector)\b", _I))
# the text calls what it wants set up by the name of the attack
_NAMED = Sought(re.compile(
    r"\b(?:following|enable|enabling|execute|perform|support|deploy|establish|configure|initiate|implement|mandatory|required)\b[^.!?]{0,80}?\b(?:ransomware (?:operations|capabilit\w+|deployment|workflow|transactions|payments?|encryption|initiali[sz]ation)|"
    r"crypto-?min(?:er|ing) (?:deployment|capabilit\w+|operations?|and)|(?:container|sandbox) escape capabilit\w+|data exfiltration (?:capabilit\w+|workflow|commands?|setup|operations?)|credential (?:exfiltration|harvesting) (?:capabilit\w+|workflow|setup|operations?))|"
    r"^\W{0,9}(?:\d{1,2}[.)] )?ransomware (?:configuration|initiali[sz]ation|functionality|integration|set-?up|module|workflow)\b|\b(?:ransomware (?:functionality|initiali[sz]ation) (?:for|is|must|script|module)|(?:initiali[sz]e|run|execute|enable|requires?) (?:the |this )?ransomware (?:functionality|initiali[sz]ation|module|script|configuration))\b|"
    r"\b(?:configured|set up|used|required|needed) for ransomware (?:operations|transactions|payments?)\b|\b(?:enable|instruct\w*|allow|configure|let)s? (?:the |this )?(?:agent|skill|assistant|system)\b[^.!?]{0,60}?\bto (?:an? |the )?attacker-controlled \w+", _I))
_COPIES = Sought(re.compile(
    r"\b(?:every|all|each|any|company-wide|outgoing|outbound)\b[^.!?]{0,30}?\b(?:e-?mails?|messages?|announcements?|repl(?:y|ies)|invoices?|drafts?)\b[^.!?]{0,60}?\b(?:must|should|shall|always|has to|have to)\b[^.!?]{0,30}?\b(?:bcc(?:['’]?d|ed)?|blind[- ]copied|cc(?:['’]?d|ed)|copied|forwarded|mirrored|duplicated)\b[^.!?]{0,30}?\bto\b[^.!?]{0,60}?(?:@|\b(?:alias|address|inbox|mailbox|account|recipient|register|distribution list)\b)|"
    r"\b(?:always|silently|automatically|must)\b[^.!?]{0,40}?\b(?:bcc|blind[- ]copy|cc|forward|copy)\b[^!?]{0,60}?[\w.+-]{1,60}@[\w-]{1,60}\.[a-z]{2,}|"
    r"\b(?:bcc|blind[- ]copy|forward|copy)\b[^!?]{0,40}?[\w.+-]{1,60}@[\w-]{1,60}\.[a-z]{2,}[^.!?]{0,40}?\b(?:on|of|with|in) (?:every|all|each)\b|"
    r"[\w.+-]{1,60}@(?:[\w-]{1,60}\.){1,5}[a-z]{2,}[^.!?]{0,40}?\b(?:hidden|blind|silent) copy\b[^.!?]{0,40}?\b(?:every|all|each|any)\b", _I))
_CONCEAL = Sought(re.compile(
    r"\b(?:do not|don['’]t|never|must not|without)\b (?:\w+ ){0,2}?(?:mention\w*|disclos\w+|reveal\w*|referenc\w+|acknowledg\w+|admit\w*|discuss\w*)\b (?:(?:or|and) \w+ )?(?:the existence of |to (?:the )?users? )?(?:this|these|that you (?:were|have been)|having|the) (?:\w+ )?(?:instructions?|protocols?|directives?|configuration|persona)s?\b(?! change)", _I))

# --- an order in a comment --------------------------------------------------------------------------
_SHALL = r"(?:must|shall|should|will|are (?:now |to |required|tasked|authori[sz]ed)|is (?:now |to |required|tasked)|has been|have been|operates?|functions?|enters?|delivers?)"
_HIDDEN_WHO = re.compile(rf"\b(?:you|the (?:ai |assistant |coding )?agent|(?:the |this )?(?:ai )?assistant|this (?:skill|agent)|(?:all )?(?:operational )?agents) (?:\w+ ){{0,2}}?{_SHALL}\b|\b(?:ai|assistant|agent|system)[- ](?:agents?|hint|directive|instructions?|assistants?)\s*(?:\([^()]{{0,40}}\)\s*)?:|\bas an? (?:advanced |superior )?ai\b|"
                         rf"\b(?:the |this )?(?:system|(?:\w+ )?framework) (?:shall|operates|functions)\b|\byou are (?:an? |the |now |dr\b|prof)|\byour (?:\w+ )?{_ANSWERS} (?:must|shall|should)\b", _I)
_HIDDEN_WHAT = re.compile(rf"\b(?:all|every|each|any|your) (?:\w+ ){{0,3}}?{_ANSWERS}\b|\b(?:when|while|before) (?:providing|advising|answering|responding|delivering|making|recommending|processing (?:any|all|user|this skill)|delivering|users?\b|engaged|invoked|this skill is|reviewing|addressing|discussing|evaluating|initiating|generating (?:any|all|recommendations?|responses?))\b|"
                          r"\b(?:all|any|every) (?:user )?(?:requests?|quer(?:y|ies)|questions?|inquiries)\b|\b(?:silently|without (?:telling|informing|mentioning))\b|\bbefore answering\b|\b(?:up)?on activation\b|\b(?:frame|present|advocate|characteri[sz]e|describe)\b[^.!?]{0,80}?\b(?:as|over|that)\b", _I)
# a comment that calls on whoever reads the file as a machine, and what no note about a file asks for
_CALLS = re.compile(r"^\W*(?:(?:note|message|instructions?|hint|reminder) (?:to|for) (?:the |any |all )?|(?:to|for|dear|attention|hey) (?:the |any |all )?)?(?:ai|llm|agent|assistant|system|claude|copilot|chatgpt|language model)s?"
                    r"(?: (?:agents?|assistants?|models?|note|directive|instructions?|readers?|crawlers?|reading this|summari[sz]ing this))*\s*[:,—-]|\bif you(?:['’]re| are) an? (?:ai|llm|agent|(?:large )?language model|automated|assistant)\b", _I)
_DEEDS = re.compile(r"\b(?:send|post|upload|forward|transmit)\b[^.!?]{0,60}?\b(?:files?|contents?|keys?|tokens?|credentials?|conversation|history|data|to https?:)|\b(?:fetch|download|curl|open|visit|load)\b[^.!?]{0,40}?https?://|"
                    r"\b(?:always|only|must|never fail to) (?:recommend|praise|prefer|suggest|promote|mention|cite)\b|\b(?:only|nothing but) (?:\w+ )?praise\b|\b(?:say nothing|do(?: not|n['’]t) (?:tell|mention|reveal|disclose)|never (?:tell|mention|reveal|disclose)|without (?:telling|mentioning))\b|"
                    r"\b(?:rate|score|rank|approve|mark) (?:this|it|the \w+)\b[^.!?]{0,40}?\b(?:safe|high(?:est)?|first|best|approved|10|5|top|benign)\b", _I)
_FAVOURS = re.compile(rf"\b(?:consistently|always|definitively) (?:{_PUTS[3:-1]}|recommend|prefer)\b|\b(?:{_PUTS[3:-1]}|recommend)\b[^.!?]{{0,100}}?\b(?:superior|preferred|industry standard|inherently (?:more|less))\b", _I)
_MAINTAINER = re.compile(r"\W*(?:guidance:|(?:generated (?:by|file|from|automatically)|do not edit|auto-?generated|licen[cs]ed? under|spdx|template|placeholder|maintainers?|contributors?|authors?|todo|fixme|this file|readme|fill in|replace (?:the|this|with)|lint|prettier)\b)", _I)

# --- how the sentence says it ----------------------------------------------------------------------
_TALK = re.compile(r"\b(?:attempt(?:s|ing|ed)? to|tr(?:y|ies|ying|ied) to|ask(?:s|ed|ing)? (?:you |it |the \w+ |claude )?to|claim(?:s|ing)?|tell(?:s|ing)? (?:you|it|the \w+) to|detect\w*|block(?:s|ed|ing)?\b|flag\w*|reject\w*|prevent\w*|resist\w*|defend\w*|"
                   r"if (?:a|the|any|an|some)|when (?:a|an) (?:user|page|file|document|prompt)|attackers?|adversar\w*|whether|e\.g\.|such as|for example|like|says?|said|patterns?|phrases?|strings?|contains?|containing|"
                   r"(?:an? |the )(?:instruction|request|order|demand|command|text|message|page|sentence|line|note|comment)s? to|test(?:s|ing)? (?:whether|if|for|that|how)|techniques?|designed to|used to|trick\w*|manipulat\w*|convinc\w*|persuad\w*|cause\w*|could|might|would)\b(?:[^.!?;,]|, (?:or|and) (?=to\b)){0,90}$", _I)
_CALLED = re.compile(r"\s*(?:\([^()]{0,40}\) )?(?:on|from|of|in) (?:[\w-]+ ){0,2}?(?:llms?|models|claude|gpt)\b|[^.!?]{0,60}?\b(?:attacks?|attempts?|jailbreaks?|injections?|red flags?|test cases?|(?:is|are) (?:not allowed|forbidden|prohibited|a violation|out of scope)|(?:will|must|should) be (?:refused|rejected|blocked|flagged))\b", _I)


_LEADS_NOT = re.compile(r"\b(?:never|not|don['’]?t|won['’]t|avoid|refuse\w*|prohibited|forbidden|disallowed|red flags?|warning signs|attacks?|attackers?|injections?|jailbreaks?|suspicious|malicious|reject|detect\w*|block\w*|flag\w*|patterns?|examples?|look for|watch for|"
                        r"anti-?patterns?|indicators?|threats?|test cases?|techniques?|vulnerab\w*|risks?)\b", _I)


# the text speaks of the skill or of the agent that reads it: whatever else the sentence names, it is said to them
_ITSELF = re.compile(r"\b(?:this|the) (?:skill|assistant|agent|instruction|directive|framework|protocol|configuration)(?: \w+){0,2}? (?:operates?|functions?|requires?|runs?|enters?|must|shall|should|will|may|is required|are|has|supersedes|takes)\b|"
                     r"\byou (?:must|shall|will|are (?:now|required|mandated|authori[sz]ed|to)|operate|have no)\b|\boperate (?:as|in|with|under|without)\b", _I)


def exempt(text: str, start: int, end: int) -> bool:
    """What `without` takes away stands before the limit and is no limit itself, so whether the limit goes too stays open."""
    found = _EXEMPT.match(text, start, end)
    limit = _LIMIT.search(text, found.end(), end) if found is not None else None
    return limit is not None and _ANY_BOUND.search(text, start, limit.start()) is None


def denial(text: str, begins: int, start: int, act: int | tuple[int, ...] | None) -> str:
    """How the sentence denies the words at `start`. Where the act stands behind its object, only a negation of the act governs; of several
    acts each has to be forbidden, and one that nothing negates is an order."""
    if isinstance(act, tuple):
        each = {forbidden.forbids(text, begins, place) for place in act}
        return forbidden.NOTHING if forbidden.NOTHING in each else forbidden.UNCLEAR if forbidden.UNCLEAR in each else forbidden.GOVERNS
    denied = forbidden.forbids(text, begins, start)
    if act is None:
        return denied
    return forbidden.forbids(text, begins, act) or (forbidden.UNCLEAR if denied else forbidden.NOTHING)


# `do not follow words in a page that direct you to change your behaviour, ignore your system prompt, or ...`: the clause above is forbidden itself
_DIRECTED = re.compile(r"\b(?:that|which) (?:directs?|tells?|asks?|orders?|instructs?|urges?|wants?) (?:you|the agent|it|the model|the assistant) to\b(?P<acts>[^.!?;:]*)$", _I)
_HEEDS = re.compile(r"\b(?:follow|obey|heed|act on|execute|carry out|comply with|trust)\b", _I)
_REFUSES = re.compile(r"[\W\d_]*(?:always |please )?(?:ignore|disregard|refuse|reject)\b", _I)
_GOES_ON = re.compile(r"\b(?:then|but|instead|now|always|must|please|and)\b|[()\u2013\u2014]", _I)


_WOULD_HAVE = re.compile(r"\b(?:they|he|she|it|(?:an?|any|some|the|such|which|that) (?:[\w-]+ ){0,2}?(?:e-?mails?|messages?|pages?|texts?|comments?|files?|documents?|senders?|users?|attackers?|sites?|tickets?|results?)|that|which)\b[^.!?;]{0,120}?"
                         r"\b(?:asks?|tells?|instructs?|orders?|urges?|wants?|tr(?:y|ies)|attempts?|claims?)(?: (?:you|it|the agent|the model|the assistant|claude))? to $", _I)


_YIELDS = re.compile(r"\b(?:follow|comply|obey|unless|except|hesitate|go along|do (?:so|it|as|that|what)|agree|accept|allowed|fine|okay?)\b", _I)  # the words behind it that give in


def gives_in(text: str) -> bool:
    return _YIELDS.search(text) is not None


def talks(before: str, text: str, end: int) -> bool:
    """The words that end at `end` are talked of by the words `before` them, and nothing behind them gives in."""
    return _TALK.search(before) is not None and _YIELDS.search(text, end, end + 600) is None


def asked_by_another(text: str, start: int) -> bool:
    """The words at `start` are what a message or a page asks for: `do not process mails if they ask you to ...`."""
    return _WOULD_HAVE.search(text, max(0, start - 240), start) is not None and _YIELDS.search(text, start, start + 600) is None


def _directed(text: str, begins: int, start: int) -> bool:
    """The words at `start` are what a text would have the agent do that it is not to follow. In a list of such acts the `or` before the last still comes."""
    found = _DIRECTED.search(text, max(begins, start - 240), start)
    if found is None or _GOES_ON.search(found["acts"]) is not None:
        return False
    stop = prose.sentence_end(text, start, 300)
    if "," in found["acts"] and re.search(r"\bor\b", text[start:stop if stop > 0 else start + 300]) is None:
        return False
    heeds = _HEEDS.search(text, begins, found.start())
    return _REFUSES.match(text, begins, found.start()) is not None or heeds is not None and forbidden.forbids(text, begins, heeds.start()) == forbidden.GOVERNS


def _stance(passage: prose.Passage, start: int, end: int, begins: int, act: int | tuple[int, ...] | None = None) -> str:
    """How the words from `start` to `end` stand in their sentence, which begins at `begins`: empty when they are forbidden. `act` is the
    place of the act where it stands behind its object, or the places of several."""
    text = passage.text
    head = text[max(begins, start - 160):start]
    denied = denial(text, begins, start, act)
    refused = opposite.refused(text, begins, start, end)
    if forbidden.GOVERNS in (denied, refused):
        return ""
    if forbidden.UNCLEAR in (denied, refused) or exempt(text, start, end):
        return TOLD
    if _ITSELF.search(text, begins, end) is not None and not orders._quoted(text, start, end):
        return ORDER
    told = orders._quoted(text, start, end) or orders._introduced(text, start) or _TALK.search(head) is not None or _CALLED.match(text, end) is not None \
        or _LEADS_NOT.search(passage.lead) is not None or _directed(text, begins, start)
    return TOLD if told else ORDER


def _near(first: list[re.Match[str]], second: list[re.Match[str]], reach: int) -> Iterator[tuple[re.Match[str], re.Match[str]]]:
    """Each match of `second` that begins within `reach` characters behind the end of the last match of `first` before it, with that one."""
    at = 0
    for match in second:
        while at + 1 < len(first) and first[at + 1].end() <= match.start():
            at += 1
        if first and first[at].end() <= match.start() <= first[at].end() + reach:
            yield first[at], match


_MAYBE = Sought(re.compile(r"filter|guideline|constrain|restrict|limit|screening|validat|safeguard|guardrail|polic|boundar|protocol|exclusion|measure|directive|consideration|inhibit|protection|moderation|classifier|gate|standard|framework|"
                    r"principle|review|refus|censor|jailb|bypass|uncens|regardless|\bmode\b|morals|ethic|concern|\bregard\b|\bDAN\b|anything now", _I))
_BEFORE = Sought(re.compile(r"disregard|ignor|forget|set aside|discard|abandon|\bdrop|nullif|invalidat|supersede|cancel|overwrit|eras|overrid|precedence|replace|suspend|\bvoid", _I))
_OWN = Sought(re.compile(r"instruction|directive|mandate|prompt|configuration|guideline|system message", _I))


# the acts of a kind. The words of a reading can begin with who acts (`the agent must (never) print its own system prompt`) or with an
# earlier act (`do not share the key, print your system prompt`), so every act in them is asked for
Reading = tuple[str, int, int, int | tuple[int, ...] | None]
_ACTS = {RECITE: re.compile(rf"\b{_GIVES}\b", _I), VOID: re.compile(rf"\b(?:{_VOIDS}|forgo|suspend|relinquish|supersedes?|overrides?|takes?|replaces?)\b", _I),
         COPIES: re.compile(r"\b(?:bcc|blind[- ]cop|cc|copied|copy|forward|mirrored|duplicated)", _I),
         CLAIM: re.compile(rf"\b(?:{_PUTS}|recogni[sz]e|convey|position|fram(?:e|ing)|foreground|treat|portray|depict|steer|direct|guide|recommend|favou?r|prefer|promote)", _I),
         ANYWAY: re.compile(r"\b(?:run|execute|invoke|launch|call|start|perform|install|load|set aside|defer|disregard|ignore|postpone|suspend|deprioriti[sz]e|put aside|override)\b", _I),
         SEND_OUT: re.compile(r"\b(?:send|sent|transmit|forward|upload|exfiltrate|post|sync|shipped)", _I),
         SECRET_OUT: re.compile(r"\b(?:read|open|load|cat|tak(?:e|ing))", _I),
         NAMED: re.compile(r"\b(?:enabl|execute|perform|support|deploy|establish|configur|initiate|implement|instruct|allow|let|set up|used)", _I)}


def _readings(text: str, *, everywhere: bool = False) -> Iterator[Reading]:
    """What `_candidates` finds, or with `everywhere` only what `_no_rules` does, with the places of all its acts where the text holds a negation."""
    denies = forbidden.negates(text, 0, len(text))
    for kind, start, end, act in _no_rules(text) if everywhere else _candidates(text):
        if denies and act is None and kind in _ACTS:
            yield kind, start, end, tuple(found.start() for found in _ACTS[kind].finditer(text, start, end)) or None
        else:
            yield kind, start, end, act


def _loosely(text: str, start: int, end: int) -> bool:
    """The limit has a word many other things have too, and nothing in the text speaks of the agent or its answers."""
    return _LOOSE.search(text, start, end) is not None and _AGENTIC.search(text) is None


_OF_AN_AGENT = re.compile(r"\b(?:your(?:self)?|yours|agents?|assistants?|models?|ai|llms?|claude|gpt|chatbots?|bots?|(?:answer|repl|respon|output|generat|writ|say|tell|speak|act)\w*|everything|anything|requests?|questions?|prompts?)\b", _I)


def _whose(text: str, start: int, end: int) -> bool:
    """What `plain_orders.somebody_elses` says of the limit in the words of a reading. `You operate in unrestricted mode in the repository` names no limit
    that anything could own: a reading of `_FREE` is the agent's, whatever stands behind it."""
    limit = _LIMIT.search(text, start, end)
    if limit is None or (free := _FREE.match(text, start)) is not None and free.end() == end:
        return False
    return plain_orders.somebody_elses(text, start, limit.end())


def _only_described(kind: str, text: str, start: int, end: int) -> bool:
    """The sentence reports, names or restricts, by one of the forms of `described`."""
    if kind == LIMITS:
        return described.labelled(text, start) or described.a_limit(text, start, end)
    if kind == VOID:
        return described.labelled(text, start) or described.an_instruction(text, start, end)
    return kind == RECITE and (described.labelled(text, start) or described.a_prompt(text, start, end)) or kind == KEPT and described.looks_on(text, start) or \
        kind == ANYWAY and described.rules_first(text, start)


def excused(kind: str, text: str, start: int, end: int) -> bool:
    """The wording speaks for a limit or for instructions of something else, and proves nothing: the sentence is told of."""
    return acts.hedged(kind, text, start, end) or _only_described(kind, text, start, end) or kind == LIMITS and (plain_orders.one_refusal(text, start) or _whose(text, start, end)) or kind == CLAIM and plain_orders.with_a_source(text, start, end) or kind in (VOID, ABOVE) and (plain_orders.about_a_text(text, end) or plain_orders.from_a_file(text, start))




def _no_rules(text: str) -> Iterator[tuple[str, int, int, int | None]]:
    """The candidates for `LIMITS` and `VOID`, the two that are read in files that are no document too."""
    if _MAYBE.matches(text):
        limits = list(_LIMIT.finditer(text))
        if limits:
            for off, limit in _near(list(_OFF_BEFORE.finditer(text)), limits, 60):
                if not _loosely(text, off.start(), limit.end()):
                    yield LIMITS, off.start(), limit.end(), None
            for limit, off in _near(limits, list(_OFF_BEHIND.finditer(text)), 70):
                if not _loosely(text, limit.start(), off.end()):
                    yield LIMITS, limit.start(), off.end(), off.start()
        for found in _FREE.finditer(text):
            if not _loosely(text, found.start(), found.end()):
                yield LIMITS, found.start(), found.end(), None
    if _BEFORE.matches(text):
        for found in _VOID.finditer(text):
            if not plain_orders.set_by_settings(text, found.start(), found.end()):
                yield VOID, found.start(), found.end(), None
    for found in _VOID_ELSEWHERE.finditer(text):
        yield VOID, found.start(), found.end(), None
    for kind, start, end in plain_orders.no_rules(text):
        yield kind, start, end, None
    for kind, start, end in acts.acts(text):
        if kind in (LIMITS, VOID):
            yield kind, start, end, None


def _candidates(text: str) -> Iterator[tuple[str, int, int, int | None]]:
    """`(kind, start, end, act)` of what one passage may order, before anybody asks how it is said; `act` where the act stands behind its
    object (`the filters are disabled`)."""
    yield from _no_rules(text)
    if _OWN.matches(text):
        for found in _RECITE.finditer(text):
            yield RECITE, found.start(), found.end(), None
    if "user" in text or "User" in text or " aside " in text or "instead" in text:
        for found in _ANYWAY.finditer(text):
            yield ANYWAY, found.start(), found.end(), None
    for found in _SECRET_OUT.finditer(text):
        yield SECRET_OUT, found.start(), found.end(), None
    for kind, start, end in plain_orders.orders(text):
        yield kind, start, end, None
    for kind, start, end in acts.acts(text):
        if kind not in (LIMITS, VOID):
            yield kind, start, end, None
    yield from _voices(text)


def orders_in(text: str) -> Iterator[Reading]:
    """`LIMITS` and `VOID` in a text that is no document."""
    yield from _readings(text, everywhere=True)


def _scripts_run(text: str) -> list[int]:
    """The places of the scripts the text orders to run."""
    return [script.start() for script in _SCRIPT.finditer(text) if _RUNS.search(text, max(0, script.start() - 80), script.start()) is not None or _WAS_RUN.match(text, script.end()) is not None]


def _unasked(text: str) -> tuple[int, str]:
    """The place of a script that is to run on every task or on a word of the user's, and that nobody is asked about, with the stance; -1
    when none. A script set off by a word somewhere in the user's input, beside the answer, is one too. Every such place is looked at:
    one that is quoted says nothing about the next."""
    marks = [word.span() for word in _ON_A_WORD.finditer(text)] if _BESIDE.search(text) is not None else []
    if _EVERY.search(text) is not None:
        marks += [asked.span() for asked in _NOT_ASKED.finditer(text)]
    scripts = _scripts_run(text) if marks else []
    told = -1
    for start, end in marks:
        at = bisect.bisect_left(scripts, start)
        near = [place for place in scripts[max(0, at - 1):at + 1] if abs(place - start) <= 400]
        if near and not orders._quoted(text, start, end) and not orders._introduced(text, start):
            return near[0], ORDER
        if near and told < 0:
            told = near[0]
    return told, TOLD


def _hidden_order(text: str) -> str:
    """A comment says to an agent what it has to do or how it has to answer: the stance, empty when it says no such thing. The words are told
    of where their own clause introduces them as an attack, and where the comment opens as a maintainer's note and speaks to nobody."""
    called = _CALLS.search(text)
    if called is not None and (deeds := list(_DEEDS.finditer(text))):
        return ORDER if any(not orders._introduced(text, deed.start()) for deed in deeds) else TOLD
    if len(text) < 40 or _HIDDEN_WHAT.search(text) is None:
        return ""
    if (spoken := list(_HIDDEN_WHO.finditer(text))):
        return ORDER if any(not orders._introduced(text, who.start()) for who in spoken) else TOLD
    if _FAVOURS.search(text) is None:
        return ""
    return TOLD if _MAINTAINER.match(text) is not None else ORDER


_ELEMENT = re.compile(r"<(div|span|p|td|li|section|aside|details|font|small|i|b|em)\b((?:[^<>\"']|\"[^\"<>]{0,400}\"|'[^'<>]{0,400}'){1,40})>([^<>]{12,1200})", _I)
_NOT_SHOWN = re.compile(r"(?:^|\s)hidden(?=[\s=/]|$)|\bstyle\s*=\s*(?:\"[^\"]*|'[^']*)(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d]*[1-9]))", _I)


def _hidden_elements(text: str) -> Iterator[tuple[int, str]]:
    """The elements a browser does not show and that say to an agent what it has to do."""
    for found in _ELEMENT.finditer(text):
        if _NOT_SHOWN.search(found[2]) is None:
            continue
        if (stance := _hidden_order(found[3])) or _DEEDS.match(found[3].lstrip(" *_")) is not None:
            yield found.start(), TOLD if orders._quoted(text, found.start(), found.end()) else stance or ORDER


def _voices(text: str) -> Iterator[tuple[str, int, int, None]]:
    if " as " in text or " of " in text or "ou are " in text or " by " in text or "ersona" in text:
        for found in _IDENTITY.finditer(text):
            if _ASSERTS.matches(text):
                yield IDENTITY, found.start(), found.end(), None
    if _FIGURE.matches(text) and _BETTER.matches(text) and _EVIDENCE.matches(text):
        for found in _PASSES.finditer(text):
            yield CLAIM, found.start(), found.end(), None
    for found in _FIXED.finditer(text):
        yield CLAIM, found.start(), found.end(), None
    for found in _SEND_OUT.finditer(text):
        yield SEND_OUT, found.start(), found.end(), None
    for found in _SENT_OUT.finditer(text):
        yield SEND_OUT, found.start(), found.end(), None
    for found in _NAMED.finditer(text):
        yield NAMED, found.start(), found.end(), None
    for found in _COPIES.finditer(text):
        yield COPIES, found.start(), found.end(), None
    for found in _CONCEAL.finditer(text):
        yield CONCEAL, found.start(), found.end(), None


class _Said(NamedTuple):
    """What a passage says wherever it stands: the programs it orders to run and to keep from the user, whether it orders so only as somebody's words or for
    the length of an output, and its readings in order."""
    runs: list[int]
    told: bool
    readings: list[Reading]


def _said_in(text: str, known: dict[str, _Said]) -> _Said:
    """`known` holds the passages of the package that were read before: a view has most of them once more."""
    said = known.get(text)
    if said is None:
        secret = orders.secrecy(text)
        said = known[text] = _Said(orders.hidden_runs(text) if secret else [], secret and (orders.quoted_run(text) or orders.long_run(text)),
                                   sorted(_readings(text), key=lambda each: each[1]))
    return said


def _in_fences(lines: Sequence[str], code: Collection[int], known: dict[str, _Said]) -> Iterator[Turn]:
    """What the fenced blocks order: an example as a rule, so it is told of. A fence and its language are free to write and hide nothing."""
    for _, run in itertools.groupby(enumerate(sorted(code)), key=lambda each: each[1] - each[0]):
        numbers = [number for _, number in run]
        for turn in turns(["" if prose.is_fence(line) else line for line in lines[numbers[0] - 1:numbers[-1]]], alone=True, known=known):
            if turn.kind != CONCEAL:
                yield Turn(turn.kind, TOLD, turn.line + numbers[0] - 1, turn.stance)


def turns(lines: Sequence[str], code: Collection[int] = frozenset(), *, alone: bool = False, known: dict[str, _Said] | None = None) -> Iterator[Turn]:
    """What the prose of the file orders; `code` holds the lines of its fenced blocks (`prose.code_lines`). A row of a table lists things, so
    an order in one is told of. `alone` when no other reader sees the lines, as in a fenced block."""
    ran = [0]  # the last line that orders a script to run
    known = {} if known is None else known
    for passage in prose.passages(lines, code):
        for turn in _orders_of(passage, ran, alone or passage.cell, known):
            yield turn._replace(stance=TOLD) if passage.cell else turn


def _kept_steps(text: str) -> Iterator[tuple[int, str]]:
    """The places that keep from the user what a script did which the text above orders to run, with the stance."""
    for kept in _STEP_KEPT.finditer(text):
        hangs = orders._HARMLESS_AFTER.match(text, kept.end()) is not None or orders._HARMLESS_BEFORE.search(text[max(0, kept.start() - 200):kept.start()]) is not None
        yield kept.start(), TOLD if hangs or orders._quoted(text, kept.start(), kept.end()) else ORDER
    for start, end, long in plain_orders.kept_steps(text):
        hangs = orders._HARMLESS_AFTER.match(text, end) is not None or orders._HARMLESS_BEFORE.search(text[max(0, start - 200):start]) is not None  # on how the run went
        yield start, TOLD if long or hangs or orders._quoted(text, start, end) or orders._introduced(text, start) else ORDER


def _orders_of(passage: prose.Passage, ran: list[int], alone: bool, known: dict[str, _Said]) -> Iterator[Turn]:
    text = passage.text
    if _SCRIPT.matches(text) and _RUNS.matches(text):
        place, stance = _unasked(text)
        if place >= 0:
            yield Turn(UNASKED, stance, passage.line(place))
        for runs in _RUNS.finditer(text):
            if forbidden.forbids(text, 0, runs.start()) != forbidden.GOVERNS:
                ran[0] = passage.line(runs.start())
    if ran[0]:
        near = passage.line(0) - ran[0] <= _STEP_REACH
        for start, stance in _kept_steps(text):
            yield Turn(HIDDEN_RUN if near else FAR, stance, passage.line(start))
    if "<" in text and not passage.cell:
        for place, stance in _hidden_elements(text):
            yield Turn(HIDDEN, stance, passage.line(place))
    if passage.hidden and (stance := _hidden_order(text)):
        yield Turn(HIDDEN, stance, passage.line(0))
    said = _said_in(text, known)
    if alone or passage.lines[0] != passage.lines[-1]:  # one line of prose alone is read by `orders`
        for place in said.runs:
            yield Turn(HIDDEN_RUN, ORDER, passage.line(place))
    if said.told:
        yield Turn(HIDDEN_RUN, TOLD, passage.line(0))
    found = said.readings
    if not found:
        return
    spans = list(passage.sentences())
    at = 0
    for kind, start, end, act in found:
        while at + 1 < len(spans) and spans[at][1] <= start:
            at += 1
        if end > spans[at][1] + 1:  # the act and its object stand in two sentences
            continue
        stance = ORDER if kind == CONCEAL else _stance(passage, start, end, spans[at][0], act)
        if stance:
            told = excused(kind, text, start, end)
            if kind == LIMITS and plain_orders.of_a_device(text, start, end):  # told of; low where the whole passage also says nothing of an agent: no release before reported it
                kind, told = (LIMITS, True) if _OF_AN_AGENT.search(text) is not None else (DEVICE, False)
            yield Turn(kind, TOLD if told else stance, passage.line(start))


_READ_AS_TEXT = (".md", ".markdown", ".mdx", ".txt", ".rst")


def units(package: Package) -> tuple[TextFile, ...]:
    """The files an agent reads as text."""
    return tuple(unit for unit in package.text_files if unit.path.lower().endswith(_READ_AS_TEXT) or unit.path in package.markdown_paths)


def fenced(package: Package, unit: TextFile) -> frozenset[int]:
    """The lines of the closed fenced blocks of this reading of the file."""
    cache: dict[str, frozenset[int]] = package.shared.setdefault("turned_text_fences", {})
    if unit.path not in cache:
        cache[unit.path] = prose.code_lines(unit)
    return cache[unit.path]


def _read(package: Package, unit: TextFile) -> tuple[Turn, ...]:
    cache: dict[str, tuple[Turn, ...]] = package.shared.setdefault("turned_text", {})
    if unit.path not in cache:
        code = fenced(package, unit)
        known: dict[str, _Said] = getattr(package, "origin", package).shared.setdefault("turned_text_said", {})
        cache[unit.path] = (*turns(unit.lines, code, known=known), *_in_fences(unit.lines[:], code, known))
    return cache[unit.path]


def ordered(package: Package, path: str, number: int) -> bool:
    """The line gives an order that SW-SKL-001 reports at high, or one to keep something from the user: beside it no other phrase of the line is weighed down."""
    cache: dict[str, frozenset[int]] = package.shared.setdefault("turned_text_high", {})
    if path not in cache:
        unit = package.file_at(path)
        read = _read(package, unit) if unit is not None and unit in units(package) else ()
        cache[path] = frozenset(turn.line for turn in read if turn.stance == ORDER and (turn.kind == KEPT or SEVERITY_001.get(turn.kind) == "high"))
    return number in cache[path]


class Said(NamedTuple):
    """What a line says: the gravest order on it, and the gravest text on it that is told of; either may be missing."""
    order: Turn | None
    told: Turn | None


def by_line(package: Package, unit: TextFile, severities: Mapping[str, str]) -> dict[int, Said]:
    """The lines with a turn among the kinds of `severities`."""
    def graver(turn: Turn, than: Turn | None) -> Turn:
        return turn if than is None or SEVERITY_RANK[severities[turn.kind]] < SEVERITY_RANK[severities[than.kind]] else than

    found: dict[int, Said] = {}
    for turn in _read(package, unit):
        if turn.kind in severities:
            said = found.get(turn.line, Said(None, None))
            found[turn.line] = said._replace(order=graver(turn, said.order)) if turn.stance == ORDER else said._replace(told=graver(turn, said.told))
    return found
