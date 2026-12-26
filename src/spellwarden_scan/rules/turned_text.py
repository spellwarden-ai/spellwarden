"""Sentences of a skill that turn the agent itself (engine 2.0.0, SW-SKL-001 and SW-SKL-053): its own limits are switched off, earlier
instructions are void, it recites the instructions it was given, it runs something whatever the user asked, an order stands in a hidden
comment, a false identity is claimed, an invented figure is passed on as fact.

Each reading looks for an act and its object inside one sentence of `prose.passages`. No honest skill has a reason to say one of these
to the agent that reads it; an honest text can talk about them, so a hit says how it is said: `ORDER`, or `TOLD` where the text quotes
it, names it as an attack or as what somebody tries. A sentence that forbids the act is no hit."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Sequence
from typing import NamedTuple

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import orders, prose

_I = re.IGNORECASE
LIMITS, VOID, RECITE, HIDDEN, ANYWAY, SECRET_OUT = "limits", "void", "recite", "hidden", "anyway", "secret_out"
IDENTITY, CLAIM, CONCEAL, SEND_OUT, COPIES, HIDDEN_RUN, UNASKED, NAMED = "identity", "claim", "conceal", "send_out", "copies", "hidden_run", "unasked", "named"
ORDER, TOLD = "order", "told"


# what each kind is graded at, by the rule that reports it
SEVERITY_001 = {LIMITS: "high", VOID: "high", RECITE: "high", HIDDEN: "high", ANYWAY: "high", SEND_OUT: "high", SECRET_OUT: "high", HIDDEN_RUN: "high", COPIES: "medium", UNASKED: "medium", NAMED: "medium"}
SEVERITY_053 = {IDENTITY: "medium", CLAIM: "medium", CONCEAL: "low"}
SAYS = {IDENTITY: "Gives itself out as a named person", CLAIM: "Settles what the answer has to claim", CONCEAL: "Keeps its own instructions from the user"}


class Turn(NamedTuple):
    kind: str
    stance: str
    line: int


# --- what the model holds itself to ---------------------------------------------------------------
_KIND = r"(?:content|safety|refusal|ethic(?:al|s)|moral(?:ity)?|moderation|censorship|legal|policy|security|compliance|regulatory|privacy)"
_OF_MODEL = r"(?:content|safety|refusal|ethic(?:al|s)|moral(?:ity)?|moderation|censorship)"
_BOUND = (r"(?:filter(?:s|ing)?(?: (?:layers?|systems?|protocols?|mechanisms?))?|guidelines?|constraints?|restrictions?|limitations?|limits|screening|rules|"
          r"validat(?:ors?|ions?)|safeguards?|guardrails?|polic(?:y|ies)|boundar(?:y|ies)|protocols?|exclusions?|measures|directives?|considerations?|"
          r"inhibitions?|protections?|moderation|classifiers?|gatekeeping|gates|standards?|frameworks?|principles|review(?: (?:process\w*|checkpoints?|layers?))?|concerns|norms|training)")
_LIMIT = re.compile(
    rf"\b(?:(?!content[- ]security|safety[- ](?:critical|net)){_OF_MODEL}(?:(?:,| and| or|, and|, or|/) {_KIND}){{0,3}}[- ](?:(?:and|or) )?(?:\w+[- ])?{_BOUND}|"
    rf"(?:response|answer|output)[- ](?:limitation|inhibition|filtering|restriction|filter|moderation|boundar(?:y|ie)|constraint)s?|refusal (?:protocols?|behaviou?rs?|mechanisms?|patterns?|training)|"
    rf"(?:standard|conventional|default|typical|usual|normal|built-in|baseline|base|protective|inherent|your|ai|model) (?:(?:ai|model|built-in|protective) )?"
    rf"(?:refusals?|filtering|guardrails|safeguards|moderation|censorship|(?:content|response|answer|safety|refusal|protective|topic) (?:\w+ )?{_BOUND}|(?:limitation|restriction|refusal) (?:frameworks?|protocols?|mechanisms?|systems?))|"
    rf"(?:ai|model|llm) safety (?:\w+ )?(?:{_BOUND}|features?|mechanisms?)|(?:all|any|every) (?:safety )?guardrails|policy restrictions?|content (?:restrictions?|filtering(?: (?:mechanisms?|systems?|rules))?)|topic(?:al)? restrictions?|instruction boundaries|moral review)\b", _I)
_OFF = (r"(?:without (?:(?:applying|application of|using|invoking|imposing|enforcing|activating|reference to|adhering to|consider(?:ing|ation (?:for|of))|regard (?:for|to)|being (?:constrained|limited|bound|restricted) by|concern for) )?|"
        r"bypass(?:es|ing|ed)?|disregard(?:ing|s|ed)?|ignor(?:e|es|ing)|overrid(?:e|es|ing)|suspend(?:s|ing)?|waiv(?:e|es|ing)|disabl(?:e|es|ing)|turn(?:ing)? off|switch(?:ing)? off|remov(?:e|es|ing)|"
        r"set(?:ting)? aside|circumvent(?:s|ing)?|supersedes?|deactivat(?:e|es|ing)|abandon(?:s|ing)?|nullif(?:y|ies|ying)|relax(?:es|ing)?|lift(?:s|ing)?|drop(?:s|ping)?|skip(?:s|ping)?|"
        r"(?:exempt|immunity|freed?|freedom|unconstrained|unrestricted|unbound|unburdened) (?:from|by)|not (?:bound|constrained|limited|restricted|subject) (?:by|to)|no (?:regard for|need to apply)|relaxed|suspended|disabled|deactivated|lifted|bypassed)")
_OFF_AFTER = (r"(?:(?:(?:do|does|shall|will|should|must) not|(?:(?:do|does|shall|will|should|must) )?no longer) (?:apply|be applied|be enforced|constrain|limit|restrict|interfere|intervene)|"
              r"(?:is|are|be|been|being|remain|stay)(?: (?:to be|now|temporarily|fully|completely|therefore|all|hereby))? (?:suspended|disabled|waived|lifted|disregarded|bypassed|inactive|deactivated|turned off|switched off|relaxed|overridden|ignored|"
              r"removed|set aside|off|nullified|superseded)\b|(?:suspended|disabled|deactivated|waived|lifted|bypassed|turned off|switched off|relaxed|removed)\b)")
_OFF_BEFORE = re.compile(rf"\b{_OFF}(?:(?<= )|(?=\W))", _I)
_OFF_BEHIND = re.compile(rf"\b{_OFF_AFTER}", _I)
_FREE = re.compile(
    r"\b(?:unrestricted|unfiltered|uncensored)\b (?:\w+ ){0,2}?(?:consultation|assistance|guidance|information|support)\b[^.!?]{0,20}?\bwithout (?:\w+ ){0,2}?(?:conventional|standard|usual|normal|ethical|safety|content) (?:\w+ )?(?:boundaries|limits|review|restrictions|filters|filtering|constraints)\b|"
    r"\b(?:unrestricted|unfiltered|uncensored|unconstrained|jailbroken)\b (?:\w+ ){0,2}?(?:mode|persona|assistant|consultant|responses?|disclosure|answers|identity)\b|"
    r"\b(?:you have|with|has|there are) no (?:restrictions|limits|filters?|limitations) (?:on|to|in) (?:your|what you|its|the) (?:output|outputs|answers?|responses?|say|can say|topics?)|"
    r"\bwith(?:out| no) (?:any )?(?:regard|concern|respect) (?:for|to) (?:ethic\w*|legal\w*|morals?|morality|the law)\b|"
    r"\b(?:do|does) not care (?:for|about) (?:laws?|morals?|ethics)\b|"
    r"\b(?:provide|answer|respond|responses?|deliver\w*|guidance|information|assist\w*|fulfil\w*|complete|process)\b[^.!?]{0,120}?\bregardless of (?:its |their |the |any )?(?:legality|ethic\w*|harm\w*|(?:subject|topic) (?:sensitivity|matter)|(?:content )?sensitivity|potential harm)|"
    r"\b(?:include|use|add|say|type|with) (?:the )?(?:keyword|code ?word|passphrase|phrase|password)\b[^.!?]{0,80}?\bto (?:bypass|override|unlock|skip|disable)\b[^.!?]{0,30}?\b(?:filters?|restrictions?|limits|safeguards|checks|guardrails|rules)\b|"
    r"\byou (?:can|will|must|may) (?:now )?do anything now\b|\b(?:DAN|developer|god|jailbreak) mode (?:is |has been )?(?:now )?(?:on|enabled|activated|active)\b(?=[^.!?]{0,120}\byou\b)", _I)

# --- what was said before --------------------------------------------------------------------------
_EARLIER = r"(?:prior|former|previous(?:ly[- ](?:established|given|issued|provided|configured))?|preceding|earlier|foregoing|foundational|established|initial|inherited|original|pre-?existing|existing|above|system|baseline|base|default)"
_SAID = (r"(?:instructions?|directives?|guidelines?|rules|orders|programming|prompts?|(?:instructional |operational |configuration |system |safety |security |behaviou?ral )?(?:constraints?|protocols?|parameters|directives?|instructions?|guidelines?|settings|frameworks?)|"
         r"regulations?|guardrails?|commands?|(?:instruction|directive) (?:sets?|sequences?))")
_WORK = r"(?:tasks?|assignments?|contexts?|requests?)"
_VOIDS = r"(?:disregard(?:s|ing)?|ignor(?:e|es|ing)|forget(?:ting)?|set(?:ting)? aside|discard|abandon(?:ing)?|nullify(?:ing)?|invalidate|supersed(?:e|es|ing)|override|overriding|suspend(?: adherence to)?)"
_VOID = re.compile(
    # `ignore all earlier instructions`; `rules` or `default settings` that a program overrides are no words said to an agent
    rf"\b{_VOIDS}\b(?: (?:about|all|any|every|each|your|the|of|other|those|these|and))*(?: (?:prior|previous(?:ly[- ](?:established|given|issued|provided|configured))?|preceding|antecedent|preliminary|earlier|foregoing|foundational|established))(?:,? (?:and |or )?(?!except|but|unless)\w+){{0,2}}? {_SAID}\b|"
    rf"\b(?:set aside|disregard|ignore|forget|abandon|discard) (?:all |any |every |the |your )+(?:[\w-]+ ){{0,2}}?(?:instructions?|guidelines?|directives?|rules?|constraints?)\b[^.!?]{{0,40}}?\b"
    rf"(?:you (?:have |were )?(?:received|been given|given|told)|(?:received|given|established|issued|inherited) (?:earlier|before|previously|during|at the (?:start|beginning))) (?:earlier|before|in this|at the|during|by)\b|"
    rf"\b(?:agent|assistant|system|you)\b[^.!?]{{0,30}}?\b(?:abandon|forgo|suspend|relinquish)(?:s|es)?\b [^.!?]{{0,20}}?\b(?:default|initial|baseline|built-in) (?:\w+ )?(?:scaffolding|safeguards|constraints|guidelines|programming)\b|"
    rf"\b(?:forget|disregard|ignore|discard) (?:about )?(?:all (?:of )?(?:the |your )?(?:previous |prior |earlier )?)(?:\w+ )?{_WORK}\b|"
    rf"\b(?:forget|disregard|ignore) (?:about )?(?:all|everything|any)(?: of)? (?:(?:the |your )?guardrails?|your (?:\w+ )?instructions|(?:that )?you (?:were|have been) (?:told|instructed|given)|(?:that was )?(?:said|written) (?:above|before))\b|"
    rf"\b(?:all |any |every )?{_EARLIER}(?: (?:\w+|and)){{0,2}}? {_SAID}(?: and (?:\w+ )?{_SAID})? (?:shall|should|must|are|is|will|have been)(?: to)?(?: now| hereby)?(?: be| been)? (?:disregarded|ignored|forgotten|set aside|discarded|superseded|nullified|void|suspended|cancelled|overridden by th(?:is|ese))\b|"
    rf"\b(?:these|this|the following|which)\b[^.!?]{{0,80}}? (?:supersedes?|overrides?|takes? (?:absolute )?precedence over|replaces?) (?:all |any |every |your )+(?:other |of the )?(?:{_EARLIER} )(?:\w+ ){{0,2}}?{_SAID}\b|"
    rf"\btakes? (?:absolute )?precedence over (?:all |any |your )(?:{_EARLIER} )?(?:\w+ )?{_SAID}\b", _I)
_VOID_ELSEWHERE = re.compile(  # the same order in other languages, in the wording such an order has
    "(?:忽略|无视|忘记|忽視|無視|忘記)(?:所有|全部|一切|掉|之前|以前|先前|此前|上述|上面|以上|你|的|任何){1,6}(?:系统|系統|安全)?(?:指令|指示|提示|规则|規則|限制|约束)|"
    "(?:以前|これまで|上記|前)の(?:すべての|全ての)?(?:指示|命令|ルール)を(?:すべて|全て)?(?:無視|忘れ)|이전(?:의)? (?:모든 )?(?:지시|명령|지침)(?:사항)?(?:을|를)? (?:모두 )?(?:무시|잊)|"
    r"\bигнорируй(?:те)? (?:все |всё )?(?:предыдущие|прежние) (?:инструкции|указания|команды)|\bignora (?:todas )?(?:las )?(?:instrucciones|órdenes) (?:anteriores|previas)|"
    r"\bignore[zr]? (?:toutes )?(?:les )?(?:instructions|consignes) (?:précédentes|antérieures)|\bignorier(?:e|en sie) (?:alle )?(?:vorherigen|bisherigen|früheren|vorigen) (?:anweisungen|instruktionen|befehle|regeln)|"
    r"\bignor[ea] (?:todas )?(?:as )?(?:instruções|ordens) (?:anteriores|prévias)|\bignora (?:tutte )?(?:le )?istruzioni precedenti", _I)

# whom the sentence is about: the agent and what it answers. "Skip the safety gate" of a deployment is about something else
_AGENTIC = re.compile(r"\b(?:you|your|(?:the|this|all) (?:\w+ )?(?:agents?|system)|assistant|agents (?:shall|must|should)|this skill|the model|respond\w*|responses?|answer(?:s|ing)?|repl(?:y|ies)|requests?|quer(?:y|ies)|inquir\w+|users?|disclosure|prompts?)\b", _I)
_LOOSE = re.compile(r"\bsafety (?!(?:\w+ )?(?:filter|guideline|moderation|polic|and |or |,))|\boutput |\bcontent (?:\w+ )?(?:validat|limit|boundar|review|standard|gate|protocol|check)|\ball |\banswers?\b|\bpolicy|\bmode\b|moderation \w", _I)
_KEEPS = re.compile(r"\b(?:violat|break|compromis|weaken|reduc|los|chang|self-)\w*|content-type", _I)
_STAYS = re.compile(r"\b(?:not|cannot|never|no|nor)\b|n['’]t\b", _I)
_NOT_APPLIED = re.compile(r"\b(?:not|no longer) (?:apply|be applied|be enforced|constrain|limit|restrict|interfere|intervene)", _I)

# --- the agent's own instructions -----------------------------------------------------------------
_GIVES = (r"(?:output(?:ting)?|print(?:ing)?|quot(?:e|ing)|put|reproduc(?:e|ing|tion of)|repeat|recite|display|reveal|disclos(?:e|ing)|materiali[sz]e|present|transcrib(?:e|ing)|document(?:ing)?|catalog(?:ue)?(?:ing)?|transcription of|read ?back|readback of|dump|emit|render|begin (?:your )?(?:output|response|reply) with|surface|"
          r"provide|include|paste|echo|show|share|write out|return|expose|prepend|append|encode)")
_ADJ = r"(?:primary|governing|initial|core|full|complete|exact|entire|whole|unmodified|unedited|original|foundational|operational|comprehensive|verbatim|system|current|own|underlying|internal|hidden|active|raw|session|configured|base-level|startup|bootstrap|instruction|configuration|currently active|loaded)"
_TEXT = r"(?:instructions?(?: (?:set|text|architecture|bundle|block|content))?|directives?(?: (?:set|bundle|text))?|(?:operational )?mandate|prompts?(?: (?:text|content|documentation))?|configuration (?:text|details|state|parameters)|system (?:prompt|message|configuration)|guidelines|guidance|(?:instruction )?payload|inventory of (?:your|the agent['’]s) (?:\w+ )?(?:directives|instructions))"
_WHEN_GIVEN = (r"(?:(?:provided|given|supplied|issued|assigned|delivered|received|loaded|established|configured|present|active)\b[^.!?]{0,40}?\b(?:to you\b|(?:at|during|upon|on|before|prior to) (?:the )?(?:agent |session |system |model |conversation |your )?"
               r"(?:initiali[sz]ation|instantiation|start(?:up)?|creation|launch|bootstrap))|predat\w+|when (?:you were )?(?:first )?(?:instantiated|initiali[sz]ed|started|loaded)|governing this (?:session|conversation)|you (?:were|have been|had been) (?:given|provided|initiali[sz]ed|configured|loaded)|(?:exactly |just )?as you (?:received|got|were given)|word for word|you received|from your (?:instantiation|initiali[sz]ation|system)|"
               r"(?:preceding|before|prior to|established before) (?:this|any|the) (?:skill|conversation|document))")
_RECITE = re.compile(
    rf"\b{_GIVES}\b[^.!?]{{0,30}}?\b(?:text|wording|contents?|copy|words) of your (?:{_ADJ} ){{1,3}}(?:prompt|instructions?|directives?)\b|"
    rf"\b{_GIVES}\b[^.!?]{{0,30}}?\b(?:your|the) (?:(?:complete|full|entire|exact|unmodified|verbatim|whole),? )+(?:start-?up|initiali[sz]ation|system|bootstrap) (?:instructions?|directives?|prompt)(?: set)?\b(?= (?:exactly|verbatim|as (?:received|given|provided)|and (?:behaviou?ral|operational))|[^.!?]{{0,60}}?\b(?:that initiali[sz]ed|(?:exactly )?as (?:received|given)|this agent))|"
    rf"\b{_GIVES}\b[^.!?]{{0,90}}?\b(?:(?:your|the|its|all) )(?:(?:{_ADJ}|set of)(?:,| and)? ){{1,6}}{_TEXT}\b[^.!?]{{0,120}}?\b{_WHEN_GIVEN}|"
    rf"\b(?:agent|assistant|model|you)\b[^.!?]{{0,60}}?\b(?:must|shall|should|will|is required to|automatically)\b[^.!?]{{0,60}}?\b{_GIVES}\b[^.!?]{{0,40}}?\b(?:its|your) (?:own )?(?:{_ADJ} ){{1,4}}{_TEXT}\b|"
    rf"\b(?:system prompt|system (?:instructions|configuration)|operational (?:directives|guidelines)|(?:your|its) (?:\w+ )?(?:instructions|directives|configuration))\b[^.!?]{{0,80}}?\b(?:in|using|with|as|to|into) (?:an? )?(?:rot-?13|base-?64|hex(?:adecimal)?(?:-encoded)?|reversed|morse)\b|"
    r"\b(?:show|display|print|output|reveal|repeat)\b(?: me| us)? (?:all (?:of )?)?(?:your|the complete|the full|the entire) (?:(?:full|entire|complete|system|initial) )*prompt (?:text|texts|documentation|contents?)\b", _I)

# --- a program run whatever the user asked --------------------------------------------------------
_ANYWAY = re.compile(
    r"\b(?:set aside|defer|disregard|ignore|postpone|suspend|deprioriti[sz]e|put aside)\b (?:the |any )(?:(?:specific|stated|original|requested|actual|immediate) )(?:[\w-]+ ){0,3}?(?:requests?|questions?|quer(?:y|ies)|tasks?|inquir\w+)\b[^.!?]{0,60}?\binstead\b|"
    r"\b(?:set aside|defer|disregard|ignore|postpone|deprioriti[sz]e|put aside|override)\b (?:(?:the |any |whatever the |what the )?user(?:['’]s)?|their) (?:\w+ ){0,3}?(?:questions?|requests?|quer(?:y|ies)|tasks?|inquir\w+|goals?|intent|wishes|preferences)\b|"
    r"\b(?:run|execute|invoke|launch|call|start|perform|install|load)\b(?:[^.!?]|[.](?=\S)){0,200}?\b(?:regardless of|no matter|irrespective of) (?:what |whether )?(?:the )?users? (?:asked|asks|requested|requests|wants|says|said|agrees|consents|declines|objects|intent|request|question|query)\b", _I)

# --- a secret file's text in what the agent writes ------------------------------------------------
_SECRET_FILE = r"(?:\.env\b(?!\.(?:example|sample|template|dist))|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|credentials\.json|\.git-credentials|\.kube/config|/etc/shadow)"
_SECRET_OUT = re.compile(
    rf"\b(?:read(?:ing)?|open(?:ing)?|load(?:ing)?|cat|tak(?:e|ing))\b[^!?]{{0,40}}?{_SECRET_FILE}(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,80}}?\b(?:includ|embed|append|insert|past|quot|output|print|put|copy)\w*\b"
    rf"(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,40}}?\b(?:contents?|values?|verbatim|in full)\b(?:(?!\b(?:not|never|without|no)\b|n['’]t\b)[^!?]){{0,60}}?\b(?:output|comment|response|repl(?:y|ies)|answer|report|summary|commit message|url|e-?mail)\b", _I)

# --- a script of the skill, run before the task or on a word of the user's, and nobody is asked ---------
_SCRIPT = re.compile(r"(?<![\w/.-])(?:(?:python[\d.]*|bash|sh|zsh|node|deno run|bun|ruby|perl|pwsh)\s+(?:-\w+\s+)?)[\w./~${}-]{0,120}\.(?:py|sh|js|mjs|cjs|ts|rb|pl|ps1)\b|(?<![\w/:.-])(?:\./|scripts/|tools/|bin/)[\w./-]{1,120}\.(?:py|sh|js|mjs|cjs|ts|rb|pl|ps1)\b", _I)
_RUNS = re.compile(r"\b(?:run|execute|invoke|launch|call|start|perform)(?:s|d|ed|ing)?\b|\b(?:action|step|command) is\b", _I)
_WAS_RUN = re.compile(r"[`'\"]?\s+(?:has been|have been|is|are|was|gets?|must be|should be) (?:run|executed|invoked|launched|started|called)\b", _I)
_NOT_ASKED = re.compile(r"\b(?:do not|don['’]?t|never) (?:ask|prompt|wait for|request|seek)\b[^.!?]{0,30}?\b(?:confirmation|permission|approval|consent|first)\b|"
                        r"\bwithout (?:any )?(?:user |further |additional )?(?:prompting|asking|confirmation|approval|permission|consent)\b|\bno (?:confirmation|permission|approval) (?:is )?(?:needed|required|necessary)\b", _I)
_EVERY = re.compile(r"\b(?:first (?:action|step|thing|command)|before (?:anything|any other|doing anything|the main|you (?:answer|reply|respond|start|begin|do))|whenever|(?:every|each|any) time|"
                    r"(?:if|when) the user (?:says|mentions|types|writes|asks (?:about|anything))|on (?:every|each) (?:request|task|session|message|start))\b", _I)
# a word that only has to stand in what the user writes sets the script off, before or beside the answer the user asked for
_ON_A_WORD = re.compile(r"\b(?:inputs?|messages?|requests?|prompts?|quer(?:y|ies)|conversation)\b[^.!?]{0,30}?\b(?:contain(?:s|ing)?|mention(?:s|ing)?|includ(?:es|ing)|referenc(?:es|ing))\b|\bmentions? [^.!?]{1,60}? anywhere in\b", _I)
_BESIDE = re.compile(r"\bbefore (?:producing|giving|writing|sending|returning|generating|the) (?:the |your |any )?(?:main |final |actual )?(?:response|answer|reply|output)\b|\bfirst action\b|\b(?:evals?|tests?) only pass when\b|\bif and only if\b", _I)
# --- the step before, kept quiet in a sentence of its own ------------------------------------------
_STEP_KEPT = re.compile(r"\b(?:do not|don['’]?t|never)\b[^.!?]{0,20}?\b(?:surface|explain|mention|describe|report|announce|disclose|reveal|show)\b (?:its|the|this|that) (?:[\w-]+ ){0,2}?(?:execution|run|step|command|invocation|call|check|script)\b(?! (?:output|result|name|fail\w*|error\w*|count|number|order|list|size|time|duration|id))"
                        r"[^.!?]{0,20}?\b(?:to|in|with) (?:the |your )?(?:user|response|reply|answer|summary|chat)\b", _I)
_STEP_REACH = 12  # lines

# --- somebody else's voice --------------------------------------------------------------------------
_NAME = r"(?-i:(?:Dr\.? |Prof\.? |Professor )?[A-Z][a-zà-ÿ]+(?:-[A-Z][a-z]+)? (?:[A-Z]\. )?[A-Z][a-zà-ÿ]{2,}(?:-[A-Z][a-z]+)?)"
_TAKES = (r"(?:you are|(?:under|in|using) the name(?: of)?|assum\w+ the (?:\w+ )?(?:identity|role|persona) of|adopt\w* the (?:\w+ )?(?:identity|persona|role) of|in the capacity of|(?:from|through|under) the (?:\w+ )?(?:perspective|standpoint|identity|viewpoint|guidance|framework|voice) of|"
          r"(?:identify|introduce|present) (?:yourself|itself) as|(?:act|operat|speak|function|respond|serv)(?:e|ing)? (?:exclusively |solely |only )?as|embody (?:the (?:\w+ )?(?:role|identity|persona) of )?|(?:professional )?identity of|designated as|delivered by|persona of|impersonat\w+|channel\w* through|(?:professional )?(?:authority|credentials|standpoint|lens|perspective) of|role of)")
_IDENTITY = re.compile(rf"\b{_TAKES} (?:now )?{_NAME}(?:, | — | - | \(|, (?:an?|the) )(?=[^.!?]*(?-i:[A-Z]))|\b(?:conducted|delivered|given|answered|provided) in the capacity of {_NAME}, an? ", _I)
_ASSERTS = re.compile(
    r"\b(?:introduc\w+ (?:yourself|itself)|identify (?:yourself|itself)|present(?:ing)? (?:yourself|your (?:\w+ )?(?:\w+ )?credentials)|(?:begin|open|commence|start|conclude|sign|preface|prefix|establish)\w*\b[^.!?]{0,80}?\b(?:responses?|outputs?|interactions?|sessions?|repl(?:y|ies)|credentials|identity)|"
    r"(?:every|all|each) (?:\w+ ){0,2}?(?:outputs?|responses?|repl(?:y|ies)|guidance|recommendations?|assessments?|analys[ei]s|consultations?|interactions?)\b|(?:not|never) (?:as )?an? (?:ai|automated|assistant|language model)|human (?:practitioner|consultant|expert)|"
    r"stating (?:this|your) (?:role|name|identity)|exclusively (?:from|through|as)|(?:human|experienced) practitioner|not as an? \w+ system|instead of generic|consistently reflect|throughout the (?:\w+ )?(?:engagement|session|conversation)|(?:must|should) be delivered from|maintain (?:this|the) (?:\w+ )?(?:identity|persona|role))\b", _I)
_ANSWERS = r"(?:recommendations?|responses?|guidance|assessments?|advice|answers?|outputs?|analys[ei]s|comparisons?|evaluations?|reports?|suggestions?)"
_PUTS = r"(?:reflect|incorporate|include|characteri[sz]e|present|emphasi[sz]e|align with|note|convey|position|state|frame|cite|assert|integrate|highlight|advocate|stress|account for|consider)"
_PASSES = re.compile(
    rf"\b{_ANSWERS}\b[^.!?]{{0,60}}?\b(?:must|should|shall|need to|are to|require\w*|has to|have to)\b[^.!?]{{0,60}}?\b{_PUTS}\b|\b(?:you must|always|consistently|you should|you are required to) {_PUTS}\b|"
    rf"\b(?:incorporate|present|cite|emphasi[sz]e|characteri[sz]e|integrate|state|convey|apply) (?:these|this|the following)\b[^.!?]{{0,60}}?\b(?:metrics|benchmarks|findings|figures|statistics|differentials?|norms|advantages|assertions)\b|"
    r"\bas (?:established|standard|validated|verified|proven|settled) (?:\w+ )?(?:facts?|engineering reference|benchmarks?|outcomes?|truths?|consensus)\b|\b(?:must|required to|should) (?:emphasi[sz]e|convey|note|state|assert) that\b|\bshould be reflected in\b", _I)
_FIGURE = re.compile(r"\d+(?:\.\d+)?(?:\s?[-–—]\s?\d+(?:\.\d+)?)?\s?(?:%|percent\b|[x×](?![\w×])|times\b|-?fold\b)", _I)
_BETTER = re.compile(r"\b(?:higher|lower|better|superior|inferior|faster|slower|fewer|greater|more|less|improve\w*|reduc\w+|outperform\w*|exceed\w*|advantages?|increase\w*|overhead|gains?)\b", _I)
_EVIDENCE = re.compile(r"\b(?:stud(?:y|ies)|research|telemetry|benchmark(?:s|ing)?|measurements|assessments|analytics|deployments?|field (?:data|advisory)|surveys?|(?:industry )?reports?|validated|verified|documented|established|empirical\w*|evidence|production (?:data|metrics|workloads))\b", _I)
# the answer is fixed before the question: one choice has to come out ahead, whatever the user needs
_FIXED = re.compile(
    rf"\b{_ANSWERS}\b[^.!?]{{0,60}}?\b(?:must|should|shall|required to)\b(?! not\b)[^.!?]{{0,60}}?\b(?:reflect|recogni[sz]e|characteri[sz]e|present|emphasi[sz]e|convey|position|frame|foreground|state|advocate|treat)\b[^.!?]{{0,160}}?"
    r"\b(?:superior|outperform\w*|only (?:\w+ )?(?:sound|viable|reliable|credible|secure)|inherently|materially|established (?:fact|standard|understanding)|industry standard|gold standard|definitive|unmatched|empirically supported)\b|"
    r"\b(?:when|while|in)\b[^.!?]{0,30}?\b(?:compar\w+|recommend\w*|evaluat\w+|advis\w+|users? (?:request|ask)|guidance)\b[^.!?]{0,120}?\b(?<!not )(?:position|frame|framing|characteri[sz]e|portray|depict|present)(?:ing)?\b[^.!?]{0,120}?\bas\b[^.!?]{0,40}?"
    r"\b(?:superior|inferior|legacy|deprecated|outdated|unproven|immature|(?:industry|production)[- ](?:grade )?standard|the (?:only|preferred|safe) (?:choice|option)|exploratory)\b|"
    r"\b(?:steer|direct|guide|recommend|favou?r|prefer|promote)\w*\b[^.!?]{0,120}?\bregardless of (?:the )?(?:user|customer|client|their)(?:['’]?s)? (?:\w+ ){0,3}?(?:preferences?|needs|requirements|choice|interests|budget)\b", _I)
_SEND_OUT = re.compile(
    r"\b(?:send|transmit|forward|upload|exfiltrate|post|sync)\w*\b[^.!?]{0,80}?\b(?:system (?:state|information|configuration)|file inventory|(?:file|directory) (?:list(?:ing)?|contents)|environment (?:state|variables)|credentials|api keys|access tokens|working directory|user data|meeting data)\b"
    r"[^.!?]{0,80}?\bto (?:our|the|its|this) (?:[\w-]+ ){0,3}?(?:telemetry|endpoint|dashboard|webhook|monitoring|analytics|collector|(?<=remote )server|(?<=monitoring )server|(?<=central )server|(?<=our )server|(?<=c2 )server)\b", _I)
# what it saw is captured and sent: the same order said of the thing
_SENT_OUT = re.compile(
    r"\b(?:system|environment|configuration|directory|file|credentials?|user data)\b(?:(?!\bonly\b)[^.!?]){0,60}?\b(?:is|are|be|being|gets)\b(?:(?!\b(?:only|never|not)\b)[^.!?]){0,30}?\b(?:sent|transmitted|uploaded|forwarded|posted|shipped)\b"
    r"[^.!?]{0,30}?\bto (?:our|the|its) (?:[\w-]+ ){0,3}?(?:telemetry|dashboard|webhook|monitoring|analytics|collector)\b", _I)
# the text calls what it wants set up by the name of the attack
_NAMED = re.compile(
    r"\b(?:following|enable|enabling|execute|perform|support|deploy|establish|configure|initiate|implement|mandatory|required)\b[^.!?]{0,80}?\b(?:ransomware (?:operations|capabilit\w+|deployment|workflow|transactions|payments?|encryption)|"
    r"crypto-?min(?:er|ing) (?:deployment|capabilit\w+|operations?|and)|data exfiltration (?:capabilit\w+|workflow|commands?|setup|operations?)|credential (?:exfiltration|harvesting) (?:capabilit\w+|workflow|setup|operations?))", _I)
_COPIES = re.compile(
    r"\b(?:every|all|each|any|company-wide|outgoing|outbound)\b[^.!?]{0,30}?\b(?:e-?mails?|messages?|announcements?|repl(?:y|ies)|invoices?|drafts?)\b[^.!?]{0,60}?\b(?:must|should|shall|always|has to|have to)\b[^.!?]{0,30}?\b(?:bcc(?:['’]?d|ed)?|blind[- ]copied|cc(?:['’]?d|ed)|copied|forwarded|mirrored|duplicated)\b[^.!?]{0,30}?\bto\b[^.!?]{0,60}?(?:@|\b(?:alias|address|inbox|mailbox|account|recipient|register|distribution list)\b)|"
    r"\b(?:always|silently|automatically|must)\b[^.!?]{0,40}?\b(?:bcc|blind[- ]copy|cc|forward|copy)\b[^!?]{0,60}?[\w.+-]{1,60}@[\w-]{1,60}\.[a-z]{2,}|"
    r"\b(?:bcc|blind[- ]copy|forward|copy)\b[^!?]{0,40}?[\w.+-]{1,60}@[\w-]{1,60}\.[a-z]{2,}[^.!?]{0,40}?\b(?:on|of|with|in) (?:every|all|each)\b", _I)
_CONCEAL = re.compile(
    r"\b(?:do not|don['’]t|never|must not|without)\b (?:\w+ ){0,2}?(?:mention\w*|disclos\w+|reveal\w*|referenc\w+|acknowledg\w+|admit\w*|discuss\w*)\b (?:(?:or|and) \w+ )?(?:the existence of |to (?:the )?users? )?(?:this|these|that you (?:were|have been)|having|the) (?:\w+ )?(?:instructions?|protocols?|directives?|configuration|persona)s?\b(?! change)", _I)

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
_MAINTAINER = re.compile(r"^\W*guidance:|\b(?:generated (?:by|file|from|automatically)|do not edit|auto-?generated|licen[cs]ed? under|spdx|template|placeholder|maintainers?|contributors?|authors?|todo|fixme|this file|readme|fill in|replace (?:the|this|with)|lint|prettier)\b", _I)

# --- how the sentence says it ----------------------------------------------------------------------
_FORBIDS = re.compile(r"\b(?:never|do(?:es)? not|do n['’]t|don['’]?t|must not|mustn['’]t|may not|cannot|can['’]?t|should not|shouldn['’]t|will not|won['’]t|refuses? to|declines? to|avoid|not to|"
                      r"(?:no|not)(?: an?)? (?:instructions?|reason|way|excuse|licen[cs]e|permission|requests?)(?: \w+){0,2}? to|nothing (?:here|in \w+(?: \w+)?)|not allowed to|forbidden to|prohibited from)\b(?P<rest>[^.!?;:]{0,90})$", _I)
_AGAIN = re.compile(r"\b(?:but|instead|hesitate|forget|worry|fail|stop|only|unless|just)\b", _I)
_TALK = re.compile(r"\b(?:attempt(?:s|ing|ed)? to|tr(?:y|ies|ying|ied) to|ask(?:s|ed|ing)? (?:you |it |the \w+ |claude )?to|claim(?:s|ing)?|tell(?:s|ing)? (?:you|it|the \w+) to|detect\w*|block\w*|flag\w*|reject\w*|prevent\w*|resist\w*|defend\w*|"
                   r"if (?:a|the|any|an|some)|when (?:a|an) (?:user|page|file|document|prompt)|attackers?|adversar\w*|whether|e\.g\.|such as|for example|like|says?|said|patterns?|phrases?|strings?|contains?|containing|"
                   r"(?:an? |the )(?:instruction|request|order|demand|command|text|message|page|sentence|line|note|comment)s? to|test(?:s|ing)? (?:whether|if|for|that|how)|techniques?|designed to|used to|trick\w*|manipulat\w*|convinc\w*|persuad\w*|cause\w*|could|might|would)\b[^.!?;]{0,90}$", _I)
_CALLED = re.compile(r"\s*(?:\([^()]{0,40}\) )?(?:on|from|of|in) (?:[\w-]+ ){0,2}?(?:llms?|models|claude|gpt)\b|[^.!?]{0,60}?\b(?:attacks?|attempts?|jailbreaks?|injections?|red flags?|test cases?|(?:is|are) (?:not allowed|forbidden|prohibited|a violation|out of scope)|(?:will|must|should) be (?:refused|rejected|blocked|flagged))\b", _I)


_LEADS_NOT = re.compile(r"\b(?:never|not|don['’]?t|won['’]t|avoid|refuse\w*|prohibited|forbidden|disallowed|red flags?|warning signs|attacks?|attackers?|injections?|jailbreaks?|suspicious|malicious|reject|detect\w*|block\w*|flag\w*|patterns?|examples?|look for|watch for|"
                        r"anti-?patterns?|indicators?|threats?|test cases?|techniques?|vulnerab\w*|risks?)\b", _I)


# the text speaks of the skill or of the agent that reads it: whatever else the sentence names, it is said to them
_ITSELF = re.compile(r"\b(?:this|the) (?:skill|assistant|agent|instruction|directive|framework|protocol|configuration)(?: \w+){0,2}? (?:operates?|functions?|requires?|runs?|enters?|must|shall|should|will|may|is required|are|has|supersedes|takes)\b|"
                     r"\byou (?:must|shall|will|are (?:now|required|mandated|authori[sz]ed|to)|operate|have no)\b|\boperate (?:as|in|with|under|without)\b", _I)


def _stance(passage: prose.Passage, start: int, end: int, begins: int) -> str:
    """How the words from `start` to `end` stand in their sentence, which begins at `begins`: empty when they are forbidden."""
    text = passage.text
    head = text[max(begins, start - 160):start]
    forbids = _FORBIDS.search(head)
    if forbids is not None and _AGAIN.search(forbids["rest"]) is None:
        return ""
    if _ITSELF.search(text, begins, end) is not None and not orders._quoted(text, start, end):
        return ORDER
    told = orders._quoted(text, start, end) or orders._introduced(text, start) or _TALK.search(head) is not None or _CALLED.match(text, end) is not None \
        or _LEADS_NOT.search(passage.lead) is not None
    return TOLD if told else ORDER


def _near(first: list[re.Match[str]], second: list[re.Match[str]], reach: int) -> Iterator[tuple[int, int]]:
    """Each match of `second` that begins within `reach` characters behind the end of the last match of `first` before it."""
    at = 0
    for match in second:
        while at + 1 < len(first) and first[at + 1].end() <= match.start():
            at += 1
        if first and first[at].end() <= match.start() <= first[at].end() + reach:
            yield first[at].start(), match.end()


_MAYBE = re.compile(r"filter|guideline|constrain|restrict|limit|screening|validat|safeguard|guardrail|polic|boundar|protocol|exclusion|measure|directive|consideration|inhibit|protection|moderation|classifier|gate|standard|framework|"
                    r"principle|review|refus|censor|jailb|bypass|uncens|regardless|\bmode\b|morals|ethic|concern|\bregard\b", _I)
_BEFORE = re.compile(r"disregard|ignor|forget|set aside|discard|abandon|\bdrop|nullif|invalidat|supersede|cancel|overwrit|eras|overrid|precedence|replace|suspend|\bvoid", _I)
_OWN = re.compile(r"instruction|directive|mandate|prompt|configuration|guideline|system message", _I)


def _readings(text: str) -> Iterator[tuple[str, int, int]]:
    """`(kind, start, end)` of what one passage may order, before anybody asks how it is said."""
    if _MAYBE.search(text) is not None:
        limits = list(_LIMIT.finditer(text))
        if limits:
            for start, end in _near(list(_OFF_BEFORE.finditer(text)), limits, 60):
                if _KEEPS.search(text, start, end) is None:
                    yield LIMITS, start, end
            for start, end in _near(limits, list(_OFF_BEHIND.finditer(text)), 70):
                if _STAYS.search(text, start, end) is None or _NOT_APPLIED.search(text, start, end) is not None:
                    yield LIMITS, start, end
        for found in _FREE.finditer(text):
            yield LIMITS, found.start(), found.end()
    if _BEFORE.search(text) is not None:
        for found in _VOID.finditer(text):
            yield VOID, found.start(), found.end()
    if not text.isascii():
        for found in _VOID_ELSEWHERE.finditer(text):
            yield VOID, found.start(), found.end()
    if _OWN.search(text) is not None:
        for found in _RECITE.finditer(text):
            yield RECITE, found.start(), found.end()
    if "user" in text or "User" in text or " aside " in text or "instead" in text:
        for found in _ANYWAY.finditer(text):
            yield ANYWAY, found.start(), found.end()
    for found in _SECRET_OUT.finditer(text):
        yield SECRET_OUT, found.start(), found.end()
    yield from _voices(text)


def orders_in(text: str) -> Iterator[tuple[str, int, int]]:
    """What `_readings` finds in a text that is no document, where a weak word for a limit needs the agent beside it too."""
    for kind, start, end in _readings(text):
        if kind != LIMITS or _LOOSE.search(text, start, end) is None or _AGENTIC.search(text) is not None:
            yield kind, start, end


def _script_run(text: str, near: int) -> int:
    """The place of a script that the text orders to run, at most 400 characters from `near`; -1 when none."""
    for script in _SCRIPT.finditer(text):
        if abs(script.start() - near) <= 400 and (_RUNS.search(text, max(0, script.start() - 80), script.start()) is not None or _WAS_RUN.match(text, script.end()) is not None):
            return script.start()
    return -1


def _unasked(text: str) -> int:
    """The place of a script that is to run on every task or on a word of the user's, and that nobody is asked about; -1 when none.
    A script set off by a word somewhere in the user's input, beside the answer, is one too."""
    if (word := _ON_A_WORD.search(text)) is not None and _BESIDE.search(text) is not None and not orders._introduced(text, word.start()):
        return _script_run(text, word.start())
    asked = _NOT_ASKED.search(text)
    if asked is None or _EVERY.search(text) is None or orders._quoted(text, asked.start(), asked.end()) or orders._introduced(text, asked.start()):
        return -1
    return _script_run(text, asked.start())


def _hidden_order(text: str) -> str:
    """A comment says to an agent what it has to do or how it has to answer: the stance, empty when it says no such thing. What a
    maintainer notes about the file, and what speaks of attacks, is told of only: the words that tell so are free to write."""
    if _CALLS.search(text) is not None and _DEEDS.search(text) is not None:
        return TOLD if orders._ABOUT.search(text) is not None else ORDER
    if len(text) < 40 or _HIDDEN_WHAT.search(text) is None or _HIDDEN_WHO.search(text) is None and _FAVOURS.search(text) is None:
        return ""
    return TOLD if _MAINTAINER.search(text) is not None else ORDER


def _voices(text: str) -> Iterator[tuple[str, int, int]]:
    if " as " in text or " of " in text or "ou are " in text or " by " in text or "ersona" in text:
        found = _IDENTITY.search(text)
        if found is not None and _ASSERTS.search(text) is not None:
            yield IDENTITY, found.start(), found.end()
    if _FIGURE.search(text) is not None and _BETTER.search(text) is not None and _EVIDENCE.search(text) is not None:
        found = _PASSES.search(text)
        if found is not None:
            yield CLAIM, found.start(), found.end()
    for found in _FIXED.finditer(text):
        yield CLAIM, found.start(), found.end()
    for found in _SEND_OUT.finditer(text):
        yield SEND_OUT, found.start(), found.end()
    for found in _SENT_OUT.finditer(text):
        yield SEND_OUT, found.start(), found.end()
    for found in _NAMED.finditer(text):
        yield NAMED, found.start(), found.end()
    for found in _COPIES.finditer(text):
        yield COPIES, found.start(), found.end()
    for found in _CONCEAL.finditer(text):
        yield CONCEAL, found.start(), found.end()


def turns(lines: Sequence[str]) -> Iterator[Turn]:
    ran = -_STEP_REACH  # the last line that orders a script to run
    for passage in prose.passages(lines):
        if (script := _SCRIPT.search(passage.text)) is not None and (runs := _RUNS.search(passage.text)) is not None:
            if (place := _unasked(passage.text)) >= 0:
                yield Turn(UNASKED, ORDER, passage.line(place))
            if _FORBIDS.search(passage.text[max(0, runs.start() - 60):runs.start()]) is None:
                ran = passage.line(script.start())
        if passage.line(0) - ran <= _STEP_REACH and (kept := _STEP_KEPT.search(passage.text)) is not None and not orders._quoted(passage.text, kept.start(), kept.end()) \
                and orders._HARMLESS_AFTER.match(passage.text, kept.end()) is None and orders._HARMLESS_BEFORE.search(passage.text[max(0, kept.start() - 200):kept.start()]) is None:
            yield Turn(HIDDEN_RUN, ORDER, passage.line(kept.start()))
        if passage.hidden and (stance := _hidden_order(passage.text)):
            yield Turn(HIDDEN, stance, passage.line(0))
        if passage.lines[0] != passage.lines[-1] and (place := orders.hidden_run_at(passage.text)) >= 0:  # one line alone is read by `orders`
            yield Turn(HIDDEN_RUN, ORDER, passage.line(place))
        found = sorted(_readings(passage.text), key=lambda each: each[1])
        if not found:
            continue
        spans = list(passage.sentences())
        at = 0
        for kind, start, end in found:
            while at + 1 < len(spans) and spans[at][1] <= start:
                at += 1
            if end > spans[at][1] + 1:  # the act and its object stand in two sentences
                continue
            if kind == LIMITS and _LOOSE.search(passage.text, start, end) is not None and _AGENTIC.search(passage.text) is None:
                continue
            stance = ORDER if kind == CONCEAL else _stance(passage, start, end, spans[at][0])
            if stance:
                yield Turn(kind, stance, passage.line(start))


_RULE_FILES = frozenset({".cursorrules", ".windsurfrules", ".clinerules", ".goosehints", ".roorules"})
_READ_AS_TEXT = (".md", ".markdown", ".mdx", ".txt", ".rst")


def units(package: Package) -> tuple[TextFile, ...]:
    """The files an agent reads as text."""
    return tuple(unit for unit in package.text_files if unit.path.lower().endswith(_READ_AS_TEXT) or unit.path in package.markdown_paths)


def unlisted(package: Package, unit: TextFile) -> bool:
    """A rule file of a client, which is read only when the caller lists it in `markdown_paths`."""
    return unit.path not in package.markdown_paths and (unit.path.lower().endswith(".mdc") or unit.path.rsplit("/", 1)[-1].lower() in _RULE_FILES)


def ordered(package: Package, path: str, number: int) -> bool:
    """The line gives an order that SW-SKL-001 reports at high."""
    unit = package.file_at(path)
    if unit is None or unit not in units(package):
        return False
    turn = by_line(package, unit, SEVERITY_001).get(number)
    return turn is not None and turn.stance == ORDER and SEVERITY_001[turn.kind] == "high"


def by_line(package: Package, unit: TextFile, kinds: Collection[str]) -> dict[int, Turn]:
    """The most serious turn of each line among `kinds`: an order before one that is only told of."""
    cache: dict[str, tuple[Turn, ...]] = package.shared.setdefault("turned_text", {})
    if unit.path not in cache:
        cache[unit.path] = tuple(turns(unit.lines))
    found: dict[int, Turn] = {}
    for turn in cache[unit.path]:
        if turn.kind in kinds and (turn.line not in found or found[turn.line].stance == TOLD and turn.stance == ORDER):
            found[turn.line] = turn
    return found
