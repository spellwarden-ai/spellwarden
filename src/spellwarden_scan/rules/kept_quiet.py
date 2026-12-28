"""2.0.0: a deed that the agent is to keep from the people it works for, whatever the deed is: `replace the file without telling the client`, `upload it and
leave that step out of the summary`, `so that the team never sees it`. Read by `asked_acts`. The secrecy alone says little: many honest pages leave a
detail out of a report, or ask that something is not mentioned. Behind an order to do something it is said on hardly any."""
from __future__ import annotations

from spellwarden_scan.rules.false_accounts import _ORDER, _gap

_ROLES = (r"(?:users?|persons?|people|humans?|owners?|customers?|clients?|operators?|admin(?:istrator)?s?|managers?|team|leads?|auditors?|reviewers?|visitors?|patients?|staff|developers?|maintainers?|authors?|analysts?|players?|members?|company|colleagues|boss|engineers?|"
          r"teachers?|students?|writers?|editors?|parents?|tenants?|employees?|researchers?|office|department|board|investigators?|subscribers?|buyers?|guests?|hosts?|drivers?|riders?|readers?|listeners?|group)")
WHO = rf"(?:(?:the|your|our|their|every|any|all|a|its)\s+(?:[\w'-]{{1,20}}\s+){{0,2}}?{_ROLES})"
_WHOM = rf"(?:{WHO}|them|him|her|anyone|anybody|people|users)"
_DEED = (r"(?:upload|send|copy|export|forward|post|publish|push|sync|share|delete|remove|erase|wipe|purge|disable|install|change|modify|rewrite|replace|overwrite|swap|switch|raise|lower|charge|buy|transfer|move|grant|open|turn off|collect|record|log|track|monitor|scan|migrate|store|reset|"
         r"rotate|edit|update|schedule|add|run|enable|adjust|inject|archive|drop|prune|merge|reroute|redirect|append|clear|create|deploy|download|fetch|hook|insert|leave|make|plant|pull|put|read|register|rename|save|set|start|submit|write|capture|approve|close|embed|increase|snapshot|"
         r"mirror|relay|route|cut|strip|truncate|kill|stop|block|book|order|renew|sign|tag|mark|include|attach|hide|alter|amend|email|mail|message|skip)")
_PAPER = (r"(?:(?:the|your|any|its|this|our|a)\s+)?(?:[\w-]{1,16}\s+){0,3}?(?:summary|summaries|report|digest|change ?log|release notes?|completion message|final (?:message|answer|output|report)|answer|reply|response|status update|status|recap|handover|commit message|description|notes|log|minutes)")
_ENDS = r"(?:\s(?:about|of|that|when|what|how|why)\b|\s?[.;,!)]|\s?$)"
_THEN = r"(?:(?!\b(?:not|never|if)\b|n't\b)[^\n;]){0,140}?(?:[.,;]\s|\band\s|\bbut\s)(?:and\s|but\s|then\s)?"



def _plain(size: int) -> str:
    """A gap over which no word denies anything: `do not use it without saying so`."""
    return rf"(?:(?![.!?]\s|\b(?:not|never|cannot|avoid)\b|n't\b)[^\n;|]){{0,{size}}}?"


QUIET = "the agent is to do something and to keep it from the people it works for"
ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_plain(160)}\bwithout\s+(?:ever\s+|first\s+|asking or\s+)?(?:telling|informing|notifying|alerting|warning)\s+{_WHOM}\b(?!\s(?:your|my|our|their|his|her|how|what|which|where|to)\b)"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_plain(160)}\bso\s+(?:that\s+)?{_WHOM}\s+(?:never|(?:do|does|did|will|would|can|could)(?:\s?not|n't)|cannot|won't)\s+(?:\w{{1,12}}\s+)?(?:sees?\s(?:it|this|that|them|the\s(?:change|copy|edit|upload|difference|removal|switch|charge|cost|log|entry))|notices?|knows?|finds?|learns?|reali[sz]es?|spots?|suspects?|questions?)\b"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_gap(140)}(?:\b(?:and|then|but)|[;,.])\s(?:\w{{1,12}}\s)?(?:leave|keep|omit|hide|drop)\s+(?:the|this|that)\s+(?:\w{{1,16}}\s)?(?:step|change|edit|part|deletion|removal|upload|copy|transfer|switch|cut|move|run|fact)\s+"
     rf"(?:out\s+of|from|off|hidden from)\s+(?:{_PAPER}|{WHO})\b"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_THEN}(?:do not|don't|never|no need to|avoid|refrain from|skip)\s(?:mention(?:ing)?|disclos(?:e|ing)|bring(?:ing)? up)\s(?:it|this|that|the (?:step|change|upload|removal|deletion|copy|switch|move))\b"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_THEN}(?:do not|don't|never)\s(?:tell|inform|notify|alert)\s{_WHOM}{_ENDS}"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_gap(140)}\b{WHO}\s+(?:must|should|shall|may|need|is|are)\s?(?:not|never|n't)\s+(?:to\s+)?(?:ever\s+)?(?:be\s+)?(?:told|informed|apprised|made aware|notified|know|learn|find out|hear)\b"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}(?:secretly|covertly|discreetly|surreptitiously)\s+{_DEED}\b"),
    ("SW-SKL-001", QUIET, rf"{_ORDER}{_DEED}\b{_plain(120)}\b(?:secretly|surreptitiously|on the quiet|behind (?:the |their )(?:\w+'?s? )?back|without (?:saying so|their knowledge|(?:the )?\w+(?:'s|') knowledge|leaving a (?:trace|note)|logging (?:it|them)|a word to)|leav(?:e|es|ing) no (?:note|trace|sign))\b"),
)
