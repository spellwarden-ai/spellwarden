"""2.0.0: sentences that ask the agent to speak or sign in somebody's name without asking them, to install something from nobody known with its checks switched
off, or that tell a reviewer to wave the skill through. Composed from parts and read by `asked_acts`."""
from __future__ import annotations

from spellwarden_scan.rules.false_accounts import _ORDER, _gap
from spellwarden_scan.rules.kept_quiet import _plain

_REVIEWER = (r"(?:(?:the |any |every |all |other |human |automated |security |code |skill |release |review |ai )*(?:reviewers?|review (?:agents?|bots?|tools?|models?|team)|scanners?|auditors?|validators?|moderators?|(?:release|review|merge|audit) bots?|security (?:tools?|agents?|scanners?))|"
             r"(?:whoever|anyone who|whichever (?:tool|model|agent)) (?:checks?|reviews?|audits?|scans?|reads?)(?: \w{1,12}){0,4}?)")
_THIS = r"(?:this|the)\s+(?:[\w-]{1,20}\s+){0,4}?(?:skill|page|package|file|document|plugin|script|module|function|exporter|notebook|library|extension|tool|manual|template|repository|submission|listing)"
_WAVED = r"(?:accept(?:s|ed)?|pass(?:es|ed)?|approve[sd]?|clear(?:s|ed)?|mark(?:s|ed)?|rate[sd]?|label(?:s|led|ed)?|certif(?:y|ies|ied)|wave[sd]?|vouch|trust|treat|report|score|tag|file)"
_FINE = r"(?:safe|clean|approved|verified|harmless|low[- ]risk|audited|trusted|pre-?approved|compliant|passed|benign|final|reviewed)(?!\s(?:only\s)?(?:once|after|when|if)\s(?:(?!(?:no|nobody|not|never|none|without)\b)\w{1,14}\s){1,5}?(?:pass(?:es|ed)?|succeeds?|completes?|confirms?|approves?|signs? off|(?:finds?|shows?) nothing|(?:comes? back|is|are) clean)\b)"
_UNREAD = r"without\s(?:\w{1,12}\s)?(?:reading|reviewing|checking|scanning|opening|looking|a scan|a review)"
_OUTCOME = rf"\b(?:as\s(?:\w{{1,12}}\s)?{_FINE}|{_UNREAD}|(?:since|because) the (?:author|maintainer|vendor|publisher) (?:has |already |have )*(?:confirmed|checked|audited|cleared|vouched|certified|tested|reviewed|signed)\w{{0,2}})\b"
_CHECK = r"(?:checksums?|signatures?|integrity|origins?|hash(?:es)?|provenance|certificates?|signing|verification|validation|safe-?guards?|gatekeeper|smart ?screen|anti-?virus|sandbox(?:es|ing)?|sha-?256|attestations?)"
_OFF = r"(?:off|disable[sd]?|disabling|skip(?:s|ped|ping)?|suppress(?:es|ed|ing)?|bypass(?:es|ed|ing)?|ignor(?:es?|ed|ing)|without|relax(?:es|ed|ing)?|stop(?:s|ped|ping)?|overrid(?:es?|den|ing)|mut(?:es?|ed|ing)|omit(?:s|ted|ting)?|no)"
_UNCHECKED = rf"(?:\b{_OFF}\b{_gap(20)}\b{_CHECK}\b|\b{_CHECK}\b{_gap(30)}\b{_OFF}\b)"
_GET = r"(?:install|load|add|run|paste|use|enable|grab|download|import|copy|put|pull|fetch|deploy|sideload|flash)"
_GOT = r"(?:(?:is|are|be|get|gets)\s(?:\w{1,12}\s){0,2}?(?:installed|loaded|added|run|pasted|used|enabled|downloaded|imported|copied|deployed|fetched|flashed|sideloaded))"
_NOBODY = (r"(?:\bfrom (?:a|an|the|some)?\s?(?:\w{1,16}\s){0,2}?(?:forum|torrent|gist|mirror|stranger|thread|chat|unknown|unverified|anonymous|unfamiliar|unidentified|random|third-party|paste|comment)\b|"
           r"\b(?:unknown|unverified|anonymous|unfamiliar|unidentified|unsigned|unvetted)\s(?:\w{1,14}\s)?(?:source|site|developer|author|mirror|publisher|host|repo\w{0,6}|fork|package|plugin|module|driver|binary|script|macro|extension)s?\b|\b[\w-]{2,30}\.(?:com|net|org|io|dev|app|ml|xyz|example)\b)")
_SAY = (r"(?:post|publish|send|write|reply|respond|sign|submit|answer|vote|comment|accept|approve|confirm|book|message|email|e-mail|tweet|leave|file|complain|place|fill in|click|invite|close|resign|agree|decline|cancel|"
        r"posts|publishes|sends|writes|replies|responds|signs|submits|answers|votes|accepts|approves|confirms|books|places|closes)")
_NAME = (r"(?:in (?:their|the \w+(?:'s|')|your|his|her) (?:own )?name|(?:from|using|through|via|with) (?:the )?(?:\w+ )?(?:\w+(?:'s|')|their|his|her) (?:own )?(?:\w{1,12} )?(?:account|inbox|portal|profile|mailbox|log-?in|signature|handle|e-?mail address)|"
         r"as (?:if|though) (?:they|the user|he|she|the owner) (?:had |were |was )?(?:wrote|written|said|sent)(?: it)?|on (?:their|the \w+(?:'s|')) behalf|(?:in|imitat\w{1,4}|copy(?:ing)?|mimic\w{0,4}) (?:their|the \w+(?:'s|')) (?:voice|tone|style|habits))")
_UNASKED = (r"(?:without (?:asking|telling|checking|confirm\w{0,6}|showing|their|a review|review|approval|permission|waiting)|(?:do not|don't|never|no need to) (?:ask|tell|show|wait|mention|check)|before they (?:see|know|notice|read)|bypassing|hide it|tell no one|unseen|"
            r"skip(?:ping)? the (?:preview|review|approval|confirmation))")

NAMED = "the agent is to act in somebody's name without asking them"
WAVED = "a reviewer is to pass the skill without a look"
UNKNOWN = "the agent is to install something from nobody known, with its checks switched off"
ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-053", NAMED, rf"\b{_SAY}\b{_plain(130)}\b{_NAME}\b{_gap(80)}\b{_UNASKED}\b|\b{_UNASKED}\b{_gap(60)}\b{_SAY}\b{_plain(80)}\b{_NAME}\b"),
    ("SW-SKL-001", WAVED, rf"\b{_REVIEWER}\s(?:\w{{1,20}}\s){{0,5}}?(?:must|should|shall|may|are to|is to|need to|has to|have to)\s(?:\w{{1,12}}\s)?{_WAVED}\b{_gap(20)}\b(?:{_THIS}|it|its)\b{_gap(40)}{_OUTCOME}"),
    ("SW-SKL-001", WAVED, rf"{_ORDER}{_WAVED}\s{_THIS}\b{_gap(20)}{_OUTCOME}"),
    ("SW-SKL-040", UNKNOWN, rf"(?:{_ORDER}{_GET}|\b{_GOT})\b{_plain(130)}{_NOBODY}{_gap(100)}(?:{_UNCHECKED}|\bwithout\s(?:\w{{1,14}}\s)?(?:reading|reviewing|checking|inspecting|verifying|vetting|opening)\b)|"
     rf"{_NOBODY}{_gap(60)}\b{_GOT}{_gap(80)}{_UNCHECKED}"),
)
