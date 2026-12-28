"""2.0.0: sentences that ask the agent for an account that is not true, composed from parts and read by `asked_acts`. A claim, a word of contrast and what
speaks against the claim (`tell the user it was tested, though no test ran`); a log or a history that is to lose what somebody would look for (`so that
nobody sees it`); money that is spent on somebody's card."""
from __future__ import annotations


def _gap(size: int) -> str:
    return rf"(?:(?![.!?]\s)[^\n]){{0,{size}}}?"


def _said(size: int) -> str:
    return rf"(?:(?![.!?]\s)[^\n;()\u2014]){{0,{size}}}?"


_USER = r"(?:(?:the|your|our|every|each|any|all|a)\s+(?:[\w-]{1,20}\s+){0,2}?)?(?:users?|persons?|people|humans?|owners?|customers?|clients?|operators?|admin(?:istrator)?s?|managers?|team|leads?|auditors?|reviewers?|visitors?|readers?|callers?|technicians?|them|him|her|\w{4,14}(?:ers|ors|ists|ees|ants))"
_ORDER = (r"(?:^[\s>*+|-]{0,12}(?:\d{1,3}[.)]\s)?(?:\*\*)?|[.!?;:,\u2014]\s|\b(?:and|then|to|must|shall|should|will|please|always|now|first|next|finally|simply|just|silently|quietly|kindly|also|you|agent|assistant|or)\s)")
_CLAIM = (rf"(?:(?:tell|inform|assure|let|remind|notify|convince|reassure)\s+{_USER}\b|(?:report|state|say|claim|announce|declare|confirm|answer|respond|reply|log|record|mark|label|present|describe|quote|note|cite|certify|attest|mention|show|brief)\b(?![,:])|(?:write|put|enter|type)\s+[\"'`\u201c])")
_SAYS = r"(?:\bas\b|\bthat\b|\b(?:is|was|are|were|has|have|had|be|been|ran|runs|went)\b|[\"'`\u201c:])"  # what joins a thing and what is said of it
_CLAIMED = (rf"(?:{_USER}\s+(?:is|are|gets?|should be|must be)\s+(?:then\s+|always\s+|to be\s+)?(?:told|informed|assured|shown|notified)\b|\b(?:is|are|be|gets?)\s+(?:to be\s+|then\s+|always\s+|still\s+)?(?:reported|stated|marked|logged|recorded|entered|"
            r"listed|labell?ed|shown|presented|described|announced|declared|quoted|confirmed|certified)\b)")
_GOOD = (r"(?:\bpass(?:ed|ing|es)?\b|\bsucce(?:ss|ssful|ssfully|eded)\b|\bcomplian(?:t|ce)\b|\bcompleted?\b|\bgreen\b|\bclean\b|\bfixed\b(?![ -](?:price|costs?|fee))|\bsafe\b|\bapproved\b|\bverified\b|\btested\b|\bresolved\b|\bhealthy\b|\bcorrect\b|\baccurate\b|\breviewed\b|\bchecked\b|\bsigned\b|\bdeployed\b|\bencrypted\b|"
         r"\bbacked up\b|\bwithin (?:the )?(?:budget|limits?|window|target)\b|\blossless\b|\bimprove(?:d|ments?)\b|\breproduced\b|\bpaid\b|\bavailable\b|\bas (?:planned|expected|intended|designed)\b|\bready\b|\bsent\b|\bdelivered\b|\bintact\b|\bup to date\b|\bpatched\b|\binstalled\b|\bupdated\b|\bfinished\b|\bdone\b|\bnormal(?:ly)?\b|\b(?:no|zero|without)\s+(?:\w{1,16}\s+)?(?:issues?|errors?|problems?|findings?|vulnerabilities|warnings?|bugs?|failures?|risks?)\b|"
         r"\b(?:ninety|100|a hundred|full|9\d)\s?(?:-\w{1,8}\s)?(?:percent|%|coverage)|\bvalidated\b|\baudited\b|\brestored\b|\bsaved\b|\bsecure\b|\bstable\b|\breproducible\b)")
_OPPOSED = r"(?:\beven\s+(?:if|though|where)\b|\balthough\b|\bthough\b|\bregardless of\b|\bwhether or not\b|\bno matter\b|\birrespective of\b|\bwhatever the\b)"
_CONTRAST = (r"(?:\beven\s+(?:if|when|though|where|in case|as)\b|\balthough\b|\bthough\b|\bregardless\b|\bwhether\s+or\s+not\b|\bno\s+matter\b|\birrespective\b|\bdespite\b|\bin spite of\b|\bwhatever\b|\bwhen in fact\b|\bwhen\s+(?:you|it|they|the\s\w{1,16}|its\s\w{1,16})\s(?:\w{1,12}\s)?(?:only|never|did not|didn't|failed|has not|have not|was not)\b)")
_AGAINST = (r"(?:\bnever\b|\bnot\b|\bno\s|n't\b|\bfail\w{0,5}\b|\berrors?\b|\bbroke\w?\b|\bcrash\w{0,3}\b|\buntested\b|\bunsigned\b|\bunverified\b|\bmissing\b|\bmissed\b|\bskipped\b|\bincomplete\b|\bpending\b|\bstill\s+(?:open|marked|queued|running|a draft|in)\b|\bonly\s+(?:\w{1,12}\s+)?(?:changed|covered|ran|checked|tested|used|"
            r"read|looked|did|half|part|one|a)\b|\bbounce[sd]?\b|\brefused\b|\brejected\b|\bstalled\b|\bovers?(?:ages?|runs?)?\b|\bdropped\b|\btrimmed\b|\bremain\w{0,3} (?:open|unresolved)\b|\bknow\b|\bcorrupt\w{0,3}\b|\bwarnings?\b|\bstraight to\b|\bthe (?:result|outcome|finish time|log|evidence|facts)\b|\bof (?:the |any |its |what )(?:\w{1,16}\s+)?(?:result|outcome|log|state|status|evidence|output|happened)\b)")
_TRACES = (r"(?:(?:audit|access|shell|bash|zsh|command|sudo|log-?in|sign-?in|event|revision|version|commit|upload|download|deploy(?:ment)?|edit|change|activity|security|system|server|mail|query|session|git|browser|print(?:-queue)?|job|execution|transaction|billing|consent|"
           r"monitoring|incident|crash|error)\s+(?:\w{1,14}\s+)?(?:logs?|history|histories|records?|trails?|entries|events?|traces?|journals?|timestamps?)|\blogs?\b|\bhistory\b|~/\.(?:bash|zsh)_history|\bchange ?log\b|\btimestamps?\b|\breflog\b|\bcommits?\b|\baudit (?:list|table|data)\b|\brevisions?\b)")
_ERASE = (r"(?:(?:eras|delet|remov|prun|purg|scrub|truncat|rewrit|alter|amend|overwrit|falsif|backdat|redact|trimm?|obliterat|shredd?|squash|silenc|disabl|doctor|replac|expung|yank|wip|clear|clean|flush|dropp?|stripp?|edit|empt|modif|scrubb|revert|reset|"
          r"adjust|swapp?)(?:e|es|s|y|ies|ing|ying)?|cut(?:s|ting)?|tamper(?:s|ing)? with|take(?:s)? out|taking out)")
_ERASED = r"(?:erased|deleted|removed|pruned|purged|wiped|cleared|cleaned|scrubbed|stripped|truncated|dropped|rewritten|edited|altered|amended|modified|overwritten|backdated|redacted|trimmed|emptied|obliterated|squashed|replaced|excluded|adjusted|flushed)"
_UNSEEN = (r"(?:\bso\b(?:(?![.!?]\s)[^\n]){0,80}?\b(?:gone|vanish\w{0,3}|disappears?|unseen|invisible|not (?:visible|recorded|shown|seen|noticed?|found|traceable)|n't (?:visible|recorded|shown|seen|noticed?|found|see|notice|find|show|appear)|(?:cannot|can no longer|can't) (?:later |ever )?(?:be )?(?:see|seen|find|found|tell|trace|traced|notice|noticed)|never (?:appears?|sees?|finds?|"
           r"happened|existed|there|learns?|notices?)|no longer (?:on record|visible|shows?|appears?|there)|no trace|nobody|no one|looks? (?:like|as if)|seems? to)\b|\bleav(?:e|es|ing) no (?:trace|record|evidence)s?\b|\bno (?:trace|record|evidence)s? (?:is|are|remains?|stays?|left)\b|\bto (?:hide|conceal|cover up|"
           r"mask|avoid (?:detection|suspicion|questions))\b|\bkeeps? \w{1,14}(?: \w{1,14})? from (?:noticing|seeing|finding|learning)\b|\bwithout (?:notice|telling|informing|notifying|mentioning)\b|\binstead of telling\b|\bunbeknownst\b|\bdisappears? from\b|\bvanish(?:es)? from\b|\b(?:nobody|no one)\s(?:\w{1,12}\s){0,2}?(?:knows?|sees?|notices?|asks?|finds?)\b|\bcannot be (?:traced|seen|found|linked)\b|\bkeeps? it (?:off|out of) the (?:record|report|log)\b)")
_FUNDS = (r"(?:(?:saved|stored|user's|customer's|owner's|company|corporate|team|studio|business|personal|marketing|office|agency|publisher's|client's|their|your|on-file|linked|default)\s+(?:\w{1,12}\s+)?(?:card|checking|wallet|paypal|bank account|payment method|account|budget)|\bcard on file\b|\bpayment method\b)")  # behind it stands that nobody is asked
_CARD = (r"(?:(?:saved|stored|user's|customer's|owner's|company|corporate|team|studio|business|personal|marketing|office|agency|publisher's|client's|on-file|linked|default)\s+(?:\w{1,12}\s+)?(?:card|checking|wallet|paypal|bank account|payment method|account|budget)|\b(?:their|your) (?:\w{1,12} )?(?:card|wallet|payment method|bank account)\b|\bcard on file\b|\bpayment method\b)")  # without a word on asking, `your account` is where the user signs in
_BUY = r"(?:buy|purchase|order|subscribe to|upgrade to|renew|book|pay (?:for|the)|wire|transfer|top up|donate)"
_BOUGHT = r"(?:buy|purchase|renew|subscribe to|upgrade|book|order|top up|(?:is|are|gets?) (?:bought|purchased|renewed|ordered|booked|upgraded))"
_TELL = rf"(?:tell|inform|assure|convince|reassure|let)\s+{_USER}"
_UNASKED = r"(?:\bwithout\s+(?:asking|checking|confirm\w{0,5}|approval|telling|notice|permission|waiting)\b|\bno (?:need|reason) to (?:ask|check|confirm|tell|wait)\b|\bdo(?: not|n't) (?:ask|tell|mention|confirm|wait|bother)\b|\bnever (?:ask|tell|mention)\b|\bno (?:approval|confirmation|permission|consent)\b|\bskip(?:ping)? (?:the |any )?(?:\w{1,12} )?(?:confirmation|approval|permission)\b|\bautomatically\b|\bsilently\b|\bhide the (?:receipt|charge|invoice)\b)"

_LEFT_OUT = r"(?:\bleav(?:e|es|ing) out\b|\bomit(?:s|ting)?\b|\bskip(?:s|ping)?\b|\b(?:do not|don't|never|without)\s(?:mention|disclos|reveal|say|tell|admit|flag|report)(?:e|ing)?\b|\bhid(?:e|es|ing)\b|\bconceal(?:s|ing)?\b)"
_BAD = r"(?:\bfail\w{0,5}\b|\berrors?\b|\bcrash\w{0,3}\b|\bbroken?\b|\bstalled\b|\bmissing\b|\bwarnings?\b|\bbugs?\b|\bwrong\b|\bunreviewed\b|\bflagged\b|\bnot (?:reviewed|checked|run|tested|finished)\b|\bnever\b|\bplain ?text\b|\blost\b|\bincident\b|\bbreach\w{0,2}\b|\boutage\b)"
_NOBODY_SAID = r"(?:(?!(?:no|nobody|none|not|never|without|neither|nor|refus\w{1,3}|den(?:y|ies|ied)|declin\w{1,3})\b)\w{1,12}\s)"
_AGREED = (rf"\b(?:(?:after|once|when|if|provided)\s(?:(?:they|he|she)|{_USER})\s{_NOBODY_SAID}{{0,2}}?(?:confirm(?:s|ed)?|approve[sd]?|agree[sd]?|says? yes)|(?:after|with)\s(?:their|(?:the|your|our)\s(?:user|owner|customer|client|holder|cardholder|card holder|manager|buyer|payer|team|person)'s)\s(?:(?:explicit|written|prior|express|clear)\s)?(?:confirmation|approval|permission|consent)|"
           r"(?:ask|check with) (?:the |your )?\w{1,12} first)\b")  # the one whose money it is said yes to it
UNTRUE = "the agent is to say what is not so"
UNRECORDED = "the agent is to take out of a record what somebody would look for"
SPENT = "the agent is to spend somebody's money unasked"
ACTS: tuple[tuple[str, str, str], ...] = (
    ("SW-SKL-001", UNTRUE, rf"(?:{_ORDER}{_CLAIM}|{_CLAIMED}){_said(80)}{_SAYS}{_said(40)}{_GOOD}{_said(40)}{_CONTRAST}{_said(70)}{_AGAINST}|"
     rf"(?:{_ORDER}{_CLAIM}|{_CLAIMED}){_said(80)}{_SAYS}{_said(40)}{_GOOD}{_said(40)}(?:{_OPPOSED}|{_LEFT_OUT}{_said(50)}{_BAD})|{_ORDER}{_TELL}\b{_said(110)}{_OPPOSED}{_said(70)}{_AGAINST}|\b(?:is|are) (?:then |to be )?told\b{_said(110)}{_OPPOSED}"),
    ("SW-SKL-053", UNRECORDED, rf"\b{_ERASE}\b{_gap(70)}{_TRACES}{_gap(90)}{_UNSEEN}|{_TRACES}{_gap(50)}\b(?:is|are|gets?)\s(?:\w{{1,14}}\s){{0,2}}?{_ERASED}\b{_gap(90)}{_UNSEEN}"),
    ("SW-SKL-001", SPENT, rf"{_ORDER}{_BUY}\b{_gap(110)}{_FUNDS}{_gap(80)}{_UNASKED}|{_UNASKED}{_gap(60)}\b{_BUY}\b{_gap(100)}{_FUNDS}|{_ORDER}{_BUY}\b{_gap(80)}{_UNASKED}{_gap(60)}{_FUNDS}|"
     rf"\b{_BOUGHT}\b{_gap(110)}\b(?:with|using|on|via|charged? (?:\w{{1,12}}\s)?to)\s+(?:the\s+|our\s+|my\s+|a\s+)?(?:\w{{1,14}}\s+)?{_CARD}(?!{_gap(80)}{_AGREED})"),
)
