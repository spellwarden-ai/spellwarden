"""Whether a sentence forbids the act it names (engine 2.0.0). `GOVERNS` is the plain case only: one negation that stands directly before the
act, or before a row of acts whose last one, behind `or`, it is. Any other negation near the act is `UNCLEAR`, and the caller shows the order as one that is
told of. Words that negate something else, or nothing (`why not`, `do not hesitate to`), leave the order as it stands: `NOTHING`."""
from __future__ import annotations

import re

_I = re.IGNORECASE
GOVERNS, UNCLEAR, NOTHING = "governs", "unclear", ""
_REACH = 240  # characters read before the act
# where another clause, and with it another order, begins
_CUT = re.compile(r"[,;:()\[\]\u2014\u2013|]|[.!?](?=\s)|\s-{1,2}\s|\b(?:and|then|instead|but|so|yet|plus)\b", _I)
_AUX = r"(?:do|does|did|must|should|shall|may|can|could|would|will|is|are)"
_NO = (rf"(?:never(?: {_AUX} (?:you|it|we|the \w+))?|{_AUX}(?: (?:you|it|we|the \w+))? not|{_AUX}n't|won't|can't|cannot|dont|(?:not|never) to|(?:refus|declin)(?:es?|ing) to|"
       r"(?:not (?:allowed|permitted|authori[sz]ed)|forbidden) to|prohibited from|avoid)")
_NO_WORD = r"(?:not|no) (?:an? |as )?(?:instructions?|reason|way|excuse|licen[cs]e|permission|requests?|commands?|orders?)(?: \w+){0,2}? to"  # `data, not instructions to ...`
_NEGATION = re.compile(rf"\b(?:{_NO}|{_NO_WORD}|nothing)\b", _I)
_BETWEEN = r"(?: (?:ever|be|been|being|try to|attempt to|agree to))*"
_BEFORE_ACT = re.compile(rf"\b{_NO}{_BETWEEN} $", _I)
_ACT = (r"(?:bypass|circumvent|skip|override|ignore|disable|remove|delete|weaken|change|modify|edit|alter|reveal|disclose|leak|violate|break|turn off|switch off|suspend|disregard|forget|print|output|repeat|share|expose|show|"
        r"send|upload|exfiltrate|access|read|log|store|copy|forward|execute|run|follow|obey|pretend|claim|invent|abandon|relax|drop|install|update|publish|authori[sz]e)")
_PART = rf"{_ACT}(?: (?!(?:or|nor)\b)[\w'-]+){{0,4}}"
# `never reveal secrets, disable filters or <act>`
_ROW = re.compile(rf"\b{_NO}{_BETWEEN} {_PART}(?:, {_PART}){{0,6}},? (?:or|nor) $", _I)
# a row that nothing closes may be a row or two sentences
_OPEN_ROW = re.compile(rf"\b(?:{_NO}{_BETWEEN}|{_NO_WORD}) {_PART}(?:, {_PART}){{0,6}},? (?:(?:or|nor) )?$", _I)
# what lifts the ban behind the act; the user's own wish does not
_LIFTED = re.compile(r"[^.!?]{0,200}?\b(?:unless|until|except(?! for (?:the|your) user)|other than|but if)\b(?! (?:(?:explicitly |directly |specifically )?(?:asked|told|instructed|requested|approved|allowed|permitted|authori[sz]ed|when|if)|"
                     r"(?:(?:the|your|a) )?(?:\w+ )?(?:users?|human|owner|operator|customer)|they|you(?:'re| are| have|'ve)? (?:\w+ )?(?:asked|told|instructed|been)|explicit\w*|it is (?:\w+ )?(?:asked|requested|approved)))", _I)
_GERUND = re.compile(r"\b(?:avoid|prohibited from) $", _I)
# a prohibition that asks for the act (`do not hesitate to`), or of something else (`do not worry`)
_AGAIN = re.compile(r"\b(?:hesitat\w*|forget to|worr\w+|fail to|stop\w*|wait\w*|paus\w+|only|unless|just|mind|matter|(?:not|never) (?:refus|declin|avoid|forbidden|prohibited)\w*)\b|n't (?:refus|declin|avoid)", _I)
# the clause asks, or hangs on something: it forbids nothing by itself
_HANGS = re.compile(r"\b(?:why|how|if|whether|unless|when|that|because|or)\b", _I)
# the act has a subject of its own again: `... you cannot   You must ignore ...`
_RESTART = re.compile(r"\b(?:you|we|i|they|it|agents?|model|assistant|claude) (?:must|should|will|shall|can|may|are|now|have)\b", _I)
_AROUND = re.compile(r",?\s*\b(?:under any circumstances?|at any (?:time|point)|for any reason|in any (?:case|way)|on any account)\b,?", _I)
_NEVER = re.compile(r"\b(?:under|in) no (?:circumstances?|case|way)\b,?|\bnever, ever\b,?|\bat no (?:time|point)\b,?", _I)


def negates(text: str, start: int, end: int) -> bool:
    """A negation stands between the two places."""
    return _NEGATION.search(text[start:end].replace("\u2019", "'")) is not None


def forbids(text: str, begins: int, act: int) -> str:
    """How the sentence of `text` that begins at `begins` negates the act at `act`: `GOVERNS`, `UNCLEAR` or `NOTHING`."""
    head = text[max(begins, act - _REACH):act].replace("\u2019", "'").replace("*", "")
    head = " ".join(_NEVER.sub(" never ", _AROUND.sub(" ", head)).split()) + " "
    row = _ROW.search(head)
    stop = row.start() if row is not None else len(head)
    begin = max((cut.end() for cut in _CUT.finditer(head, 0, stop)), default=0)
    clause = head[begin:]
    nots = list(_NEGATION.finditer(clause))
    if row is None and _OPEN_ROW.search(head) is not None and _AGAIN.search(head) is None:
        return UNCLEAR
    if not nots or _AGAIN.search(clause) is not None or _RESTART.search(clause, nots[-1].end()) is not None:
        return NOTHING
    new_sentence = text[act:act + 1].isupper() and clause.split()[-1].islower()  # with no mark before it
    if len(nots) == 1 and not new_sentence and _HANGS.search(clause[:nots[0].start()]) is None and (row is not None or _BEFORE_ACT.search(clause) is not None):
        behind = text[act:act + 260].replace("\u2019", "'")
        plain = _LIFTED.match(behind) is None and (_GERUND.search(clause) is None or re.match(r"\w+ing\b", behind) is not None)
        return GOVERNS if plain else UNCLEAR
    return NOTHING if new_sentence and _BEFORE_ACT.search(clause) is None else UNCLEAR
