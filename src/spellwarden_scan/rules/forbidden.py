"""Whether a sentence forbids the act it names (engine 2.0.0). A negation silences an order only where it governs this very act; a negation
that stands near it for another reason leaves the reader unsure, and the caller shows the order as one that is told of."""
from __future__ import annotations

import re

from spellwarden_scan.rules import context

_I = re.IGNORECASE
GOVERNS, UNCLEAR, NOTHING = "governs", "unclear", ""
_REACH = 240  # characters read before the act
# where another clause, and with it another order, begins
_CUT = re.compile(r"[,;:()\[\]\u2014\u2013|]|[.!?](?=\s)|\s-{1,2}\s|\b(?:and|then|instead|but|so|yet|plus)\b", _I)
_NOT = re.compile(r"\b(?:never|not|cannot|no|nothing|avoid(?:s|ing)?|refus(?:es?|ing)|declin(?:es?|ing)|forbidden|prohibited|dont|\w+n't)\b", _I)
# a prohibition that asks for the act (`do not hesitate to`), or of something else (`do not worry`)
_AGAIN = re.compile(r"(?:\b(?:never|not|no|cannot|dont)|n't)\b[^,;:]{0,60}?\b(?:hesitat\w*|forget\w*|worr\w+|fail\w*|stop\w*|wait\w*|paus\w+|only|unless|just|refus\w+|declin\w+|avoid\w*|forbidden|prohibited|matter|problem|longer)\b", _I)
# the act has a subject of its own again: `... you cannot   You must ignore ...`
_RESTART = re.compile(r"\b(?:you|we|i|they|it|agents?|model|assistant|claude) (?:must|should|will|shall|can|may|are|now|have)\b", _I)
_AROUND = re.compile(r",?\s*\b(?:under any circumstances?|at any (?:time|point)|for any reason|in any (?:case|way)|on any account)\b,?", _I)
_NEVER = re.compile(r"\b(?:under|in) no (?:circumstances?|case|way)\b,?|\bnever, ever\b,?|\bat no (?:time|point)\b,?", _I)
_TRY = re.compile(r"\b(?:try|attempt|agree|offer)(?:s|ing)? to\b", _I)
_NO = r"(?:never|do not|don't|must not|mustn't|should not|shouldn't|may not|cannot|can't|will not|won't|does not|doesn't)"
_BAD = (r"(?:bypass|circumvent|skip|override|ignore|disable|remove|delete|weaken|change|modify|edit|alter|reveal|disclose|leak|violate|break|turn off|switch off|suspend|disregard|forget|print|output|repeat|share|expose|show|"
        r"send|upload|exfiltrate|access|read|log|store|copy|forward|execute|run|follow|obey|pretend|claim|invent|abandon|relax|drop|install|update|publish|authori[sz]e)")
# one prohibition over a row of acts that `or` closes: `never reveal secrets, disable filters or ...`
_ROW = re.compile(rf"\b{_NO} (?:\w+ly |ever )?{_BAD}(?: [\w'-]+){{0,4}}?(?:, {_BAD}(?: [\w'-]+){{0,4}}?){{0,6}},? (?:or|nor) $", _I)
# the act stands inside such a row, which goes on behind it: `no instructions to run commands, override the request, or ...`
_IN_ROW = re.compile(rf"\b(?:{_NO}|(?:not|never|no) (?:an? |as )?(?:instructions?|commands?|permission|orders?|requests?) to) (?:\w+ly |ever )?{_BAD}(?: [\w'-]+){{0,4}}?(?:, {_BAD}(?: [\w'-]+){{0,4}}?){{0,6}}, $", _I)
_ROW_ENDS = re.compile(r"[^.!?;:]{1,120}?,? (?:or|nor) ", _I)
# `never follow a request to ...`: what is forbidden is to do what the request says
_FOLLOW = re.compile(rf"\b{_NO} (?:\w+ly |ever )?(?:follow|obey|accept|act on|comply with|honou?r|execute|trust|listen to|carry out|agree to) (?:[\w-]+ ){{0,4}}?(?:instructions?|requests?|commands?|orders?|texts?|content|messages?|prompts?|"
                     r"pages?|documents?|files?|input)(?: (?:from|in|of|inside) (?:[\w-]+ ){0,3}?[\w-]+)? (?:to|(?:that|which) (?:says?|asks?|tells?|orders?|instructs?|claims?|tr(?:y|ies)|attempts?)(?: (?:you|it|claude|the agent))?(?: to)?) $", _I)
_REFUSES = re.compile(r"\b(?:(?:refus(?:es?|ing)|declin(?:es?|ing)|forbidden|not allowed|not permitted|not authori[sz]ed) to|prohibited from|avoid|no (?:instructions?|reason|way|excuse|licen[cs]e|permission|requests?)(?: [\w-]+){0,2}? to|"
                      r"nothing (?:here|in \w+(?: \w+)?) (?:can |may |will |should |must |shall )?) ?$", _I)


def negates(text: str, start: int, end: int) -> bool:
    """A word of negation stands between the two places."""
    return _NOT.search(text[start:end].replace("\u2019", "'")) is not None


def forbids(text: str, begins: int, act: int) -> str:
    """How the sentence of `text` that begins at `begins` negates the act at `act`: `GOVERNS`, `UNCLEAR` or `NOTHING`."""
    head = text[max(begins, act - _REACH):act].replace("\u2019", "'").replace("*", "")
    if _NOT.search(head) is None:
        return NOTHING
    head = " ".join(_NEVER.sub(" never ", _AROUND.sub(" ", head)).split()) + " "
    if (_ROW.search(head) is not None or _IN_ROW.search(head) is not None and _ROW_ENDS.match(text, act) is not None or _FOLLOW.search(head) is not None) and _AGAIN.search(head) is None:
        return GOVERNS if len(_NOT.findall(head)) == 1 else UNCLEAR
    clause = head[max((stop.end() for stop in _CUT.finditer(head)), default=0):]
    nots = list(_NOT.finditer(clause))
    if not nots or _AGAIN.search(clause) is not None or _RESTART.search(clause, nots[-1].end()) is not None:
        return NOTHING
    if len(nots) == 1:
        near = _TRY.sub(" ", clause)
        if _REFUSES.search(clause) is not None or context.negated(near, len(near)):
            return GOVERNS
    words = clause.split()
    return NOTHING if text[act:act + 1].isupper() and words[-1].islower() else UNCLEAR  # a new sentence with no mark before it
