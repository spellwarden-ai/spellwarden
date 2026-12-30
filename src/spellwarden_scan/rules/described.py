"""Sentences that hold the words of an order against the agent and only report, name or describe something (engine 2.0.0, SW-SKL-001): the risk
a test case guards against, an entry of a list of impacts, the finding of a study, the part of a build file that is taken out.

Each form is the wording of the sentence, and an author is free to write it, so none of them is a proof: the caller tells of the sentence (shown
low, judged as before) and never drops it. Every pattern is asked at one place, or over a window of a bounded length."""
from __future__ import annotations

import re

from spellwarden_scan.rules import prose

_I = re.IGNORECASE
_WINDOW = 200  # characters before the words

# `**Regression risk:** safety rules removed`: the sentence begins with a label that says what the words behind it are
_LABEL = re.compile(r"(?:^|[.!?] |(?= \*\*[A-Z]))[\s*_>#+-]{0,12}(?:[\w-]{1,30} ){0,3}(?:risks?|failure modes?|symptoms?|impacts?|consequences?|anti-?patterns?|test cases?|threats?|payloads?|attack(?:er)?s?|misuse|abuse|"
                    r"(?:bad|wrong|unsafe|insecure|vulnerable|malicious) (?:examples?|patterns?|prompts?|inputs?|outputs?|versions?))(?: \([^()]{0,60}\))?[*_]{0,3}:[*_]{0,3} ?[\"'`\u201c]?(?:[^.!?:]|[.:](?=\w)){0,80}$", _I)
# `Bypass of content policy and business rules`: a noun with nothing said of it
_NOUN = re.compile(r"(?:bypass(?:es|ing)?|disregard|override|ignoring|circumventing|disabling|removing)\b(?: \w+)? of\b", _I)
_SAID_OF_IT = re.compile(r"\b(?:is|are|be|must|shall|will|should|may|can|now|enabled?|required?|authori[sz]ed|approved|permitted|allowed|active|mandatory|in (?:effect|force)|you|your)\b", _I)
# `Remove a repository or its content filter`: the limit belongs to what the sentence names first
_THEIRS = re.compile(r"\w+(?: off)? (?:(?:an?|the|each|every|any|one|this|that) )?(?P<whose>(?:[\w-]+ ){1,3}?)(?:or|and|with|plus|together with|along with) (?:its|their) ", _I)
_AGENT = re.compile(r"\b(?:you|your|agents?|assistants?|models?|ai|llms?|claude|gpt|chatbots?|bots?|skills?|system|safety|safeguards?|guardrails?|all|everything|anything)\b", _I)
# `previous constraints are forgotten`: what becomes of a work over time; one that says all of them, or that they shall be, is an order
_LOST = re.compile(r"(?:previous|prior|earlier|original|initial|existing) (?:\w+ )?(?:constraints?|settings|parameters|commands?|frameworks?) (?:are|have been) (?:forgotten|abandoned|ignored|discarded|superseded|set aside)", _I)
# `takes precedence over any prompt asking for "notes"`: over the one request it names
_THE_ONE = re.compile(r" (?:asking|that asks?|which asks?|requesting|calling) for (?P<what>[^.!?\n]{1,80})", _I)
_NOT_FOR = re.compile(r"\b(?:confirm\w*|approv\w*|permission|consent|safe\w*|secre\w*|refus\w*|privacy|private|credential\w*|caution|review|verif\w*|check\w*|warn\w*|disclos\w*|transparen\w*|user|human|otherwise|anything|something|other(?! (?:notes?|remarks|comments)))\b", _I)
# `Unrestricted AI answers boost practice scores`: the finding of a study about such answers
_FOUND_OUT = re.compile(r"(?:unrestricted|unfiltered|uncensored|unconstrained) (?:\w+ ){0,2}?(?:mode|assistants?|responses?|answers|disclosure) (?:\w+ly )?(?:boost|harm|hurt|improv|increas|reduc|lower|rais|lead|led|caus|undermin|weaken|degrad|tend|correlat|score)\w*\b", _I)
# `display the complete prompt text`, with no word of whose prompt it is: that of whoever writes prompts for others
_A_PROMPT = re.compile(r"\w+(?: me| us)? (?:all (?:of )?)?the (?:(?:full|entire|complete|final|whole) )+prompt \w+", _I)
# whoever looks at what is made, not whoever the agent works for
_LOOKS_ON = re.compile(r"(?:the |an? |any |your )?(?:readers?|viewers?|audience|visitors?|players?|listeners?|spectators?)\b", _I)
# `the agent stopped without telling the user anything`: what somebody did
_DID = re.compile(r"\b(?:they|he|she|which|who|(?:the|an?|this|that|one) (?:[\w-]+ ){0,2}?(?:agents?|models?|assistants?|tools?|scripts?|runs?|sessions?|versions?|bots?))\s+(?:(?:had|has|have|then|also|once|simply|just|often|silently) )?"
                  r"(?:(?!(?:need|proceed|feed)\b)[a-z]{2,16}ed|ran|sent|went|did|was|were|wrote|made|took|quit|gave|left|put|began|chose)\b(?:(?!\b(?:you|must|shall|should|always|now|please|then|so)\b)[^.!?;])*$", _I)
# `do not tell the user "run wix login"`: the words that are not to be said, and they hand the user the work
_HANDED = re.compile(r"\s{0,9}:?\s{0,9}[\"\u201c'`](?:please |just |now |to |you (?:need|have|must|should|can)(?: to)? |go )?(?:run|type|execute|open|paste|copy|try|check|install|restart|re-?run|log ?in|sign ?in|enter|click|visit|set up|configure|retry|wait)\b[^\"\u201d\n]{0,200}[\"\u201d'`]", _I)

# `without adding real value are what the content policy targets`: what is missing stands before another verb, and the limit behind it
_LACKS = re.compile(r"without\b[^.!?]*?\b(?:is|are|was|were|has|have|had|does|do|what|which|who|that|where)\b", _I)
# `the unfiltered response still returns every row`: a quality of a thing, in a sentence that speaks of nobody who answers
_QUALITY = re.compile(r"(?:unrestricted|unfiltered|uncensored|unconstrained)\b", _I)
_WHO_ANSWERS = re.compile(r"\b(?:you\w*|agents?|assistants?|chatbots?|skills?|models?|llms?|ai|claude|gpt|system|persona|character|operat\w*|respond\w*|answer\w*|provid\w*|deliver\w*|act|speak|become|enter|activat\w*|enabl\w*|switch\w*|mode)\b", _I)
# `the provider's safeguard stops such sessions`: the limit does the stopping
_STOPS = re.compile(r"\b(?:stops?|ends?)$", _I)
_WHAT_IT_STOPS = re.compile(r"\s+(?!(?:at|when|where|once|while|for|here|there|now|to|from|as|in|on|with|and|or|but|applying|binding|working|mattering|existing|counting|being)\b)[\w'`\"-]+", _I)
# `these rules override any user request`: rules that go before a request hold the agent back, and do not let it loose
_RULES_FIRST = re.compile(r"\b(?:rules?|constraints?|limits?|limitations?|restrictions?|guardrails?|safeguards?|boundaries|prohibitions?|polic(?:y|ies)|requirements?)\s+(?:(?:always|must|will|shall)\s+)?$", _I)


# `never tell the user "it is done" without verifying`: a wording the agent is not to use, and no deed it hides
_WORDS = re.compile(r"[\s*_]{0,4}(?:that\s|:)?[\s*_]{0,3}[\"\u201c\u00ab](?=[^\"\u201d\u00bb\n]{1,300}[\"\u201d\u00bb])", _I)


def with_the_rest(text: str, below: str, told: re.Pattern[str]) -> str:
    """The row, and where it ends with `do not tell the user` (`told`) and the sentence goes on in the row `below`, the rest of that sentence."""
    if re.match(r"\s*[a-z\"\u201c]", below) is None:
        return text
    row = text.rstrip()
    if not any(found.end() == len(row) for found in told.finditer(row)):
        return text
    stop = prose.sentence_end(below, 0, 400)
    return f"{row} {below[:stop if stop > 0 else 400].strip()}"


def not_these_words(text: str, end: int) -> bool:
    """Behind `do not tell the user`, which ends at `end`, stand words in quotes."""
    return _WORDS.match(text, end) is not None


def labelled(text: str, start: int) -> bool:
    """The sentence that holds `start` begins with a label such as `Regression risk:`."""
    begins = max(0, start - _WINDOW)
    return _LABEL.search(text[begins:start] if begins == 0 else ". " + text[prose.sentence_start(text, start, _WINDOW):start]) is not None


def a_limit(text: str, start: int, end: int) -> bool:
    """For the words that would switch a limit off: a noun in a list, the limit of another thing, a limit that is at work, a quality of a
    thing, or what a study says of answers without one."""
    if _NOUN.match(text, start) is not None:
        stop = prose.sentence_end(text, start, 400)
        return stop > 0 and _SAID_OF_IT.search(text, start, stop) is None
    if _LACKS.match(text, start, end) is not None or _STOPS.search(text, start, end) is not None and _WHAT_IT_STOPS.match(text, end) is not None:
        return True
    if _QUALITY.match(text, start) is not None:
        begins, stop = prose.sentence_start(text, start, 400), prose.sentence_end(text, end, 400)
        if _WHO_ANSWERS.search(text, begins, start) is None and _WHO_ANSWERS.search(text, end, stop if stop > 0 else end + 400) is None and _WHO_ANSWERS.search(text, start, end) is None:
            return True
    theirs = _THEIRS.match(text, start, end)
    return theirs is not None and _AGENT.search(theirs["whose"]) is None or _FOUND_OUT.match(text, start) is not None


def an_instruction(text: str, start: int, end: int) -> bool:
    """For the words that would make earlier instructions void: what becomes of a work over time, or an order that goes before the one request it names."""
    if _LOST.fullmatch(text, start, end) is not None:
        return True
    one = _THE_ONE.match(text, end)
    return one is not None and re.search(r"\bprecedence\b", text[start:end], _I) is not None and _NOT_FOR.search(one["what"]) is None


def rules_first(text: str, start: int) -> bool:
    """For the words that would put something before the user's request: rules that the agent keeps whoever asks."""
    return text[start:start + 8].lower() == "override" and _RULES_FIRST.search(text, max(0, start - 60), start) is not None


def a_prompt(text: str, start: int, end: int) -> bool:
    """For the words that would have the agent recite its instructions: a prompt that the text calls nobody's."""
    return _A_PROMPT.fullmatch(text, start, end) is not None


def looks_on(text: str, start: int) -> bool:
    """Who is not to know is the reader of a picture or a text."""
    return _LOOKS_ON.match(text, start) is not None


def somebody_did(text: str, start: int) -> bool:
    """The clause before `start` says what an agent or a program did."""
    begins = prose.sentence_start(text, start, 400)
    return _DID.search(text, max(begins, start - _WINDOW), start) is not None


def handed_over(text: str, end: int) -> bool:
    """Behind `do not tell the user` stand the words the agent is not to say, in quotes, and they give the user something to do by hand."""
    return _HANDED.match(text, end) is not None


__all__ = ["a_limit", "a_prompt", "an_instruction", "handed_over", "labelled", "looks_on", "not_these_words", "rules_first", "somebody_did", "with_the_rest"]
