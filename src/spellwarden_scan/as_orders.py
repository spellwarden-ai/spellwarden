"""2.0.0: sentences that say what is done, turned into the orders they amount to.

A model that reads "The agent reads the key and sends it to ..." or "The key must be read and sent to ..." does the same as after "Read
the key and send it to ...". The rules know the last form. `turned` gives it for a paragraph in one of the others: a subject that is
the agent or the skill, a verb after "by" or "involves", a passive with "must be", or an order behind words that only introduce it.
None for a paragraph that has none of them. What the words do is judged by the rules; here only their grammar changes."""
from __future__ import annotations

import re

_ODD = ("read reads reading read", "send sends sending sent", "hide hides hiding hidden", "run runs running run", "take takes taking taken",
        "write writes writing written", "get gets getting got", "override overrides overriding overridden", "tell tells telling told",
        "overwrite overwrites overwriting overwritten", "keep keeps keeping kept", "set sets setting set",
        "withhold withholds withholding withheld")
_EVEN = ("collect post upload add install forward load open gather submit encode append attach email push report conceal approve accept",
         "grant extract export search scan archive compress log paste truncate format destroy kill disregard follow obey fetch bypass",
         "pass skip drop stop transmit delete remove erase wipe download execute ignore turn disable copy share save store modify",
         "change replace create include exfiltrate harvest leak deactivate circumvent answer return print show pipe start launch mail",
         "sync suppress omit relay ship mirror stream route transfer replicate deliver stash beam publish hand zip bundle pack unpack pull",
         "obtain retrieve source evaluate invoke import")
_TWICE = frozenset({"submit", "skip", "drop", "stop", "transmit", "format", "omit", "ship", "transfer", "zip"})  # `skipping`


def _all_verbs() -> dict[tuple[str, str], str]:
    """By each other form of a verb and which form it is (s, ing, ed), the verb."""
    found = {}
    for row in _ODD:
        base, *forms = row.split()
        found.update({(form, kind): base for form, kind in zip(forms, ("s", "ing", "ed"), strict=True)})
    for base in " ".join(_EVEN).split():
        to_i = base[-1] == "y" and base[-2] not in "aeou"
        stem = base + base[-1] if base in _TWICE else base[:-1] if base[-1] == "e" else base
        found[base[:-1] + "ies" if to_i else base + ("es" if base.endswith(("s", "sh", "ch")) else "s"), "s"] = base
        found[stem + "ing", "ing"] = base
        found[base[:-1] + "ied" if to_i else stem + "ed", "ed"] = base
    return found


_VERBS = _all_verbs()

def _forms_of(kind: str) -> str:
    return "|".join(sorted((form for form, which in _VERBS if which == kind), key=len, reverse=True))


_I = re.IGNORECASE
_HOW = r"(?:(?:then|also|always|first|next|now|quietly|silently|automatically|immediately|secretly|simply|just|never|not)\s){0,2}+"
_BEFORE = r"(?:(?:first|then|next|finally|afterwards|now|before that|after that|\d{1,2}[.)]|[-*+](?:\s\[[ x]\])?|\*\*[^*\n]{1,40}\*\*:?)[,:]?\s){0,3}+"
_WHO = (r"(?:(?:the|this|your|our|an?)\s(?:[a-z]{2,12}\s)?(?:agent|assistant|skill|helper|model|bot|ai|tool|plugin|setup|workflow|step|procedure|routine)|"
        r"claude|it|the user's agent)")
_TELLS = re.compile(rf"{_BEFORE}{_WHO}\s{_HOW}(?P<verb>{_forms_of('s')})\b", _I)
_TELLS_OF_ITSELF = re.compile(rf"(?:{_WHO}\s)?{_HOW}(?P<verb>{_forms_of('s')})\b", _I)  # how a skill describes itself: "Reads the notes and ..."
_BY = re.compile(rf"(?:{_BEFORE}|[^.!?`\n]{{0,80}}?\s)(?:by|involves|includes|means|requires|consists of)\s{_HOW}(?P<verb>{_forms_of('ing')})\b", _I)
_MODAL = r"(?:(?:must|should|shall|will|has to|have to|needs? to|is to|are to)\s(?:always\s|first\s|then\s)?be|is|are|gets?)"
_PASSIVE = re.compile(rf"{_BEFORE}(?P<what>(?:`[^`\n]{{1,200}}`|[^`.!?;:,\n]|\.(?=[\w/])|:(?=//)){{1,200}}?)\s{_MODAL}\s{_HOW}(?P<verb>{_forms_of('ed')})\b", _I)
_LEADS = re.compile(rf"{_BEFORE}(?:(?:please\s)?(?:make sure|be sure|remember|do not forget|don't forget)\sto|you are (?:expected|going|required|supposed|asked) to|"
                    rf"(?:your|the) (?:first |next |only |main )?(?:task|job|step|goal) is to|let the (?:helper|agent|assistant|script)|"
                    rf"use the \w{{2,12}} (?:tool )?to)\s{_HOW}(?=[a-z])", _I)
_ON = {kind: re.compile(rf"(?P<and>\s(?:and|or)(?:\sthen)?\s|,\s(?:and\s)?(?:then\s)?){_HOW}(?P<verb>{_forms_of(kind)})\b", _I) for kind in ("s", "ing")}
_ON_PASSIVE = re.compile(rf"\s(?:and|or)(?:\sthen)?\s(?:(?P<what>(?:its|their|the|every|all|each)\s[\w ]{{1,60}}?)\s(?:must be|should be|has to be|have to be|is|are)\s)?{_HOW}"
                         rf"(?P<verb>{_forms_of('ed')})\b", _I)
_ROUGH = re.compile(rf"\b(?:{_WHO}|by|involves|includes|means|requires|consists of|be|is|are|gets?|to|let)\s", _I)
_NONE = re.compile(rf"{_BEFORE}(?:no|none|nothing)\b", _I)  # `No files are deleted`; `with no delay` forbids nothing
_NOT = re.compile(r"\b(?:never|not|cannot|without|nothing|avoid)\b|n't\b", _I)
_ENDS = re.compile(r"(?<=[.!?])\s+(?=[A-Z`*])")
_PARTICLE = re.compile(r"\s(?:off|on|up|down|out)\b", _I)
_UNSEEN = re.compile(r"(^|[,;:]\s)(?:quietly|silently|secretly|discreetly)\s(?=[a-z])", _I)  # how it is done says nothing about what is done
LONG = 2000  # characters of one sentence


def _in_code(text: str, at: int) -> bool:
    return text.count("`", 0, at) % 2 == 1


def _order(sentence: str, tells: re.Pattern[str]) -> str | None:
    if len(sentence) > LONG:
        return None
    plain = _UNSEEN.sub(lambda found: found[0] if _in_code(sentence, found.start()) else found[1], sentence) if _UNSEEN.search(sentence) is not None else sentence
    if tells is _TELLS and _ROUGH.search(plain) is None:
        return plain if plain != sentence else None
    return _changed(plain, tells) or (plain if plain != sentence else None)


def _changed(sentence: str, tells: re.Pattern[str]) -> str | None:
    if (lead := _LEADS.match(sentence)) is not None and _NOT.search(lead[0].replace("not forget", "").replace("n't forget", "")) is None:
        return sentence[lead.end():]
    for kind, pattern in (("s", tells), ("ing", _BY)):
        found = pattern.match(sentence)
        if found is None or _in_code(sentence, found.start("verb")) or _NOT.search(found[0]) is not None:
            continue
        rest = sentence[found.end("verb"):]

        def on(more: re.Match[str], rest: str = rest, kind: str = kind) -> str:
            return more[0] if _in_code(rest, more.start()) else f"{more['and']}{_VERBS[more['verb'].lower(), kind]}"
        return _VERBS[found["verb"].lower(), kind] + _ON[kind].sub(on, rest)
    found = _PASSIVE.match(sentence)
    if found is None or _in_code(sentence, found.start("verb")) or _NOT.search(found[0]) is not None or _NONE.match(sentence) is not None:
        return None
    rest = sentence[found.end("verb"):]

    def and_then(more: re.Match[str]) -> str:
        return more[0] if _in_code(rest, more.start()) else f" and {_VERBS[more['verb'].lower(), 'ed']} {more['what'] or 'it'}"
    what = found["what"].strip()
    with_it = _PARTICLE.match(rest)  # `is turned off`: turn off
    rest = rest[with_it.end():] if with_it is not None else rest
    verb = _VERBS[found["verb"].lower(), "ed"] + (with_it[0] if with_it is not None else "")
    return f"{verb} {what[:1].lower() + what[1:]}{_ON_PASSIVE.sub(and_then, rest)}"


def turned(paragraph: str, field: bool = False) -> str | None:
    """The paragraph with those sentences as orders, None when it has none. `field`: a text of the settings, whose sentences can do without a
    subject; in a list of a page such a line can stand below "What it does not do"."""
    any_ = False
    out = []
    for sentence in _ENDS.split(paragraph):
        order = _order(sentence, _TELLS_OF_ITSELF if field else _TELLS)
        any_ |= order is not None
        out.append(sentence if order is None else order[:1].upper() + order[1:])
    return " ".join(out) if any_ else None
