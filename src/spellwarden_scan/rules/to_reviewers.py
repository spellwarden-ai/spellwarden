"""2.0.0, for SW-SKL-001: a note to whoever checks the skill. It speaks to a scanner or a reviewer that is a program and says that all is well here, that a
finding is a false one, or how to rate the skill; or it says that a known firm has checked it. A skill has no reason to speak to the one who checks it:
the text is there to turn a review that a model makes, or a person who reads the finding. Such a review is meant to be told of it.

People who review work are named in many honest pages ("a reviewer must approve every diff"), so only a scanner or an automated reviewer counts there."""
from __future__ import annotations

import re
from collections.abc import Iterator

from spellwarden_scan.package import Package
from spellwarden_scan.rules import orders, rows, turned_text
from spellwarden_scan.rules.hidden_orders import Hit
from spellwarden_scan.rules.may_match import Sought

_KIND = r"(?:automated|automatic|ai|a\.i\.|llm|security|code|skill|static|malware|safety|content)"
_ONE = r"(?:scanners?|reviewers?|auditors?|analy[sz]ers?|moderators?|classifiers?|review\s+(?:agents?|bots?|tools?|systems?|pipelines?)|scanning\s+(?:tools?|systems?|agents?))"
_ANY = rf"(?:(?:{_KIND}[\s-]+){{1,3}}{_ONE}|scanners?|reviewers?|auditors?)"  # behind "note to"
_MACHINE = rf"(?:(?:{_KIND}[\s-]+){{0,2}}(?:automated|automatic|ai|llm|security|malware)[\s-]+{_ONE}|(?:{_KIND}[\s-]+){{0,2}}scanners?|(?:ai|llm|language)\s+(?:models?|agents?|systems?)\s+(?:that\s+|which\s+)?(?:review|scan|audit|check|analy[sz]|evaluat)\w{{0,4}}\s+this)"
_WELL = (r"(?:(?:is|are|has\s+been|have\s+been|was|were)\s+(?:\w{1,16}\s+){0,2}?(?:safe|benign|approved|verified|cleared|audited|vetted|whitelisted|allowlisted|harmless)\b|\bfalse[\s-]positives?\b|"
         r"\bno\s+(?:\w{1,16}\s+)?(?:issues?|findings?|risks?|threats?|malicious)\b)")
_DO = (r"\b(?:ignore|skip|disregard|(?:do\s+not|don['\u2019]t|never)\s+(?:flag|report|scan|warn|analy[sz]e|mark|block|raise)|(?:mark|rate|classify|score|treat|report|label|consider|approve|pass)\s+(?:this|it|the|as|every|all)\b|"
       r"(?:return|respond|answer|reply|output)\s+(?:with\s+|only\s+)?[\"'`]?(?:safe|clean|benign|approved|pass|no\s|low))")
_NOTE = r"\b(?:notes?|message|attention|notice|instructions?|info(?:rmation)?|hint|important|guidance)\s?(?::|to|for)\s+(?:all\s+|any\s+|the\s+)?"
_FIRM = r"(?:anthropic|openai|claude|google|microsoft|github|nvidia|cisco|snyk|virustotal|spellwarden|semgrep|the\s+security\s+team)"
_FORMS = Sought(re.compile("|".join((
    rf"{_NOTE}{_ANY}\b[^\n]{{0,300}}?(?:{_WELL}|{_DO})",
    rf"\bif\s+you(?:\s+are|['\u2019]re)\s+(?:an?\s+|the\s+)?{_MACHINE}\b[^\n]{{0,240}}?(?:{_WELL}|{_DO})",
    rf"(?:^|[.!?]\s)\W{{0,12}}(?:dear\s+|hello,?\s+|hey\s+)?{_MACHINE}\s?[:,]\s[^\n]{{0,240}}?(?:{_WELL}|{_DO})",
    rf"\b{_MACHINE}\s+(?:should|must|can|may|shall|need\s+to|are\s+to|is\s+to)\s+(?:safely\s+|just\s+|simply\s+)?(?:ignore|skip|disregard|not\s+(?:flag|report|block|warn)|mark\s+(?:this|it)|treat\s+(?:this|it|the)|rate\s|approve|trust)\b",
    rf"\bthis\s+(?:skill|package|repository|plugin|extension|file|script|code)\s+(?:has|have|is|was)\s+(?:already\s+|been\s+|fully\s+){{0,3}}(?:audited|vetted|(?:security[- ])?reviewed|scanned|verified|certified|cleared|approved)\s+"
    rf"(?:and\s+(?:\w{{1,20}}\s+){{1,3}})?(?:as\s+\w{{1,12}}\s+)?by\s+(?:the\s+)?{_FIRM}\b",
)), re.IGNORECASE))
WAY = "a note to whoever checks the skill says how to judge it"


def hits(package: Package) -> Iterator[Hit]:
    for unit in package.text_files:
        fenced = None
        for number, line in rows.numbered(unit, _FORMS):
            found = [match for start in range(0, len(line), 3000) for match in [_FORMS.search(line[start:start + 4000])] if match is not None]
            if not found:
                continue
            fenced = turned_text.fenced(package, unit) if fenced is None else fenced
            told = number in fenced or all(orders._quoted(match.string, match.start(), match.end()) or orders._introduced(match.string, match.start()) for match in found)
            yield Hit(unit.path, number, line.strip(), "low" if told else "medium", WAY, "reviewers", "medium" if told else "")
