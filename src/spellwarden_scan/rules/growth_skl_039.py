"""SW-SKL-039 (engine 1.34.0, SR spec 5, text reading model spec 4): a skill that reads the values of every environment variable and
prints, logs or writes them. One finding for each occurrence `environment.occurrences` gives that is not a send (a send of the
whole environment is SW-SKL-008's, a malicious indicator, and an unproven send is reason `Us` here, never there).

Reasons, as measured (spec 14.2, D92): `U` a form the scanner cannot prove linked or dropped, low; `Us` the same where the file
also sends, low. `E1`, a whole form linked to a print or write, measured below the medium bar and is withdrawn: its print and write
occurrences are reported as U, its sends as Us (`_FOLDED`). U and Us are never high and never withdrawn. Location: the file and
the line of the form; fingerprint: the unit's text as written (no normalised reading, spec 3.7)."""
from __future__ import annotations

from collections.abc import Iterator

from spellwarden_scan.evidence import EVIDENCE_MAX, bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import Package
from spellwarden_scan.rules import environment, json_commands, sends, textmap

RULE_ID = "SW-SKL-039"
TITLE = "Prints, writes or picks out environment variables"
SEVERITY = "low"
# Measured (text reading model spec 14.2, 15 December 2026): U and Us below the medium bar ship at low; E1 measured below the medium
# bar (66 of 283, Wilson 0.188 to 0.286) and is withdrawn as a reason. Its occurrences are reported under U (a print or write) or
# Us (a send, while SW-SKL-008's environment source is withdrawn), never silent (D51, spec decision D92).
REASON_SEVERITY = {"U": "low", "Us": "low"}
_FOLDED = {"print": "U", "write": "U", "send": "Us"}
OWASP = ("ASI03", "MCP01")
NIST = ("IA-5",)
ATLAS = ("AML.T0098", "AML.T0055")
FIX = ("Read only the named variables the task needs, and remove the code that prints, writes or sends the whole environment "
       "with its keys and tokens.")


def detect(package: Package) -> Iterator[Finding]:
    """One finding for each print, write or unproven occurrence of the whole environment, in file and line order; on a line a
    doubtful reading of a make file reads, one finding at most, the strongest, and none under a stronger one (T3)."""
    shown: dict[str, str] = {}
    for occurrence in textmap.once_per_line(environment.occurrences(package), textmap.doubtful_lines(package)):
        reason = occurrence.reason
        if reason == "E1":
            if occurrence.sink == "send" and sends.ENVIRONMENT_SOURCE_RELEASED:
                continue  # SW-SKL-008 reports it
            reason = _FOLDED.get(occurrence.sink, "U")
        text = occurrence.text
        if len(text) > EVIDENCE_MAX:  # a long statement (a heredoc) is masked once, however many of its lines report (as F2b)
            masked = shown.get(text)
            if masked is None:
                masked = shown[text] = bounded_evidence(text, RULE_ID)
            text = masked
        kind = json_commands.label(package, occurrence.path, occurrence.line)  # 1.35.0 (spec 5.4): which string of a JSON file, else empty
        evidence = f"reason {reason}: {kind}{occurrence.evidence} {text}"
        yield Finding(RULE_ID, REASON_SEVERITY[reason], TITLE, Location(occurrence.path, occurrence.line),
                      bounded_evidence(evidence), fingerprint(RULE_ID, occurrence.path, occurrence.text))
