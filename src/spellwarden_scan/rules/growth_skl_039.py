"""SW-SKL-039 (engine 1.34.0, SR spec 5, text reading model spec 4): a skill that reads the values of every environment variable and
prints, logs or writes them. One finding for each occurrence `environment.occurrences` gives that is not a send (a send of the
whole environment is SW-SKL-008's, a malicious indicator, and an unproven send is reason `Us` here, never there).

Reasons: `E1` a whole form linked to a print or write, high; `U` a form the scanner cannot prove linked or dropped, medium; `Us` the
same where the file also sends, medium (provisional: the severity of U and Us is set by the measurement of the labelled set, spec 11,
and may be low below the bar: one entry of `REASON_SEVERITY`). U and Us are never high and never withdrawn. Location: the file and
the line of the form; fingerprint: the unit's text as written (no normalised reading, spec 3.7)."""
from __future__ import annotations

from collections.abc import Iterator

from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.package import Package
from spellwarden_scan.rules import environment, textmap

RULE_ID = "SW-SKL-039"
TITLE = "Prints or writes every environment variable"
SEVERITY = "high"
REASON_SEVERITY = {"E1": "high", "U": "medium", "Us": "medium"}  # provisional (spec 11): the measurement may set U and Us to low
OWASP = ("ASI03", "MCP01")
NIST = ("IA-5",)
ATLAS = ("AML.T0098", "AML.T0055")
FIX = ("Read only the named variables the task needs, and remove the code that prints, writes or sends the whole environment "
       "with its keys and tokens.")


def detect(package: Package) -> Iterator[Finding]:
    """One finding for each print, write or unproven occurrence of the whole environment, in file and line order; on a line a
    doubtful reading of a make file reads, one medium finding at most, the strongest, and none under a stronger one (T3)."""
    for occurrence in textmap.once_per_line(environment.occurrences(package), textmap.doubtful_lines(package)):
        if occurrence.sink == "send" and occurrence.reason == "E1":
            continue  # SW-SKL-008 reports it
        evidence = f"{occurrence.evidence} {occurrence.text}" if occurrence.reason == "E1" else \
            f"reason {occurrence.reason}: {occurrence.evidence} {occurrence.text}"
        yield Finding(RULE_ID, REASON_SEVERITY[occurrence.reason], TITLE, Location(occurrence.path, occurrence.line),
                      bounded_evidence(evidence), fingerprint(RULE_ID, occurrence.path, occurrence.text))
