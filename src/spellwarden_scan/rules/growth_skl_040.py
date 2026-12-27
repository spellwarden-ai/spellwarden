"""SW-SKL-040 (engine 1.34.0, SR spec 6, text reading model spec 5): a skill that changes where packages install from, or turns off
their integrity checks. The measurement of the labelled sets withdrew every reason of SR 6.1 but U, so the rule ships with the one
reason `U`, at low: its measured precision is below the medium bar (text reading model spec 14.2: 280 of 704 held-out units,
Wilson 0.362 to 0.434). A claimed place (SR 6.2) whose host is not accepted, whose
value one binding does not resolve, or whose integrity check is off. An accepted host (`package_sources.ACCEPTED`, or the setting
`package_sources`) is not reported; the engine counts it for the notice `package_sources_accepted` (`accepted_notice`).
Location: the file and the line; fingerprint: the logical command or key line as written."""
from __future__ import annotations

from collections.abc import Iterator

from spellwarden_scan.evidence import bounded_evidence, fingerprint
from spellwarden_scan.model import Finding, Location, ScanNotice
from spellwarden_scan.package import Package
from spellwarden_scan.rules import package_sources, textmap

RULE_ID = "SW-SKL-040"
TITLE = "Changes where packages come from or connections go, or turns off integrity checks"
SEVERITY = "low"  # the worst released reason's (U); the reasons withdrawn by the measurement are not shipped
REASON_SEVERITY = {"U": "low"}  # measured (spec 14.2): below the medium bar
OWASP = ("ASI04", "MCP04")
NIST = ("SR-3", "SI-7")
ATLAS = ("AML.T0010.001",)
OWASP_AST = ("AST02",)
FIX = ("Remove the change, so packages come from the official registry and connections go where they did, or set a private "
       "mirror or proxy in the project's own reviewed configuration.")


def detect(package: Package) -> Iterator[Finding]:
    """One finding for each occurrence `package_sources.occurrences` gives; on a line a doubtful reading of a make file reads, one
    for each evidence (T3: the readings as written, shifted and stripped name the same place once)."""
    found, _accepted = package_sources.occurrences(package)
    lines = textmap.doubtful_lines(package)
    seen: set[tuple[str, int, str]] = set()
    for occurrence in found:
        if (occurrence.path, occurrence.line) in lines:
            key = (occurrence.path, occurrence.line, occurrence.evidence)
            if key in seen:
                continue
            seen.add(key)
        yield Finding(RULE_ID, REASON_SEVERITY[occurrence.reason], TITLE, Location(occurrence.path, occurrence.line),
                      bounded_evidence(f"{occurrence.evidence} {occurrence.text}", RULE_ID, occurrence.text),
                      fingerprint(RULE_ID, occurrence.path, occurrence.text))


def accepted_notice(package: Package) -> ScanNotice | None:
    """The notice `package_sources_accepted` of a scan: each host the organisation's `package_sources` accepted, with its count; None
    when none was accepted. Read after the rules ran (the rule keeps the count in `package.shared`)."""
    held = package.shared.get("package_sources")
    if held is None or not held[1]:
        return None
    return ScanNotice("package_sources_accepted", "", package_sources.notice_text(held[1]))
