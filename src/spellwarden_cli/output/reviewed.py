"""Reviewed lines in the reports (spec 2026-12-07 section 5.5): which rows Spellwarden's review accepted, the sentence SARIF and
HTML write, and the docs page's links: the campaign tags before the fragment, so the anchor and the tags both work (G9)."""
from __future__ import annotations

from spellwarden_scan import reviewed

from spellwarden_cli.report import Report, ReportFinding

PAGE = "https://spellwarden.ai/docs/reviewed-lines"
CAMPAIGN = "reviewed-lines"


def link(medium: str, entry_id: str | None = None) -> str:
    """The docs page with the scanner's campaign tags (`markdown.tagged`'s form); with `entry_id`, the entry's anchor after
    them."""
    tagged = f"{PAGE}?utm_source=scanner&utm_medium={medium}&utm_campaign={CAMPAIGN}"
    return tagged if entry_id is None else f"{tagged}#{entry_id.lower()}"


def rows(report: Report) -> tuple[ReportFinding, ...]:
    """The rows Spellwarden's review accepted (`ReportFinding.accepted_by_review`), in report order."""
    return tuple(row for row in report.findings if row.accepted_by_review)


def sentence(row: ReportFinding) -> str:
    """`Line reviewed by Spellwarden (RL-0001): <note>`, the SARIF justification and the HTML paragraph."""
    return f"Line reviewed by Spellwarden ({row.finding.reviewed.id}): {row.finding.reviewed.note}"


def list_number() -> int:
    """The number of the list this scanner ships, as "reviewed lines list N" names it."""
    return reviewed.shipped().number
