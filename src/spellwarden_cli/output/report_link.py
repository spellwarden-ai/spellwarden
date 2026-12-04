"""1.30.1 (engine 1.30.1 spec 5.2, Part B; owner decision of 2026-12-03): the one line of the text, Markdown and HTML reports
that points to the report forms of the public repository, so that a person who meets a false alarm or a miss can report it.
The page is on github.com, not spellwarden.ai, so it carries no campaign tags. It is written once per report, after the
findings; `--no-invite` leaves it out of all three formats, and an inventory (`scan --user --inventory`), which judges nothing,
never has it. JSON, SARIF, GitLab Code Quality and CycloneDX never hold it."""
from __future__ import annotations

from spellwarden_cli.report import Report

REPORT_PAGE = "https://github.com/spellwarden-ai/spellwarden/issues/new/choose"
REPORT_PROMPT = "False alarm or miss? Report it:"


def shown(report: Report, enabled: bool) -> bool:
    """Whether the report line is written: the command enabled it (`--no-invite` not given) and the report judges something."""
    return enabled and report.user != "inventory"


__all__ = ["REPORT_PAGE", "REPORT_PROMPT", "shown"]
