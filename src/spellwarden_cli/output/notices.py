"""The notices that an output without a list of notices shows too (`report.EVERY_OUTPUT_NOTICES`), the way SARIF, GitLab Code
Quality and CycloneDX write them. Those outputs have no place for the item of a notice, so it stands before the message where two
servers would read alike without it. The text is not escaped here: each output does that, for the item as well."""
from __future__ import annotations

from dataclasses import replace

from spellwarden_cli.report import ADVISORY_NOTICES, EVERY_OUTPUT_NOTICES, Notice, Report


def _placed(notice: Notice) -> Notice:
    if notice.code in ADVISORY_NOTICES or not notice.path:  # what the advisory check says stays as it is
        return notice
    return replace(notice, message=f"{notice.path}: {notice.message}")


def shown_everywhere(report: Report) -> list[Notice]:
    """The notices of `report` that every output shows, in the report's order: those of the advisory check as they are, and that a
    server was judged only in part with its item before the message. The report's own notices are not changed."""
    return [_placed(notice) for notice in report.notices if notice.code in EVERY_OUTPUT_NOTICES]
