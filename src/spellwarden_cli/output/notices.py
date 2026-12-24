"""The notices that an output without a list of notices shows too (`report.EVERY_OUTPUT_NOTICES`), the way SARIF, GitLab Code
Quality and CycloneDX write them. Those outputs have no place for the item of a notice, so it stands before the message where two
servers would read alike without it. A notice of the delegation policy names its agent or its file in the message (1.47.0). That
a signature could not be checked is among them only for an agent the policy could not judge (`about_an_unjudged_signature`). The
text is not escaped here: each output does that, for the item as well."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from spellwarden_cli.report import ADVISORY_NOTICES, DELEGATION_NOTICES, EVERY_OUTPUT_NOTICES, Notice, Report

# 1.47.0: that a signature could not be checked. A run without a policy has these notices too, and nothing it says depends on them
SIGNATURE_NOT_CHECKED = ("a2a_keys_unavailable", "a2a_signature_unverified")


def _placed(notice: Notice) -> Notice:
    if notice.code in (*ADVISORY_NOTICES, *DELEGATION_NOTICES) or not notice.path:  # these say themselves what they are about
        return notice
    return replace(notice, message=f"{notice.path}: {notice.message}")


def about_an_unjudged_signature(report: Report) -> Callable[[Notice], bool]:
    """1.47.0: whether a notice is one of `SIGNATURE_NOT_CHECKED` about an agent the delegation policy could not judge, whose card
    it may want signed by a key it names. Never true in a report without a policy."""
    unjudged = {agent.item for agent in report.agents if agent.delegation == "not_judged"}
    return lambda notice: notice.code in SIGNATURE_NOT_CHECKED and notice.path in unjudged


def shown_everywhere(report: Report) -> list[Notice]:
    """The notices of `report` that every output shows, in the report's order: those of the advisory check and of the delegation
    policy as they are, and what is said of a server judged only in part, of an agent whose card was not checked, or of a
    signature the policy could not judge, with its item before the message. The report's own notices are not changed."""
    of_a_signature = about_an_unjudged_signature(report)
    return [_placed(notice) for notice in report.notices if notice.code in EVERY_OUTPUT_NOTICES or of_a_signature(notice)]
