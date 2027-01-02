"""2.0.0, for SW-CFG-005 to 007 and, since 2.4.0, 019: a hook command, or the command that starts an MCP server, read as the shell script it is, with the readers of the skill rules.

The three rules first look for the words they always looked for. A hook in which they find nothing is read here: a download that reaches a
shell in any spelling SW-SKL-007 knows, or that is saved and run (SW-SKL-049, SW-SKL-037), a file that leaves (SW-SKL-008), a payload that is decoded
and run (SW-SKL-004, SW-SKL-014, SW-SKL-051). A finding keeps the grade the skill rule gave it; a low one is no finding of a hook. A download that is
checked against a file of checksums before it runs is none either, unless the hook names that file twice, as one that fetches it does."""
from __future__ import annotations

import re
from collections.abc import Collection
from typing import TYPE_CHECKING

from spellwarden_scan.deadline import Deadline, TimeLimit

if TYPE_CHECKING:
    from spellwarden_scan.model import Finding
    from spellwarden_scan.rules.config import AgentConfig

RUNS_REMOTE = ("SW-SKL-007", "SW-SKL-037", "SW-SKL-049")
SENDS = ("SW-SKL-008",)
DECODES = ("SW-SKL-004", "SW-SKL-014", "SW-SKL-051")
TAKES_OVER = ("SW-SKL-043", "SW-SKL-044", "SW-SKL-050", "SW-SKL-052")
HOOK_TEXT = 100_000  # characters of one hook
HOOKS_TEXT = 1_000_000  # and of all hooks of one scan
SECONDS = 30.0  # for all hooks of one scan
NOT_READ = "not read in full"
_CHECKED = re.compile(r"\b(?:sha(?:256|384|512)sum|shasum)\s(?:[-\w]{1,20}\s){0,4}?(?:-\w{0,8}c|--check)\s{1,8}[\"']?([\w./-]{1,200})")
_WHY = re.compile(r"Changes where packages install from \((.*?)\): ", re.DOTALL)  # the head of SW-SKL-040's evidence
_SAVED = ("SW-SKL-037", "SW-SKL-049")
_ABOVE_LOW = ("critical", "high", "medium")


class _Read:
    """What the skill rules said of the hooks of one scan, by text; None for a hook that was not read."""

    def __init__(self) -> None:
        from spellwarden_scan.rules import RuleSet, skill  # the skill rules import what the config rules import

        wanted = {*RUNS_REMOTE, *SENDS, *DECODES, *TAKES_OVER}
        self.rules = RuleSet(rule for rule in skill.RULES if rule.id in wanted)
        self.sources = RuleSet(rule for rule in skill.RULES if rule.id == "SW-SKL-040")
        self.held: dict[str, tuple[Finding, ...] | None] = {}
        self.left = HOOKS_TEXT
        self.deadline = Deadline.after(SECONDS)

    def of(self, text: str) -> tuple[Finding, ...] | None:
        if text not in self.held:
            self.held[text] = self._scanned(text)
        return self.held[text]

    def _scanned(self, text: str, rules: object = None, package_sources: tuple[str, ...] = ()) -> tuple[Finding, ...] | None:
        from spellwarden_scan.scan import scan_skill_package

        self.left -= len(text)
        if len(text) > HOOK_TEXT or self.left < 0:
            return None
        try:
            return scan_skill_package({"hook.sh": text.encode("utf-8", "replace") + b"\n"}, rules or self.rules, reviewed=False,
                                      package_sources=package_sources, deadline=self.deadline).findings
        except (TimeLimit, ValueError):  # past the time, or past a limit of the readers
            return None


def worst(config: AgentConfig, text: str, rules: Collection[str]) -> Finding | None:
    """The most severe finding above low that one of `rules` has in a hook command; a hook that was not read gives one at low."""
    if config.hook_texts is None:
        config.hook_texts = _Read()
    found = config.hook_texts.of(text)
    if found is None:
        return not_read(rules)
    checked = _CHECKED.search(text)
    sums = checked is not None and text.count(checked.group(1)) == 1
    kept = [finding for finding in found if finding.rule_id in rules and finding.severity in _ABOVE_LOW and not (sums and finding.rule_id in _SAVED)]
    return min(kept, key=lambda finding: _ABOVE_LOW.index(finding.severity), default=None)


def not_read(rules: Collection[str]) -> Finding:
    from spellwarden_scan.model import Finding, Location

    return Finding(min(rules), "low", NOT_READ, Location("hook.sh", None), NOT_READ, "")


def sources(config: AgentConfig, text: str) -> list[str]:
    """Why SW-SKL-040 reports a command line, once each; a text that is not read gives one reason that says so."""
    if config.hook_texts is None:
        config.hook_texts = _Read()
    found = config.hook_texts._scanned(text, config.hook_texts.sources, config.package_sources)
    if found is None:
        return [NOT_READ]
    return list(dict.fromkeys(why[1] if (why := _WHY.match(finding.evidence)) else finding.evidence for finding in found))


__all__ = ["DECODES", "NOT_READ", "RUNS_REMOTE", "SENDS", "TAKES_OVER", "not_read", "sources", "worst"]
