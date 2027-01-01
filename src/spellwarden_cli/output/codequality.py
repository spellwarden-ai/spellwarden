"""GitLab Code Quality (spec 6.9): one issue per unsuppressed finding, with the engine's fingerprint, the GitLab
severity, and the repository-relative path GitLab resolves. Descriptions follow the terminal escaping of 6.13. With a preset
other than balanced (1.18.0) the first issue's description gains the preset's notice as a second line, and a finding the preset
moved says how; when no finding is left, one informational issue on an empty path carries the notice. The notices every
output shows (`notices.shown_everywhere`) are written the same way, under one check name: that of the advisory check, else of the
probe, else of the delegation policy. The dependency folders a scan left out (2.3.0) have a check name of their own, used only
when no other notice is shown."""
from __future__ import annotations

import hashlib
import json

from spellwarden_cli import escape, presets
from spellwarden_cli.output.notices import SIGNATURE_NOT_CHECKED, shown_everywhere
from spellwarden_cli.output.upload import upload_path
from spellwarden_cli.report import ADVISORY_NOTICES, DELEGATION_NOTICES, Report, fail_severity

SEVERITY = {"critical": "critical", "high": "major", "medium": "minor", "low": "info"}
PRESET_CHECK = "spellwarden-preset"
ADVISORY_CHECK = "spellwarden-advisories"
PROBE_CHECK = "spellwarden-probe"
DELEGATION_CHECK = "spellwarden-delegation"
DEPENDENCY_FOLDERS_CHECK = "spellwarden-dependency-folders"
TEXT_CHECK = "spellwarden-text"


def render(report: Report) -> str:
    issues = []
    for item in report.unsuppressed():
        finding = item.finding
        text = f"{finding.title}: {finding.evidence}" if finding.evidence else finding.title
        description = escape.codequality(text)
        if item.preset_from is not None and report.preset is not None:
            description += f" ({presets.change_words(item.preset_from, finding.severity, report.preset['name'])})"
        issues.append({
            "description": description,
            "check_name": finding.rule_id,
            "fingerprint": finding.fingerprint,
            "severity": SEVERITY[fail_severity(finding)],  # 1.29.1 (owner decision 1): a lowered finding at what it fails at
            "location": {"path": upload_path(report, finding.location.path), "lines": {"begin": finding.location.line or 1}},
        })
    notice = presets.notice_of(report)
    if notice is not None and report.preset is not None:
        if issues:
            issues[0]["description"] += "\n" + escape.codequality(notice.message)
        else:
            issues.append({"description": escape.codequality(notice.message), "check_name": PRESET_CHECK,
                           "fingerprint": hashlib.sha256(f"{PRESET_CHECK}\n{report.preset['name']}".encode()).hexdigest(),
                           "severity": "info", "location": {"path": "", "lines": {"begin": 1}}})
    shown = shown_everywhere(report)
    said = [escape.codequality(notice.message) for notice in shown]
    if said and issues:
        issues[0]["description"] += "\n" + "\n".join(said)
    elif said:
        told = {notice.code for notice in shown}
        codes = told - {"dependency_dir_skipped", "text_not_clean_utf8"}  # beside another notice they change no name
        of_a_policy = (*DELEGATION_NOTICES, *SIGNATURE_NOT_CHECKED)
        named = TEXT_CHECK if "text_not_clean_utf8" in told else DEPENDENCY_FOLDERS_CHECK
        check = (named if not codes else ADVISORY_CHECK if codes.intersection(ADVISORY_NOTICES)
                 else PROBE_CHECK if codes.difference(of_a_policy) else DELEGATION_CHECK)
        issues.append({"description": "\n".join(said), "check_name": check,
                       "fingerprint": hashlib.sha256(check.encode()).hexdigest(), "severity": "info",
                       "location": {"path": "", "lines": {"begin": 1}}})
    return json.dumps(issues, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
