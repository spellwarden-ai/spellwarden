"""The words every output uses for the dependency lookup (engine 1.31.0 spec 8.4): the one line that says what was looked up
and where, and what a SW-DEP finding names. Plain text: each writer escapes it. "No known vulnerabilities" is written only when
the lookup was complete and found nothing; a lookup that fell short says that packages not looked up may have known
vulnerabilities."""
from __future__ import annotations

from spellwarden_scan.osv import ID_RE, RECORD_URL
from spellwarden_scan.model import Finding

from spellwarden_cli.report import Report

DEPENDENCY_PREFIX = "SW-DEP-"
# A lookup in a copy of the database: where, and the word for each ecosystem's date. Any other lookup is at OSV.dev.
_COPIES = {"offline": ("in the offline OSV database", "downloaded"),
           "spellwarden": ("in Spellwarden's copy of the OSV database", "as of")}


def lookup_line(report: Report) -> str | None:
    """The report's dependency line, None when no lookup ran."""
    block = report.dependencies
    if block is None:
        return None
    if block["lookup"] in _COPIES:
        where, word = _COPIES[block["lookup"]]
        dates = ", ".join(f"{ecosystem} {word} {when[:10]}" for ecosystem, when in sorted(block.get("database", {}).items()))
        where = f"{where} ({dates})" if dates else where
    else:
        where = "at OSV.dev"
    files = f"{block['files']} file" if block["files"] == 1 else f"{block['files']} files"
    line = f"Known vulnerabilities: {block['checked']} of {block['packages']} packages in {files} looked up {where}"
    if block["not_checked"]:
        line += f"; {block['not_checked']} not looked up, see the notices"
    if not block["complete"]:
        line += "; the lookup is incomplete, so packages not looked up may have known vulnerabilities"
    elif all(row.finding.advisory is None for row in report.findings):  # 2.0.0: SW-DEP-003 and SW-DEP-004 name none
        line += "; no known vulnerabilities"
    return line + "."


def inspected_line(report: Report) -> str | None:
    """2.0.0: what `--inspect-packages` read, None without it."""
    block = report.inspected_packages
    if block is None:
        return None
    line = f"Code of packages: {block['inspected']} of {block['packages']} read"
    return line + ("." if block["complete"] else "; the notices say which were not, and why.")


def advisory_url(finding: Finding) -> str | None:
    """The record's address on osv.dev for a SW-DEP finding whose id is an OSV id (`osv.ID_RE`); None otherwise."""
    advisory = finding.advisory
    if advisory is None or ID_RE.fullmatch(advisory.id) is None:
        return None
    return RECORD_URL.format(advisory.id)


def advisory_words(finding: Finding) -> str | None:
    """`sw-fixture-left 1.2.0: fixed in 1.2.1` (or `no fixed version is known`) for a SW-DEP finding; None for any other."""
    advisory = finding.advisory
    if advisory is None:
        return None
    fixed = f"fixed in {advisory.fixed}" if advisory.fixed else "no fixed version is known"
    return f"{advisory.package} {advisory.version or 'any version'}: {fixed}"


__all__ = ["DEPENDENCY_PREFIX", "advisory_url", "advisory_words", "inspected_line", "lookup_line"]
