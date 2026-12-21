"""What every text, Markdown and HTML report gained in 1.30.1 (engine 1.30.1 spec 5.2, Part B): the one line that links the report
forms. `without_report_link` takes exactly that line out again, so the golden tests of 1.0.0 to 1.23.0 prove every other byte of
their reports unchanged. Every other report, and a report without the line, comes back as the very same text."""
from __future__ import annotations

from golden_dashboard import without_dashboard

from spellwarden_cli.output.report_link import REPORT_PAGE, REPORT_PROMPT

TEXT_LINE = f"{REPORT_PROMPT} {REPORT_PAGE}\n"
MARKDOWN_LINE = f"{REPORT_PROMPT} <{REPORT_PAGE}>\n\n"
HTML_LINE = f'<p class="report-it">{REPORT_PROMPT} <a href="{REPORT_PAGE}">{REPORT_PAGE}</a></p>\n'
_BY_NAME = {"report.txt": TEXT_LINE, "report.md": MARKDOWN_LINE, "report.html": HTML_LINE}


def without_report_link(name: str, text: str) -> str:
    """`text`, the report `name` (a golden recorder's file name), as a scanner before 1.30.1 would have written it (and, first,
    without the dashboard paragraph of 1.42.0, `golden_dashboard`)."""
    text = without_dashboard(name, text)
    line = _BY_NAME.get(name)
    return text if line is None else text.replace(line, "", 1)


__all__ = ["HTML_LINE", "MARKDOWN_LINE", "TEXT_LINE", "without_report_link"]
