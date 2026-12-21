"""What every HTML report written through the command gained in 1.42.0: the dashboard paragraph, written in free mode unless
`--no-invite` is given. `without_dashboard` takes exactly that one line out of `report.html` again, so the golden tests of 1.18.0
to 1.36.0 prove every other byte of their HTML reports unchanged without a golden file being recorded again. The line is a literal
here, not read from the renderer, so a change of the paragraph fails the tests that name it. Every other report, and an HTML report
without the line, comes back as the very same text."""
from __future__ import annotations

HTML_LINE = ('<p class="dashboard">Spellwarden dashboard: see the findings of all your repositories in one place and turn on a live '
             'status badge for each one. <a href="https://dash.spellwarden.ai/signup?utm_source=scanner&amp;utm_medium=html-report'
             '&amp;utm_campaign=dashboard">Create an account</a>. To leave this paragraph out, add <code>--no-invite</code>.</p>\n')


def without_dashboard(name: str, text: str) -> str:
    """`text`, the report `name` (a golden recorder's file name), as a scanner before 1.42.0 would have written it: the HTML
    report without the dashboard paragraph, removed once; every other report as it is."""
    return text.replace(HTML_LINE, "", 1) if name == "report.html" else text


__all__ = ["HTML_LINE", "without_dashboard"]
