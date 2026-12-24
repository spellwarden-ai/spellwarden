"""The changelog without what is not released yet, for the tests that say which release stands first in it."""
from __future__ import annotations

HEADING = "## Unreleased"


def released(changelog: str) -> str:
    """`changelog` without the lines from the heading `## Unreleased` up to the next line that starts with `## `."""
    kept, inside = [], False
    for line in changelog.splitlines(keepends=True):
        if line.startswith("## "):
            inside = line.strip() == HEADING
        if not inside:
            kept.append(line)
    return "".join(kept)
