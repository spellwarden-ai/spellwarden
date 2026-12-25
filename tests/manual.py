"""2.0.0: the manual. Until 1.49.0 the README held all of it; since 2.0.0 it is the pages of `docs/`, and the README is short.

`manual()` gives the text of those pages in the order and with the heading levels and links the README had, so that a test about a
section reads it wherever it stands. `SECTIONS` says where each part went. `moved(text)` is the other direction: the page of each part,
made from a README of the old kind; `tests/test_manual.py` holds the two against each other."""
from __future__ import annotations

import posixpath
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = "README.md"
# (level the heading had in the README, its text, the page it stands on now), in the README's old order. A heading that is not listed
# belongs to the listed one before it. The first part of a page is its title.
SECTIONS: tuple[tuple[int, str, str], ...] = (
    (2, "What it checks and what it does not", "docs/what-it-checks.md"),
    (2, "Spellwarden at runtime", "docs/what-it-checks.md"),
    (2, "Report a miss or a false alarm", "docs/report-a-miss.md"),
    (2, "Scanning a skill package", "docs/library.md"),
    (2, "Evaluating an MCP server probe", "docs/library.md"),
    (2, "Curation score", "docs/library.md"),
    (2, "The rules", "docs/rules.md"),
    (2, "Measured rates", "docs/measured-rates.md"),
    (2, "Org rules, packs and exports", "docs/org-rules.md"),
    (3, "Exports", "docs/exports.md"),
    (2, "The `spellwarden` command", "docs/commands/README.md"),
    (3, "What a scan reads", "docs/what-a-scan-reads.md"),
    (3, "Instruction files", "docs/what-a-scan-reads.md"),
    (3, "Exit codes", "docs/commands/README.md"),
    (3, "Limits", "docs/limits.md"),
    (3, "Settings: `.spellwarden/config.yml`", "docs/settings.md"),
    (3, "The lock file: `.spellwarden/lock.json`", "docs/lock-and-baseline.md"),
    (3, "The baseline file: `.spellwarden/baseline.yml`", "docs/lock-and-baseline.md"),
    (3, "Reviewed lines", "docs/lock-and-baseline.md"),
    (3, "Reports", "docs/reports.md"),
    (3, "HTML report", "docs/reports.md"),
    (3, "How to fix", "docs/reports.md"),
    (3, "Links in the Markdown report", "docs/reports.md"),
    (3, "Presets", "docs/presets.md"),
    (3, "Checking A2A agent cards", "docs/agent-cards.md"),
    (3, "Delegation rules", "docs/delegation-rules.md"),
    (3, "Description lint", "docs/description-lint.md"),
    (3, "Model-assisted analyzer: `--analyze`", "docs/analyzer.md"),
    (3, "Probing: `--probe`", "docs/probing.md"),
    (3, "`spellwarden guard`: a pin guard when an MCP server starts", "docs/pin-guard.md"),
    (3, "Known vulnerabilities: `--osv` and `--osv-db`", "docs/known-vulnerabilities.md"),
    (3, "Advisories", "docs/advisories.md"),
    (3, "Signed attestations", "docs/attestations.md"),
    (3, "Scanning a workstation", "docs/workstation.md"),
    (3, "The usage ping", "docs/usage-ping.md"),
    (3, "Connected mode", "docs/connected-mode.md"),
    (3, "Schemas and compatibility", "docs/compatibility.md"),
    (2, "What Spellwarden keeps from your telemetry", "docs/telemetry.md"),
    (2, "Versions", "docs/releases.md"),
    (2, "Releases", "docs/releases.md"),
    (2, "Development", "docs/development.md"),
    (2, "Use it in CI", "docs/ci.md"),
    (3, "Pre-commit hook", "docs/ci.md"),
    (3, "Verifying what you run", "docs/releases.md"),
)
_FENCE = re.compile(r"\s*(```|~~~)")
_HEADING = re.compile(r"(#{1,6}) (.*)")
_LINK = re.compile(r"\]\((?!https?:|mailto:|<)([^()\s]+)\)")


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower().replace("`", "")).replace(" ", "-")


def _lines(text: str):
    """Each line with whether it stands in a code fence (the fence's own lines do)."""
    fenced = False
    for line in text.split("\n"):
        edge = _FENCE.match(line) is not None
        yield line, fenced or edge
        fenced ^= edge


def _parts(text: str, wanted: dict[tuple[int, str], int]) -> tuple[str, dict[int, str], dict[str, int]]:
    """`text` cut at the wanted headings: what stands before the first one, the parts by their number, and each anchor's part."""
    before: list[str] = []
    parts: dict[int, list[str]] = {}
    anchors: dict[str, int] = {}
    at = None
    for line, fenced in _lines(text):
        heading = None if fenced else _HEADING.fullmatch(line)
        if heading is not None:
            at = wanted.get((len(heading[1]), heading[2]), at)
            if at is not None:
                anchors[slug(heading[2])] = at
        (before if at is None else parts.setdefault(at, [])).append(line)
    return "\n".join(before), {number: "\n".join(lines) for number, lines in parts.items()}, anchors


def _rewrite(text: str, shift: int, link) -> str:
    out = []
    for line, fenced in _lines(text):
        if not fenced:
            heading = _HEADING.fullmatch(line)
            if heading is not None:
                line = "#" * (len(heading[1]) + shift) + " " + heading[2]
            line = _LINK.sub(lambda match: f"]({link(match[1])})", line)
        out.append(line)
    return "\n".join(out)


def _shifts() -> list[int]:
    """By part: what is added to its heading levels on its page. A page's first part is its title, the others stand below it."""
    seen: set[str] = set()
    shifts = []
    for level, _, page in SECTIONS:
        shifts.append((2 if page in seen else 1) - level)
        seen.add(page)
    return shifts


def moved(readme: str) -> dict[str, str]:
    """The pages, by path, that hold the parts of a README of the old kind."""
    wanted = {(level, heading): number for number, (level, heading, _) in enumerate(SECTIONS)}
    _, parts, anchors = _parts(readme, wanted)
    assert len(parts) == len(SECTIONS), [SECTIONS[n] for n in range(len(SECTIONS)) if n not in parts]
    pages: dict[str, list[str]] = {}
    for number, (_, _, page) in enumerate(SECTIONS):
        folder = posixpath.dirname(page)

        def link(target: str, page: str = page, folder: str = folder) -> str:
            path, mark, anchor = target.partition("#")
            if path:
                return posixpath.relpath(path, folder) + ("/" if path.endswith("/") else "") + mark + anchor
            there = SECTIONS[anchors[anchor]][2] if anchor in anchors else README
            return f"#{anchor}" if there == page else f"{posixpath.relpath(there, folder)}#{anchor}"

        pages.setdefault(page, []).append(_rewrite(parts[number], _shifts()[number], link).rstrip("\n"))
    return {page: "\n\n".join(texts) + "\n" for page, texts in pages.items()}


def manual(read=lambda page: (ROOT / page).read_text(encoding="utf-8").replace("\r\n", "\n")) -> str:
    """The parts of the manual in the README's old order, with its heading levels and its links."""
    found: dict[int, str] = {}
    pages = {page for _, _, page in SECTIONS}
    for page in sorted(pages):
        numbers = [number for number, section in enumerate(SECTIONS) if section[2] == page]
        wanted = {(SECTIONS[n][0] + _shifts()[n], SECTIONS[n][1]): n for n in numbers}
        _, parts, _ = _parts(read(page), wanted)
        folder = posixpath.dirname(page)

        def link(target: str, folder: str = folder) -> str:
            path, mark, anchor = target.partition("#")
            if not path:
                return target
            there = posixpath.normpath(posixpath.join(folder, path))
            return f"#{anchor}" if anchor and there in pages | {README} else there + ("/" if path.endswith("/") else "") + mark + anchor

        for number, text in parts.items():
            found[number] = _rewrite(text, -_shifts()[number], link).strip("\n")
    assert len(found) == len(SECTIONS), [SECTIONS[n] for n in range(len(SECTIONS)) if n not in found]
    return "\n\n".join(found[number] for number in range(len(SECTIONS))) + "\n"
