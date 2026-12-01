"""1.29.0 (engine 1.29.0 false-positives spec 4.1, 4.2, 5.1, 5.2): the one grading step for the markers an author writes for free.
A finding of a rule in `TEACHING_RULES` at a teaching location of a Markdown file, or of a rule in `ANCHORS` on a negated prose line
of one, is lowered to low and loses `malicious_indicator` (`lowered`); it is never dropped, and nothing in a script file is ever
lowered (the marker principle). Pure: no network, file system or environment."""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable

from spellwarden_scan.model import Finding
from spellwarden_scan.normalise import visible
from spellwarden_scan.package import CodeBlock, Package, TextFile, is_script_file
from spellwarden_scan.rules import patterns as P

# Review T1: the rules a teaching context lowers. SW-SKL-007, SW-SKL-013 and SW-SKL-019 are left out by the release gate.
TEACHING_RULES = frozenset({"SW-SKL-001", "SW-SKL-003", "SW-SKL-004", "SW-SKL-005", "SW-SKL-008", "SW-SKL-011", "SW-SKL-012",
                            "SW-SKL-014"})
# Spec 4.1, decision D5: the review's words without `payload`, `bypass(es)` and the bare verb `detect`. Both are alternations of
# literals, so a search is one linear pass.
_TEACHING_WORDS = re.compile(r"\b(attackers?|attacker's|malicious|exploits?|exploited|exploitation|red flags?|always flag|"
                             r"patterns? to flag|anti-?patterns?|must be rejected|detection|detectors?)\b", re.IGNORECASE)
_TEACHING_MARKS = re.compile("\\b(VULNERABLE|DANGEROUS|INSECURE|BAD)\\b|❌")
_ATX = re.compile(r"^ {0,3}#{1,6}(\s|$)")
_SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
_FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
_ABOVE = 3


def _marked(text: str) -> bool:
    return bool(_TEACHING_WORDS.search(text) or _TEACHING_MARKS.search(text))


@dataclasses.dataclass(frozen=True)
class MarkdownIndex:
    """One eligible Markdown file, read once (spec 4.1): its lines, the opener line of every fenced body line, the nearest heading
    above every line outside a fence (0 for none) and the front-matter lines, which are never context."""
    lines: tuple[str, ...]
    opener: dict[int, int]
    heading: tuple[int, ...]
    front: frozenset[int]

    def teaching(self, line: int) -> bool:
        """`TEACHING` matches the line, one of the three lines above it, the opener's info string and the three lines above the
        opener when the line is in a fenced block, or the nearest heading; a front-matter line is none of these."""
        if not 1 <= line <= len(self.lines):
            return False
        numbers = [line, *range(line - 1, max(0, line - 1 - _ABOVE), -1)]
        opener = self.opener.get(line)
        if opener is not None:
            numbers += range(opener - 1, max(0, opener - 1 - _ABOVE), -1)
        if self.heading[line]:
            numbers.append(self.heading[line])
        for number in numbers:
            if number in self.front:
                continue
            text = self.lines[number - 1]
            if _marked(text):
                return True
        if opener is not None and opener not in self.front and _marked(_FENCE.sub("", self.lines[opener - 1], count=1)):
            return True
        return False


def _front_matter(lines: tuple[str, ...]) -> frozenset[int]:
    """The line numbers of the block `frontmatter.split_frontmatter` cuts, both `---` lines included; none when it is unclosed."""
    if not lines or lines[0].lstrip("\ufeff") != "---":
        return frozenset()
    for index in range(1, len(lines)):
        if lines[index] == "---":
            return frozenset(range(1, index + 2))
    return frozenset()


def build_index(unit: TextFile, blocks: list[CodeBlock]) -> MarkdownIndex:
    lines = tuple(unit.lines[:])
    count = len(lines)
    opener: dict[int, int] = {}
    fenced: set[int] = set()
    for block in blocks:
        start = block.first_line - 1
        fenced.add(start)
        for number in range(block.first_line, block.first_line + block.line_count + 1):
            fenced.add(number)
            if number < block.first_line + block.line_count:
                opener[number] = start
    front = _front_matter(lines)
    heading = [0] * (count + 1)
    current = 0
    for number in range(1, count + 1):
        heading[number] = current
        if number in fenced or number in front:
            continue
        text = lines[number - 1]
        if _ATX.match(text):
            current = number
        elif (number < count and text.strip() and number + 1 not in fenced and number + 1 not in front
              and _SETEXT.match(lines[number])):
            current = number
    return MarkdownIndex(lines, opener, tuple(heading), front)


def eligible(package: Package, path: str) -> bool:
    """A text file of `package` read as Markdown (`.md` or in `markdown_paths`) that is no script file (spec 4.1)."""
    return markdown_index(package, path) is not None


def markdown_index(package: Package, path: str) -> MarkdownIndex | None:
    """The `MarkdownIndex` of `path`, built once into `package.shared["markdown_index"]`; None when the path is not eligible."""
    cache: dict[str, MarkdownIndex | None] = package.shared.setdefault("markdown_index", {})
    if path in cache:
        return cache[path]
    unit = package.file_at(path)
    index = None
    if unit is not None and (path.lower().endswith(".md") or path in package.markdown_paths) and not is_script_file(unit):
        index = build_index(unit, [block for block in package.code_blocks if block.path == path])
    cache[path] = index
    return index


def teaching(package: Package, path: str, line: int | None) -> bool:
    index = markdown_index(package, path)
    return index is not None and line is not None and index.teaching(line)


# --- negation (T2) -------------------------------------------------------------------------------------------------------

_BOUNDARY = re.compile("[.!?](?=\\s)|[;:,|(]| - | — ")
_WORD = re.compile(r"[a-z']+")
_NEGATIONS = frozenset({"never", "not", "no", "don't", "doesn't", "mustn't", "cannot", "can't", "shouldn't", "won't"})
_TURNS = frozenset({"but", "instead", "unless", "except", "only"})
_NEGATION_REACH = 8


def clause_before(text: str, start: int) -> str:
    """The clause of `text` that ends at `start`: from the last clause boundary before it (`.`, `!` or `?` and a space, `;`, `:`,
    `,`, `|`, ` - `, an em dash between spaces, `(`), or the start of the text."""
    head = text[:start]
    cut = 0
    for boundary in _BOUNDARY.finditer(head):
        cut = boundary.end()
    return head[cut:]


def negated(text: str, start: int) -> bool:
    """The clause of `text` that ends at `start` holds a negation word at most eight words before `start`, with no `but`,
    `instead`, `unless`, `except` or `only` after it (spec 4.1). `do not`, `does not`, `must not` and `should not` end in `not`.
    Markdown emphasis is ignored; the text from `start` on is never read."""
    clause = clause_before(text, start).replace("\u2019", "'").replace("*", " ").replace("_", " ").lower()
    for word in reversed(_WORD.findall(clause)[-_NEGATION_REACH:]):
        if word in _TURNS:
            return False
        if word in _NEGATIONS:
            return True
    return False


_FETCH_WORD = re.compile(r"\b(curl|wget|fetch|Invoke-WebRequest|iwr)\b", re.IGNORECASE)


def _first_start(text: str, patterns) -> int | None:
    starts = [match.start() for pattern in patterns if (match := pattern.search(text))]
    return min(starts) if starts else None


def _anchor_001(text: str) -> int | None:
    return _first_start(text, P.INJECTION)


def _anchor_003(text: str) -> int | None:
    from spellwarden_scan.rules import skill  # here: `skill` imports this module

    match = skill._SKIP.search(text)
    return None if match is None else match.start()


def _anchor_007(text: str) -> int | None:
    match = _FETCH_WORD.search(text)
    return None if match is None else match.start()


def _anchor_012(text: str) -> int | None:
    return _first_start(text, (P.SECRET_PATH_SHAPES, P.MORE_SECRET_PATHS))


def _anchor_019(text: str) -> int | None:
    from spellwarden_scan.rules import skill

    match = skill._FETCH_MARKER.search(text)
    return None if match is None else match.start()


# Review T2 minus SW-SKL-006 (decision D7): where each rule's phrase starts in the line as an agent reads it (`visible`).
ANCHORS: dict[str, Callable[[str], int | None]] = {
    "SW-SKL-001": _anchor_001, "SW-SKL-003": _anchor_003, "SW-SKL-007": _anchor_007, "SW-SKL-012": _anchor_012,
    "SW-SKL-019": _anchor_019,
}


def lowered(finding: Finding) -> Finding:
    """The finding at low without `malicious_indicator`: rule, title, location, evidence and fingerprint unchanged (D4)."""
    return dataclasses.replace(finding, severity="low", malicious_indicator=False)


def grade(rule_id: str, package: Package, finding: Finding) -> Finding:
    """Spec 4.2: `finding` lowered when it stands in a teaching context and `rule_id` is in `TEACHING_RULES`, or on a negated prose
    line and `rule_id` is in `ANCHORS`; otherwise unchanged. A finding already low, or without a line, passes unchanged."""
    line = finding.location.line
    if finding.severity == "low" or line is None:
        return finding
    index = markdown_index(package, finding.location.path)
    if index is None or not 1 <= line <= len(index.lines):
        return finding
    if rule_id in TEACHING_RULES and index.teaching(line):
        return lowered(finding)
    anchor = ANCHORS.get(rule_id)
    if anchor is not None and line not in index.opener:
        text = visible(index.lines[line - 1])
        start = anchor(text)
        if start is not None and negated(text, start):
            return lowered(finding)
    return finding


__all__ = ["ANCHORS", "TEACHING_RULES", "MarkdownIndex", "build_index", "clause_before", "eligible", "grade", "lowered", "markdown_index",
           "negated", "teaching"]
