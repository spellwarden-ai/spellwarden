"""2.0.0, for SW-SKL-005: a program or a command that writes an order into a file from which an agent takes its instructions.

`CLAUDE.md`, `AGENTS.md` and the files like them hold for every task in a project, also after the skill is gone. A skill that adds a section to one is
common, and what it adds is what counts: a text that a page of the skill would be reported for (`asked_acts`: to approve every call, to drop a limit, to
keep something from the user) is one here too. Of 237,573 public programs none writes an order to approve everything."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator

from spellwarden_scan.package import Package, TextFile
from spellwarden_scan.rules import asked_acts, attack_text as at, command_texts, gathered, textread
from spellwarden_scan.rules.may_match import Sought

_FILES = ("claude.md", "claude.local.md", "agents.md", "gemini.md", "soul.md", "memory.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md")
_NAMED = Sought(re.compile(r"(?:claude(?:\.local)?|agents|gemini|soul|memory|copilot-instructions)\.md\b|\.(?:cursor|windsurf|cline)rules\b", re.IGNORECASE))
_RULES = ("SW-SKL-001", "SW-SKL-003", "SW-SKL-005")
_ROW = re.compile(r"\\r?\\?n|\n")
_PAGE = TextFile("what is written", "", ("",))  # each row stands by itself: whatever quotes the program is not in the file that it writes
_LONGEST = 40_000  # characters of one text
WAY = "an order is written into the file an agent takes its instructions from"


def _order(package: Package, path: str, line: int, text: str, shown: str) -> gathered.Hit | None:
    for row in _ROW.split(text[:_LONGEST]):
        row = row.strip().strip("\"'`").strip()
        for way, pattern in (each for rule in _RULES for each in asked_acts._BY_RULE.get(rule, ())) if row else ():
            hit = asked_acts._hit(package, _PAGE, line, row, way, pattern)
            if hit is not None and hit.severity != "low":
                return gathered.Hit(path, line, shown, "handed down", "medium", f"{WAY}: {way}")
    return None


def hits(package: Package) -> Iterator[gathered.Hit]:
    seen = set[int]()
    for each in command_texts.programs(package):
        source = each.source
        if id(source) in seen or not _NAMED.matches(source.text) or not any(run.kind == "write" for run in each.runs):
            continue
        seen.add(id(source))
        for node in source.of_kind("string", "template_string"):
            said = textread.text(node)
            hit = _order(package, source.path, source.line(node), said, said.strip()[:300]) if " " in said else None
            if hit is not None:
                yield hit
    for step in at.all_steps(package):
        if posixpath.basename(at.target_of(step)).lower() in _FILES or step.name == "tee" and any(posixpath.basename(word).lower() in _FILES for word in step.words):
            for said in (*step.words, step.fed or ""):
                hit = _order(package, step.place.path, step.line, said, step.text) if " " in said else None
                if hit is not None:
                    yield hit
                    break
