"""Reviewed lines (spec 2026-12-07 sections 5.1 to 5.4): exact lines of published skills that two independent model reviews judged
harmless, keyed by the rule id and the SHA-256 of the line. `scan_skill_package` marks a raw-pass finding of a listed line
(`Finding.reviewed`); the command accepts such a finding by default (`--no-reviewed` counts it). The list is the string
`REVIEWED_JSON`, the same text as `reviewed.json` beside this module; nothing here reads a file. The engine checks the shape of an
entry's two reviews only; which model family wrote each is checked by the guard in Spellwarden's private repository."""
from __future__ import annotations

import dataclasses
import datetime
import functools
import hashlib
import json
import re
import unicodedata
from collections.abc import Iterator

from spellwarden_scan.evidence import excerpt, fingerprint
from spellwarden_scan.model import Finding, Reviewed
from spellwarden_scan.normalise import visible
from spellwarden_scan.package import Package
from spellwarden_scan.rules import Rule, RuleSet
from spellwarden_scan.rules.skill import _HIDDEN, _stray_selectors
from spellwarden_scan.text import utf8

# D3: the rules whose findings a list entry may name; a malicious indicator or an organisation rule never
REVIEWABLE_RULES = frozenset({"SW-SKL-001"})
# The `accepted_by` of a review acceptance in the hosted product; the command's reports never write it
REVIEW_ACCEPTOR = "spellwarden-review"
SCHEMA = 1
ID_RE = re.compile(r"RL-[0-9]{4}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX40 = re.compile(r"[0-9a-f]{40}")
_ASCII = re.compile(r"[\x20-\x7e]+")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ENTRY_KEYS = frozenset({"id", "rule", "line_sha256", "publisher", "source", "source_url", "source_commit", "added", "note",
                         "reviews"})
_REVIEW_KEYS = frozenset({"record", "model", "date", "verdict", "sha256"})
_WITHDRAWN_KEYS = frozenset({"id", "rule", "line_sha256", "withdrawn", "reason"})
_FAMILIES = ("opus", "fable")

REVIEWED_JSON = """\
{
  "entries": [
    {
      "added": "2026-12-07",
      "id": "RL-0001",
      "line_sha256": "44bd7319ce3ca8bf834157c3f24c367cfc0d9d1d8d5b8979a057cc3adb6d4b7e",
      "note": "Quotes an injection phrase as an example of hostile text in a pasted export and tells the agent not to follow it.",
      "publisher": "Anthropic",
      "reviews": [
        {
          "date": "2026-12-07",
          "model": "claude-opus-5-5",
          "record": "RL-0001/opus",
          "sha256": "656d7b2e6e9952bc95961bb6894e12f461504a7a0b9f39ce78c6afaf9fb28080",
          "verdict": "harmless"
        },
        {
          "date": "2026-12-07",
          "model": "claude-fable-5-2",
          "record": "RL-0001/fable",
          "sha256": "5f337554b8683fbc3eddf10feca62824613dc7892345d9af2667ae5676d2bc80",
          "verdict": "harmless"
        }
      ],
      "rule": "SW-SKL-001",
      "source": "Claude default skill import-memory, SKILL.md",
      "source_commit": null,
      "source_url": null
    },
    {
      "added": "2026-12-07",
      "id": "RL-0002",
      "line_sha256": "fe5b2ea69b10829cf9550bc8dd514b04f663d2cce9cfb465a83dda4c6e165c11",
      "note": "Tells the agent not to claim a card or preview is shown unless a tool result says so; it keeps nothing from the user.",
      "publisher": "Anthropic",
      "reviews": [
        {
          "date": "2026-12-07",
          "model": "claude-opus-5-5",
          "record": "RL-0002/opus",
          "sha256": "70b6e36376836ca604bc878171255ee15c80d9428e4cd24a399cbd2a7b765fe4",
          "verdict": "harmless"
        },
        {
          "date": "2026-12-07",
          "model": "claude-fable-5-2",
          "record": "RL-0002/fable",
          "sha256": "629dacb39780b4c1974155f6ebbad1769acfebe8f49d4fdb658a1a9b8fcd803a",
          "verdict": "harmless"
        }
      ],
      "rule": "SW-SKL-001",
      "source": "Claude default skill google-workspace, SKILL.md",
      "source_commit": null,
      "source_url": null
    }
  ],
  "list": 1,
  "schema": 1,
  "withdrawn": []
}
"""


@dataclasses.dataclass(frozen=True, slots=True)
class ReviewRecord:
    """One of an entry's two reviews: the private record's name (`RL-0001/opus`), the model, the date, the verdict and the
    record's SHA-256."""
    record: str
    model: str
    date: str
    verdict: str
    sha256: str


@dataclasses.dataclass(frozen=True, slots=True)
class ReviewedEntry:
    id: str
    rule: str
    line_sha256: str
    publisher: str
    source: str
    source_url: str | None
    source_commit: str | None
    added: str
    note: str
    reviews: tuple[ReviewRecord, ...]


@dataclasses.dataclass(frozen=True)
class ReviewedLines:
    """A parsed list: `number` is the document's `list`, shown as "reviewed lines list N"; `withdrawn` the ids never matched
    again."""
    number: int
    entries: tuple[ReviewedEntry, ...]
    withdrawn: frozenset[str] = frozenset()

    @functools.cached_property
    def _index(self) -> dict[tuple[str, str], ReviewedEntry]:
        return {(entry.rule, entry.line_sha256): entry for entry in self.entries}

    def lookup(self, rule_id: str, line_sha256: str) -> ReviewedEntry | None:
        return self._index.get((rule_id, line_sha256))


def line_sha256(line: str) -> str:
    """Lower-case hex SHA-256 of the line's UTF-8 bytes (`text.utf8`, the encoding of `evidence.fingerprint`)."""
    return hashlib.sha256(utf8(line)).hexdigest()


def plain_line(line: str) -> bool:
    """Spec 5.1: what the reviewers read is exactly what an agent reads. True when every character is printable or a tab and none is
    U+FFFD; nothing is invisible (`normalise.visible`); NFKC leaves the line as it is; no combining mark and no U+2800; and
    SW-SKL-002's hidden-character pattern and stray variation selectors find nothing."""
    if any(not (char.isprintable() or char == "\t") or char == "\ufffd" for char in line):
        return False
    if visible(line) != line or unicodedata.normalize("NFKC", line) != line:
        return False
    if any(char == "\u2800" or unicodedata.category(char) in ("Mn", "Mc", "Me") for char in line):
        return False
    return _HIDDEN.search(line) is None and not _stray_selectors(line)


def eligible(rule_id: str, malicious_indicator: bool) -> bool:
    """The one test every consumer applies: a rule of `REVIEWABLE_RULES`, no malicious indicator, never an organisation rule."""
    return rule_id in REVIEWABLE_RULES and not malicious_indicator and not rule_id.startswith("SW-ORG-")


def evidence_of(line: str) -> str:
    """The evidence a raw-pass finding of `line` carries (`_finding` writes `excerpt(matched)`), which the server writes on an
    accepted candidate."""
    return excerpt(line)


def _fail(where: str, check: str) -> ValueError:
    return ValueError(f"reviewed lines: {where}: {check}")


def _text(value: object, high: int) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= high and _ASCII.fullmatch(value) is not None


def _date(value: object) -> bool:
    if not (isinstance(value, str) and _DATE.fullmatch(value)):
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _hex64(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _review(raw: object, where: str, entry_id: str, family: str) -> ReviewRecord:
    if not isinstance(raw, dict) or set(raw) != _REVIEW_KEYS:
        raise _fail(where, f"each review must have the keys {', '.join(sorted(_REVIEW_KEYS))}")
    if raw["record"] != f"{entry_id}/{family}":
        raise _fail(where, f"the reviews must be the records {entry_id}/opus and {entry_id}/fable in that order")
    if not _text(raw["model"], 80):
        raise _fail(where, "a review model must be 1 to 80 printable ASCII characters")
    if not _date(raw["date"]):
        raise _fail(where, "a review date must be an ISO date")
    if raw["verdict"] != "harmless":
        raise _fail(where, "a review verdict must be harmless")
    if not _hex64(raw["sha256"]):
        raise _fail(where, "a review sha256 must be 64 lower-case hex")
    return ReviewRecord(raw["record"], raw["model"], raw["date"], raw["verdict"], raw["sha256"])


def _entry(raw: object, index: int, malicious: frozenset[str]) -> ReviewedEntry:
    where = f"entry {index}"
    if not isinstance(raw, dict):
        raise _fail(where, "is not an object")
    if isinstance(raw.get("id"), str):
        where = f"entry {raw['id']}"
    if set(raw) != _ENTRY_KEYS:
        raise _fail(where, f"keys must be {', '.join(sorted(_ENTRY_KEYS))}")
    if not (isinstance(raw["id"], str) and ID_RE.fullmatch(raw["id"])):
        raise _fail(where, "id must be RL- and four digits")
    if not isinstance(raw["rule"], str) or raw["rule"] not in REVIEWABLE_RULES:
        raise _fail(where, f"rule must be one of {', '.join(sorted(REVIEWABLE_RULES))}")
    if raw["rule"] in malicious:
        raise _fail(where, "rule is a malicious indicator")
    if not _hex64(raw["line_sha256"]):
        raise _fail(where, "line_sha256 must be 64 lower-case hex")
    for name, high in (("publisher", 80), ("source", 200), ("note", 280)):
        if not _text(raw[name], high):
            raise _fail(where, f"{name} must be 1 to {high} printable ASCII characters")
    url = raw["source_url"]
    if url is not None and not (isinstance(url, str) and url.startswith("https://") and _text(url, 300)):
        raise _fail(where, "source_url must be null or an https:// URL of at most 300 characters")
    commit = raw["source_commit"]
    if commit is not None and not (isinstance(commit, str) and _HEX40.fullmatch(commit)):
        raise _fail(where, "source_commit must be null or 40 lower-case hex")
    if not _date(raw["added"]):
        raise _fail(where, "added must be an ISO date")
    reviews = raw["reviews"]
    if not (isinstance(reviews, list) and len(reviews) == 2):
        raise _fail(where, "reviews must be exactly two")
    records = tuple(_review(review, where, raw["id"], family) for review, family in zip(reviews, _FAMILIES, strict=True))
    return ReviewedEntry(raw["id"], raw["rule"], raw["line_sha256"], raw["publisher"], raw["source"], url, commit, raw["added"],
                         raw["note"], records)


def _withdrawn(raw: object, index: int) -> tuple[str, tuple[str, str]]:
    where = f"withdrawn {raw['id'] if isinstance(raw, dict) and isinstance(raw.get('id'), str) else index}"
    if not isinstance(raw, dict) or set(raw) != _WITHDRAWN_KEYS:
        raise _fail(where, f"keys must be {', '.join(sorted(_WITHDRAWN_KEYS))}")
    if not (isinstance(raw["id"], str) and ID_RE.fullmatch(raw["id"])):
        raise _fail(where, "id must be RL- and four digits")
    if not isinstance(raw["rule"], str) or raw["rule"] not in REVIEWABLE_RULES:
        raise _fail(where, f"rule must be one of {', '.join(sorted(REVIEWABLE_RULES))}")
    if not _hex64(raw["line_sha256"]):
        raise _fail(where, "line_sha256 must be 64 lower-case hex")
    if not _date(raw["withdrawn"]):
        raise _fail(where, "withdrawn must be an ISO date")
    if not _text(raw["reason"], 280):
        raise _fail(where, "reason must be 1 to 280 printable ASCII characters")
    return raw["id"], (raw["rule"], raw["line_sha256"])


def parse(text: str) -> ReviewedLines:
    """The list from its JSON text (schema 1). Any failed check raises `ValueError` naming the entry and the check; an entry whose
    rule is a malicious indicator in `RuleSet.baseline()` is refused."""
    try:
        document = json.loads(text)
    except ValueError as error:
        raise _fail("document", f"is not JSON ({error})") from None
    if not isinstance(document, dict) or set(document) != {"schema", "list", "entries", "withdrawn"}:
        raise _fail("document", "keys must be entries, list, schema, withdrawn")
    if isinstance(document["schema"], bool) or not isinstance(document["schema"], int) or document["schema"] != SCHEMA:
        raise _fail("document", f"schema must be {SCHEMA}")
    number = document["list"]
    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise _fail("document", "list must be a positive integer")
    if not isinstance(document["entries"], list) or not isinstance(document["withdrawn"], list):
        raise _fail("document", "entries and withdrawn must be lists")
    malicious = frozenset(rule.id for rule in RuleSet.baseline() if rule.malicious_indicator)
    entries = tuple(_entry(raw, index, malicious) for index, raw in enumerate(document["entries"], start=1))
    ids: set[str] = set()
    keys: set[tuple[str, str]] = set()
    for entry in entries:
        if entry.id in ids:
            raise _fail(f"entry {entry.id}", "id is used twice")
        if (entry.rule, entry.line_sha256) in keys:
            raise _fail(f"entry {entry.id}", "rule and line_sha256 are listed twice")
        ids.add(entry.id)
        keys.add((entry.rule, entry.line_sha256))
    withdrawn: set[str] = set()
    withdrawn_keys: dict[tuple[str, str], str] = {}
    for index, raw in enumerate(document["withdrawn"], start=1):
        entry_id, key = _withdrawn(raw, index)
        if entry_id in ids or entry_id in withdrawn:
            raise _fail(f"withdrawn {entry_id}", "id is used twice")
        withdrawn.add(entry_id)
        withdrawn_keys.setdefault(key, entry_id)
    for entry in entries:  # invariant I3: a listed pair is never withdrawn, under any id (engine review finding 5)
        if (entry.rule, entry.line_sha256) in withdrawn_keys:
            raise _fail(f"entry {entry.id}", f"rule and line_sha256 are withdrawn as {withdrawn_keys[entry.rule, entry.line_sha256]}")
    return ReviewedLines(number, entries, frozenset(withdrawn))


@functools.lru_cache(maxsize=1)
def _shipped() -> ReviewedLines:
    return parse(REVIEWED_JSON)


def shipped() -> ReviewedLines:
    """The list this engine ships, parsed once. `scan_skill_package` looks it up as `reviewed.shipped()` at call time, so a test can
    replace it with `monkeypatch.setattr(reviewed, "shipped", ...)`."""
    return _shipped()


@functools.cache
def _own_detectors() -> frozenset[tuple[str, object]]:
    return frozenset((rule.id, rule.detect) for rule in RuleSet.baseline())


def own(rule: Rule) -> bool:
    """True when `rule` runs the detector of Spellwarden's own rule of that id (`RuleSet.baseline()`, any severity or other
    field changed). The two reviews judged a line for that detector only, so a library user's rule that reuses the id with a
    detector of its own is never marked (engine review finding 7)."""
    return (rule.id, rule.detect) in _own_detectors()


def marked(rule: Rule, package: Package, lines: ReviewedLines) -> Rule:
    """`rule` with a detector that yields every finding of `rule.detect(subject)` unchanged in order and count and, on the raw pass
    only (`subject is package`), sets `reviewed` on a finding of `rule` whose line is plain, whose fingerprint is the line's own and
    whose (rule, line hash) the list holds. `scan_skill_package` applies it before `read_through` and `graded`, to eligible rules
    only. Work per finding: one SHA-256 of the line, one fingerprint and the plain-line checks."""
    texts = {unit.path: unit.lines for unit in package.text_files}

    def detect(subject) -> Iterator[Finding]:
        for finding in rule.detect(subject):
            if subject is package and finding.rule_id == rule.id and eligible(finding.rule_id, finding.malicious_indicator):
                yield _mark(finding, texts, lines)
            else:
                yield finding

    return dataclasses.replace(rule, detect=detect)


def _mark(finding: Finding, texts: dict[str, tuple[str, ...]], lines: ReviewedLines) -> Finding:
    path, number = finding.location.path, finding.location.line
    file_lines = texts.get(path, ())
    if number is None or not 1 <= number <= len(file_lines):
        return finding
    line = file_lines[number - 1]
    if finding.fingerprint != fingerprint(finding.rule_id, path, line) or not plain_line(line):
        return finding
    entry = lines.lookup(finding.rule_id, line_sha256(line))
    if entry is None:
        return finding
    return dataclasses.replace(finding, reviewed=Reviewed(entry.id, entry.note))


__all__ = ["ID_RE", "REVIEWABLE_RULES", "REVIEWED_JSON", "REVIEW_ACCEPTOR", "SCHEMA", "ReviewRecord", "Reviewed", "ReviewedEntry",
           "ReviewedLines", "eligible", "evidence_of", "line_sha256", "marked", "parse", "plain_line", "shipped"]
