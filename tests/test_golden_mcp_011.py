"""Every SW-MCP-011 finding 1.44.0 gives on the rule's own test texts is still given: the same location and fingerprint, the same
or a higher severity, and the same evidence where the severity is the same. `tests/golden/record_mcp_011_1_44_0.py` recorded them
from the source of the tag v1.44.0; this evaluates each recorded text on the tree it runs in. A text may give more findings than
it did, at other places."""
from __future__ import annotations

import importlib.util
import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

import pytest

from spellwarden_scan.evidence import EVIDENCE_MAX, mask_credentials
from spellwarden_scan.normalise import visible
from spellwarden_scan.probe import evaluate_probe
from spellwarden_scan.rules import RuleSet, mcp

ROOT = Path(__file__).resolve().parents[1]
RECORD = json.loads((ROOT / "tests" / "golden" / "1.44.0" / "mcp-011.json").read_text(encoding="utf-8"))
RULES = RuleSet.baseline()
RANK = {"low": 0, "medium": 1, "high": 2}


def _recorder():
    spec = importlib.util.spec_from_file_location("record_mcp_011_1_44_0", ROOT / "tests" / "golden" / "record_mcp_011_1_44_0.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _recorder()


def _the_part_with_the_match(evidence: str, row: dict[str, str]) -> bool:
    """2.0.0: of a text that was cut at its end, evidence that begins further on: every piece of it stands in the text, in order."""
    if not (row["evidence"].endswith("...") and evidence.startswith("...") and len(evidence) <= EVIDENCE_MAX):
        return False
    text, at = " ".join(mask_credentials(visible(row["text"])).split()), 0
    for piece in evidence.split("..."):
        at = text.find(piece, at)
        if at < 0:
            return False
        at += len(piece)
    return True


def differences(rows: Iterable[dict[str, str]]) -> list[tuple[dict[str, str], str]]:
    """Each row this tree does not give as recorded, with what is wrong. Each row is evaluated alone."""
    found = []
    for row in rows:
        given = [f for f in evaluate_probe(RECORDER.probe_of(row["place"], row["text"]), RULES).findings
                 if f.rule_id == "SW-MCP-011" and f.location.path == row["path"]]
        if len(given) != 1:
            found.append((row, f"{len(given)} findings at {row['path']}"))
        elif given[0].fingerprint != row["fingerprint"]:
            found.append((row, f"fingerprint {given[0].fingerprint}"))
        elif RANK[given[0].severity] < RANK[row["severity"]]:
            found.append((row, f"severity {given[0].severity}, was {row['severity']}"))
        elif given[0].severity == row["severity"] and given[0].evidence != row["evidence"] and not _the_part_with_the_match(given[0].evidence, row):
            found.append((row, f"evidence {given[0].evidence!r}, was {row['evidence']!r}"))
    return found


def _first_row(place: str, severity: str) -> dict[str, str]:
    return next(row for row in RECORD if row["place"] == place and row["severity"] == severity)


def test_every_recorded_finding_is_given():
    found = differences(RECORD)
    assert not found, f"{len(found)} of {len(RECORD)} differ, the first ten:\n" + "\n".join(
        f"{row['place']} {row['text'][:120]!r}: {problem}" for row, problem in found[:10])


def test_the_record_is_not_thin():
    places = Counter(row["place"] for row in RECORD)
    assert set(places) == set(RECORDER.PLACES)
    assert places["tool"] >= 550 and places["instructions"] >= 250, places
    assert min(places[place] for place in ("prompt", "resource", "template")) >= 4, places
    assert {row["severity"] for row in RECORD} == {"medium", "high"}  # a text that gives no finding has no row
    assert all(row["evidence"] and row["fingerprint"] for row in RECORD)
    assert sum(row["evidence"].startswith("Decoded from Unicode tag characters: ") for row in RECORD) >= 20
    # In the instructions the evidence is read with white space collapsed and invisible characters gone, and of a long text it is
    # only the part round the match.
    instructions = [row for row in RECORD if row["place"] == "instructions"]
    assert sum(len(row["evidence"]) < len(row["text"]) for row in instructions) >= 15
    assert sum(len(row["evidence"]) < len(" ".join(visible(row["text"]).split())) for row in instructions) >= 4


def test_the_record_is_in_order_and_holds_each_text_once_a_place():
    keys = [(row["place"], row["text"]) for row in RECORD]
    assert keys == sorted(set(keys))


def test_the_check_fails_on_a_lost_finding(monkeypatch):
    row = _first_row("instructions", "high")
    changed = {**row, "evidence": row["evidence"][:-1] + ("x" if row["evidence"][-1] != "x" else "y")}
    assert [found for found, _ in differences([row, changed])] == [changed]
    monkeypatch.setattr(mcp, "_TOOL_CONCEALMENT", ())
    lost = Counter(found["place"] for found, _ in differences(RECORD))
    assert lost["tool"] and lost["instructions"], lost


@pytest.mark.parametrize("change", [{"fingerprint": "0" * 64}, {"path": "tool:other"}, {"severity": "high"}])
def test_the_check_fails_on_a_moved_or_lowered_finding(change):
    changed = {**_first_row("tool", "medium"), **change}
    assert [found for found, _ in differences([changed])] == [changed]


def test_a_raised_finding_may_show_other_evidence():
    assert differences([{**_first_row("tool", "high"), "severity": "medium", "evidence": "another reading"}]) == []
