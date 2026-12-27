"""`evaluate_probe` gives what it gave at the commit `tests/golden/record_probe_4ee145bf.py` names: the whole result of each recorded
probe, findings, order, evidence and counts, but for the versions of the scanner and of its rules. A change of the rules that is meant
to change a result says so and records anew; a change made for speed leaves every digest as it is."""
from __future__ import annotations

import dataclasses
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from spellwarden_scan import RULES_VERSION, RuleSet, __version__, evaluate_probe
from spellwarden_scan.normalise import JOINED_WORDS

ROOT = Path(__file__).resolve().parents[1]
RECORD: dict[str, str] = json.loads((ROOT / "tests" / "golden" / "probe-4ee145bf.json").read_text(encoding="utf-8"))
# 2.0.0: the evidence of a text of more than 300 characters shows the part that holds the match. One text of the record, which stands in it
# under two names, had its match behind the cut; its findings, severities and fingerprints are the recorded ones.
MOVED = {"golden:867": "291f5d8ea673d753", "text:85d643914220": "d2dc4693428e7934"}
RULES = RuleSet.baseline()


def _recorder():
    spec = importlib.util.spec_from_file_location("record_probe_4ee145bf", ROOT / "tests" / "golden" / "record_probe_4ee145bf.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECORDER = _recorder()


def result_of(name: str):
    """The result of one recorded input under the baseline rules."""
    probe, arguments = next((probe, arguments) for case, probe, arguments in RECORDER.cases(ROOT) if case == name)
    return evaluate_probe(probe, RULES, **arguments)


def test_every_recorded_input_gives_the_recorded_result():
    # A text written in a test file after the record was made has no digest: nothing says what it gave.
    given = {name: value for name, value in RECORDER.digests(ROOT).items() if name in RECORD or not name.startswith("text:")}
    differ = sorted(name for name, value in given.items() if MOVED.get(name, RECORD.get(name)) != value)
    assert not differ, f"{len(differ)} of {len(given)} differ, the first ten: {', '.join(differ[:10])}"


def test_the_record_is_not_thinned_out():
    names = {name for name, _, _ in RECORDER.cases(ROOT)}
    recorded_texts = {name for name in RECORD if name.startswith("text:")}
    assert sorted(RECORD.keys() - recorded_texts - names) == []
    assert len(recorded_texts) == 2806
    assert len(recorded_texts & names) >= 0.9 * len(recorded_texts)


def test_the_two_versions_are_the_packages():
    result = result_of("made:many-texts")
    assert (result.scanner_version, result.rules_version) == (__version__, RULES_VERSION)


def test_the_digest_leaves_out_the_two_versions_and_nothing_else():
    result = result_of("made:many-texts")
    digest = RECORDER.digest(result)
    assert RECORDER.digest(dataclasses.replace(result, scanner_version="0.0.0", rules_version="0")) == digest
    first, second, *others = result.findings
    for changed in ({"findings": (dataclasses.replace(first, evidence="other words"), second, *others)},
                    {"findings": (second, first, *others)}, {"truncated": result.truncated + 1}):
        assert RECORDER.digest(dataclasses.replace(result, **changed)) != digest, changed.keys()


def test_the_first_hundred_are_the_ones_of_the_base_commit():
    """The findings on texts with joined words come last, so they are the ones a rule's cap leaves out."""
    result = result_of("made:many-texts")
    joined = [found.evidence.startswith(JOINED_WORDS) for found in result.findings]
    assert {found.rule_id for found in result.findings} == {"SW-MCP-011"}
    assert (joined.count(False), joined.count(True), result.truncated) == (60, 40, 20)
    assert RECORDER.digest(result) == RECORD["made:many-texts"]


def test_the_recorder_refuses_another_scanner_than_the_one_it_took(monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "path", list(sys.path))
    with pytest.raises(SystemExit, match="the scanner imported is "):
        RECORDER.import_base(tmp_path)
