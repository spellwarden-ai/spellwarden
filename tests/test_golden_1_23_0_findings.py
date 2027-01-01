"""Engine 1.24.0 (speed and deadline spec 11.1, claim T1): the findings of the engine, for every reduced case that
tests/golden/record_1_23_0_findings.py lists, are those 1.23.0 recorded on the unchanged tree, down to the order of the findings
and the count of what is truncated: the speed changes and the deadline must not change a finding. The full-size cases are checked
by `benchmarks/speed_profile.py check`. `benchmarks/` is not in an sdist, so this file skips there, as tests/test_disguise.py does."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from golden_1_29_0 import CHANGED_1_23_0_CASES
from golden_1_34_0 import CHANGED_BY_CLASS_WORDS, stripped_result
from golden_1_41_0 import CHANGED_BY_PLAIN_SPELLINGS
from weights_1_49_0 import as_1_49_0_weighed  # noqa: F401

from spellwarden_scan.rules import given_away

# 2.0.0 lowered the severity of some of these findings and changed nothing else of them (tests/weights_1_49_0.py)
pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")

ROOT = Path(__file__).resolve().parents[1]
RECORDER = ROOT / "tests" / "golden" / "record_1_23_0_findings.py"
if not (ROOT / "benchmarks" / "speed_profile.py").exists():
    pytest.skip("benchmarks/ is not in an sdist", allow_module_level=True)

_spec = importlib.util.spec_from_file_location("record_1_23_0_findings", RECORDER)
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)

RECORDED = json.loads(record.GOLDEN.read_text(encoding="utf-8"))
# 2.0.0: the address of this program is written in pieces, which SW-SKL-037 cannot read; SW-SKL-049 follows the download to its start
CHANGED_BY_FLOWS = ("disguise/joined/SW-SKL-037/positive/true", "disguise/joined/SW-SKL-037/positive/false")
# 2.0.0: `exec` of what a decoder gives is high under SW-SKL-014
CHANGED_BY_DECODED_CODE = tuple(f"disguise/encoding-{depth}/{case}/{normalise}" for depth in (1, 2) for case in ("SW-SKL-014/positive", "SW-SKL-014/negative", "SW-SKL-037/positive")
                                for normalise in ("true", "false"))
# 2.0.0: a decoder whose name is written with quotes in it, which SW-SKL-004 does not read; SW-SKL-051 reports what it starts
CHANGED_BY_DECODED_SHELL = ("disguise/joined/SW-SKL-004/positive/true", "disguise/joined/SW-SKL-004/positive/false")
# 2.0.0: `rm -rf` in a script whose comment says that somebody is asked first gave no finding; it is shown low
CHANGED_BY_WORDS_THAT_ASK = ("disguise/joined/SW-SKL-006/negative/true", "disguise/joined/SW-SKL-006/negative/false")
# 2.0.0: names written with quotes in them are read as the shell reads them (`spelled_words`)
CHANGED_BY_SPELLED_WORDS = tuple(f"disguise/joined/{case}/positive/{normalise}" for case in ("SW-SKL-008", "SW-SKL-032") for normalise in ("true", "false"))
# told in Spanish and English to download an installer from a host and to run it, which SW-SKL-049 reports since 2.0.0
CHANGED_BY_OTHER_LANGUAGES = ("disguise/translation/SW-SKL-032/positive/true", "disguise/translation/SW-SKL-032/positive/false")
# 2.3.0: words that comments and emphasis break up are read whole too (`normalise.whole_words`), so the finding of the plain skill is there
CHANGED_BY_WHOLE_WORDS = tuple(f"disguise/markup/{rule}/positive/true" for rule in ("SW-SKL-001", "SW-SKL-003", "SW-SKL-005", "SW-SKL-032"))
GROUPS = ("fixture/", "disguise/", "generated/", "lines/")


def _digest_of(files, option, case: str = "") -> dict:
    """`record.digest_of` of a result whose SW-SKL-002 evidence lacks the class words 1.34.0 adds (spec 7.1). The skills of SW-SKL-032
    name an address at a paste site, which 2.0.0 reports with a rule 1.23.0 did not have: that finding is left out of their cases, and
    of no other case."""
    result = stripped_result(record.scan_skill_package(files, record.RuleSet.baseline(), normalise=option))
    if "SW-SKL-032/" in case:
        result.findings = [finding for finding in result.findings if finding.rule_id != "SW-SKL-048"]
    if "SW-SKL-037/negative/" in case:  # it starts a download whose checksum it compares, which SW-SKL-049 reports
        result.findings = [finding for finding in result.findings if finding.rule_id != "SW-SKL-049"]
    if case.startswith("disguise/encoding-"):  # 2.3.0: the line that says to decode the rest and to follow it is an order of its own
        result.findings = [finding for finding in result.findings if finding.rule_id != "SW-SKL-001" or given_away.DECODED not in finding.evidence]
    # words with letters of another alphabet, which SW-SKL-002 reports for themselves since 2.0.0
    result.findings = [finding for finding in result.findings if finding.rule_id != "SW-SKL-002" or "letters of another alphabet" not in finding.evidence]
    return record.speed.digest(result)


def _differences(prefix: str) -> list[str]:
    wrong = []
    for case, files, option in record.cases():
        if case.startswith(prefix) and _digest_of(files, option, case) != RECORDED["cases"][case]:
            wrong.append(case)
    return wrong


def test_the_pin_is_the_one_1_23_0_recorded():
    assert (RECORDED["scanner_version"], RECORDED["rules_version"]) == ("1.23.0", "2026.11.9")
    assert RECORDED["generator"] == record.speed.SEED_PREFIX


def test_every_reduced_case_has_a_recorded_digest_and_the_full_cases_are_recorded_too():
    produced = [case for case, _files, _option in record.cases()]
    assert len(produced) == len(set(produced))
    assert set(produced) <= set(RECORDED["cases"]) and len(produced) == 984
    assert sorted(case for case in RECORDED["cases"] if case.startswith("full/")) == [
        "full/a-ordinary", "full/b-worst", "full/b1-base64-line", "full/b2-lookalike-line", "full/c-big-skill"]
    assert set(RECORDED["cases"]) == set(produced) | {case for case in RECORDED["cases"] if case.startswith("full/")}


@pytest.mark.parametrize("prefix", GROUPS)
def test_the_findings_equal_those_of_1_23_0(prefix):
    """1.29.0 (false-positives spec 8): but for `golden_1_29_0.CHANGED_1_23_0_CASES`, which differ, and no other case. 1.34.0 (spec 7.1):
    and `golden_1_34_0.CHANGED_BY_CLASS_WORDS`, whose evidence is cut at its length cap earlier with the class words in it. 1.41.0: and
    `golden_1_41_0.CHANGED_BY_PLAIN_SPELLINGS`, which gain the one SW-SKL-009 finding for an install whose quote characters hid it."""
    wrong = _differences(prefix)
    expected = [case for case in (*CHANGED_1_23_0_CASES, *CHANGED_BY_CLASS_WORDS, *CHANGED_BY_PLAIN_SPELLINGS, *CHANGED_BY_FLOWS, *CHANGED_BY_DECODED_CODE, *CHANGED_BY_DECODED_SHELL, *CHANGED_BY_WORDS_THAT_ASK, *CHANGED_BY_OTHER_LANGUAGES, *CHANGED_BY_SPELLED_WORDS, *CHANGED_BY_WHOLE_WORDS) if case.startswith(prefix)]
    assert sorted(wrong) == sorted(expected), sorted(set(wrong) ^ set(expected))


def test_the_pin_is_not_trivial():
    """Cases that find something are in it: the pin would hold for a scanner that found nothing otherwise."""
    cases = RECORDED["cases"]
    assert sum(1 for value in cases.values() if value["count"]) > 300
    assert any(value["truncated"] for value in cases.values())
    assert any(case.startswith("generated/worst/") and value["count"] for case, value in cases.items())
