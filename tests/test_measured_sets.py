"""The record of a rule's own measurement (P6-9 spec 8.6, claims 26 to 35): `benchmarks/measured_sets.py`, its JSON file and the
release gate `rule_benchmark.py check-measured`. `benchmarks/` is not in an sdist, so this file skips there."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest
import yaml

from spellwarden_scan import RuleSet
from manual import manual

ROOT = Path(__file__).resolve().parents[1]
MEASURED = ROOT / "benchmarks" / "measured_sets.py"
if not (ROOT / "benchmarks" / "rule_benchmark.py").exists():
    pytest.skip("benchmarks/ is not in an sdist", allow_module_level=True)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ms = _load("measured_sets", MEASURED)
rb = _load("rule_benchmark_for_measured_sets", ROOT / "benchmarks" / "rule_benchmark.py")


def measured(positive: int = 30, benign: int = 10, **more) -> dict:
    """A valid `measured` record whose holdout has `positive` and `benign` units, everything else consistent."""
    labelled = positive + benign
    value, (low, high) = positive / labelled, ms.wilson(positive, labelled)
    record = {
        "status": "measured", "set": "sw-mcp-013-v1", "frozen_sha256": "a" * 64, "frozen_at": "2026-12-01",
        "frame": {"units": 35000, "kind": "tool signatures", "collected": "2026-11-28", "components": 900},
        "split": {"tuning_units": 17000, "holdout_units": 18000},
        "g0": {"flagged_units": 80, "components": 30, "passed": True},
        "tuning": {"rounds": 2, "flagged": 40, "positive": 30, "benign": 10},
        "holdout": {"flagged": labelled + 2, "positive": positive, "benign": benign, "ambiguous": 1, "error": 1},
        "precision": {"value": round(value, 3), "low": round(low, 3), "high": round(high, 3)},
        "recall": {"value": 0.1, "low": 0.0, "high": 0.2, "method": "posterior of the sampled strata"},
        "planted_catch": {"caught": 90, "planted": 100}, "owner_audit": {"items": 150, "agreement": 0.9},
        "severity": ms.severity_for(positive, benign), "measured_on": "2026-12-02", "candidate_commit": "b" * 40,
        "kinds": ["tool"], "limits": ["It does not see local servers."],
    }
    record.update(more)
    return record


def pending(rule_id: str) -> dict:
    return {"status": "pending", "set": rule_id.lower() + "-v1", "limits": ["It does not see everything."]}


def document(**records: dict) -> dict:
    return {"measured_sets": 1, "rules": {rule_id.replace("_", "-"): record for rule_id, record in records.items()}}


# --- severity_for (claim 27) --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("positive, benign, expected", [
    (14, 6, "medium"), (13, 7, None), (18, 2, "high"), (17, 3, "medium"), (25, 5, "high"), (24, 6, "medium"), (36, 24, "medium"),
    (35, 25, None), (19, 0, None), (0, 0, None), (10, 9, None), (10, 10, None)])
def test_severity_for_at_each_edge(positive, benign, expected):
    assert ms.severity_for(positive, benign) == expected


def test_the_table_of_the_spec_is_the_least_number_of_positives():
    needed = {20: (14, 18), 25: (17, 21), 30: (19, 25), 40: (25, 32), 60: (36, 48), 100: (60, 80)}
    for labelled, (for_medium, for_high) in needed.items():
        least_medium = next(p for p in range(labelled + 1) if ms.severity_for(p, labelled - p) is not None)
        least_high = next(p for p in range(labelled + 1) if ms.severity_for(p, labelled - p) == "high")
        assert (least_medium, least_high) == (for_medium, for_high), labelled


def test_below_twenty_labelled_units_is_never_assessable():
    assert all(ms.severity_for(positive, 19 - positive) is None for positive in range(20))


def test_the_interval_is_the_one_of_the_benchmark():
    for found, total in ((0, 0), (1, 1), (14, 20), (36, 60), (100, 100), (3, 1000)):
        assert ms.wilson(found, total) == rb.wilson(found, total)


# --- check_record (claim 26) --------------------------------------------------------------------------------------------------

def test_a_consistent_measured_record_is_valid():
    assert ms.check_record("SW-MCP-013", measured()) == []
    assert ms.check_record("SW-MCP-013", measured(recall=None, planted_catch=None)) == []


def test_a_precision_that_does_not_match_its_counts_is_refused():
    record = measured()
    record["precision"] = {**record["precision"], "value": record["precision"]["value"] + 0.002}
    assert any("precision.value" in problem for problem in ms.check_record("SW-MCP-013", record))
    record = measured()
    record["precision"] = {**record["precision"], "low": record["precision"]["low"] - 0.01}
    assert any("precision.low" in problem for problem in ms.check_record("SW-MCP-013", record))
    record = measured()
    record["precision"] = {**record["precision"], "high": 1.0}
    assert any("precision.high" in problem for problem in ms.check_record("SW-MCP-013", record))


def test_a_severity_other_than_the_one_the_counts_give_is_refused():
    assert any("severity" in problem for problem in ms.check_record("SW-MCP-013", measured(30, 10, severity="high")))  # 0.75: medium
    assert any("severity" in problem for problem in ms.check_record("SW-MCP-013", measured(36, 4, severity="medium")))  # 0.90: high
    assert ms.check_record("SW-MCP-013", measured(36, 4)) == [] and measured(36, 4)["severity"] == "high"


def test_a_measured_record_that_misses_the_bar_is_refused():
    record = measured(10, 10, severity="medium")
    assert any("does not meet the bar" in problem for problem in ms.check_record("SW-MCP-013", record))
    record = measured(10, 5, severity="medium")  # fewer than 20 labelled
    assert any("does not meet the bar" in problem for problem in ms.check_record("SW-MCP-013", record))


def test_flagged_must_be_the_sum_of_its_parts():
    record = measured()
    record["holdout"]["flagged"] += 1
    assert any("holdout.flagged" in problem for problem in ms.check_record("SW-MCP-013", record))


def test_the_count_gate_must_have_passed():
    record = measured()
    record["g0"] = {"flagged_units": 59, "components": 30, "passed": False}
    assert any("count gate" in problem for problem in ms.check_record("SW-MCP-013", record))
    record["g0"] = {"flagged_units": 59, "components": 30, "passed": True}
    assert any("count gate" in problem for problem in ms.check_record("SW-MCP-013", record))
    record["g0"] = {"flagged_units": 80, "components": 19, "passed": True}
    assert any("count gate" in problem for problem in ms.check_record("SW-MCP-013", record))


def test_a_long_string_and_an_unknown_key_are_refused():
    assert any("longer than 300" in p for p in ms.check_record("SW-MCP-013", measured(limits=["x" * 301])))
    assert any("unknown member" in p for p in ms.check_record("SW-MCP-013", measured(sample="a tool name")))
    record = measured()
    record["frame"]["host"] = "example.org"
    assert any("frame" in p for p in ms.check_record("SW-MCP-013", record))


def test_the_shape_of_each_status():
    assert ms.check_record("SW-MCP-013", pending("SW-MCP-013")) == []
    assert any("pending" in p for p in ms.check_record("SW-MCP-013", {**pending("SW-MCP-013"), "frozen_at": "2026-12-01"}))
    withdrawn = {**pending("SW-MCP-013"), "status": "withdrawn", "reason": "g0_failed",
                 "g0": {"flagged_units": 12, "components": 5, "passed": False}}
    assert ms.check_record("SW-MCP-013", withdrawn) == []
    assert ms.check_record("SW-MCP-013", {**withdrawn, "reason": "because"}) != []
    assert ms.check_record("SW-MCP-013", {**pending("SW-MCP-013"), "status": "withdrawn", "reason": "g0_failed"}) != []
    assert ms.check_record("SW-MCP-013", {"status": "done", "set": "x", "limits": ["a"]}) != []
    assert ms.check_record("SW-MCP-013", "text") != []
    assert ms.check_record("SW-XXX-001", pending("SW-MCP-013")) != []


def test_dates_and_hashes_are_checked():
    assert any("not a date" in p for p in ms.check_record("SW-MCP-013", measured(measured_on="yesterday")))
    assert any("not a hash" in p for p in ms.check_record("SW-MCP-013", measured(frozen_sha256="abc")))
    assert any("not a hash" in p for p in ms.check_record("SW-MCP-013", measured(candidate_commit="b" * 39)))


# --- the file and the gate (claim 28) -------------------------------------------------------------------------------------------

REGISTERED = {"SW-SKL-038": "medium", "SW-MCP-013": "medium", "SW-CFG-015": "medium"}
SKILL_RECALL = ("SW-SKL-041", "SW-SKL-042")  # 1.33.0 (owner decision D49): pending until the release measures them
TEXT_RULES = ("SW-SKL-039", "SW-SKL-040")  # 1.34.0 (text reading model spec 14.2): pending until the release measures them


def all_pending() -> dict:
    return document(**{rule_id: pending(rule_id) for rule_id in ms.PENDING_RULES})


def test_the_committed_file_is_valid_pins_the_three_rules_and_is_written_in_the_file_form():
    path = ROOT / "benchmarks" / "measured_sets.json"
    text = path.read_text(encoding="utf-8")
    loaded = json.loads(text)
    assert ms.check_document(loaded) == [] and text == ms.dump(loaded) and text.isascii()
    assert set(loaded["rules"]) == set(ms.PENDING_RULES)


def test_the_development_gate_accepts_pending_records_and_needs_a_record_for_each_registered_rule():
    assert ms.release_problems(all_pending(), REGISTERED, release=False) == []
    missing = all_pending()
    del missing["rules"]["SW-MCP-013"]
    assert ms.release_problems(missing, REGISTERED, release=False) == ["SW-MCP-013: registered, with no record in measured_sets.json"]
    assert ms.release_problems(missing, {k: v for k, v in REGISTERED.items() if k != "SW-MCP-013"}, release=False) == []


def test_the_release_gate_refuses_a_pending_record_a_different_severity_and_a_withdrawn_rule_still_registered():
    registered = {**REGISTERED, "SW-DEP-001": "high", "SW-DEP-002": "critical", **{rule_id: "high" for rule_id in SKILL_RECALL},
                  **{rule_id: "low" for rule_id in TEXT_RULES}}
    assert ms.release_problems(all_pending(), registered, release=True) == [
        f"{rule_id}: not measured yet, so it cannot be released" for rule_id in ms.PENDING_RULES]
    ready = document(SW_SKL_038=measured(set="sw-skl-038-v1"), SW_MCP_013=measured(36, 4),
                     SW_CFG_015=measured(set="sw-cfg-015-v1"))
    assert ms.release_problems(ready, REGISTERED, release=True) == ["SW-MCP-013: registered at medium and measured at high"]
    ready["rules"]["SW-MCP-013"] = measured()
    assert ms.release_problems(ready, REGISTERED, release=True) == []
    withdrawn = {**pending("SW-CFG-015"), "status": "withdrawn", "reason": "precision_below_bar",
                 "holdout": {"flagged": 40, "positive": 10, "benign": 30, "ambiguous": 0, "error": 0}}
    ready["rules"]["SW-CFG-015"] = withdrawn
    assert ms.release_problems(ready, REGISTERED, release=True) == ["SW-CFG-015: its record says withdrawn and the rule is still registered"]
    assert ms.release_problems(ready, {k: v for k, v in REGISTERED.items() if k != "SW-CFG-015"}, release=True) == []
    ready["rules"]["SW-CFG-015"] = measured(set="sw-cfg-015-v1")
    assert ms.release_problems(ready, {k: v for k, v in REGISTERED.items() if k != "SW-MCP-013"}, release=True) == [
        "SW-MCP-013: has a measured record and is not registered"]


def _run(tmp_path, document_or_text, *args) -> tuple[int, str, str]:
    import contextlib
    import io

    path = tmp_path / "measured_sets.json"
    if document_or_text is not None:
        path.write_text(document_or_text if isinstance(document_or_text, str) else ms.dump(document_or_text), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rb.main(["check-measured", "--records", str(path), *args])
    return code, out.getvalue(), err.getvalue()


def test_check_measured_exits_0_in_development_with_pending_records(tmp_path):
    assert _run(tmp_path, all_pending())[0] == 0


def test_check_measured_release_exits_1_for_a_pending_record(tmp_path):
    code, out, _err = _run(tmp_path, all_pending(), "--release")
    assert code == 1 and "SW-MCP-013: not measured yet" in out and "SW-CFG-015: not measured yet" in out


def test_check_measured_exits_1_for_an_invalid_record(tmp_path):
    broken = all_pending()
    broken["rules"]["SW-SKL-038"]["extra"] = "x"
    code, out, _err = _run(tmp_path, broken)
    assert code == 1 and "unknown member" in out


def test_check_measured_exits_2_for_a_missing_or_unreadable_file(tmp_path):
    code, _out, err = _run(tmp_path, None)
    assert code == 2 and err.startswith("measured_sets: ")
    assert _run(tmp_path, "{not json")[0] == 2


def test_check_measured_reads_the_registered_rules_of_this_checkout():
    assert rb.main(["check-measured"]) == 0
    registered = {rule.id for rule in RuleSet.baseline()}
    assert set(ms.PENDING_RULES) - {"SW-SKL-038"} <= registered and "SW-SKL-038" not in registered


# --- the README block (claim 29) ----------------------------------------------------------------------------------------------------

def test_the_block_of_pending_rules_says_that_no_rule_is_measured():
    assert ms.block(all_pending()) == "No rule is measured on a set of its own in this version.\n"


def test_the_block_has_a_row_for_a_measured_rule_and_a_line_for_a_withdrawn_one_and_no_sample_text():
    withdrawn = {**pending("SW-CFG-015"), "status": "withdrawn", "reason": "g0_failed",
                 "g0": {"flagged_units": 12, "components": 5, "passed": False}}
    text = ms.block(document(SW_SKL_038=pending("SW-SKL-038"), SW_MCP_013=measured(), SW_CFG_015=withdrawn))
    lines = text.splitlines()
    assert lines[0].startswith("| Rule | Set |") and lines[2].startswith("| SW-MCP-013 | 35,000 units of public tool lists of remote MCP servers | 42 (holdout half) |")
    assert "75.0% (59.8% to 85.8%)" in lines[2] and "10.0% (0.0% to 20.0%) " in lines[2] and "| medium | 2026-12-02 |" in lines[2]
    assert "SW-SKL-038" not in text.split("\n\n")[0] and lines[-1] == ("SW-CFG-015 was withdrawn by the count gate before release: 12 flagged units from 5 components, "
                                                                                           "where 60 and 20 were needed; its id stays reserved.")
    assert "It does not see local servers." in lines[2]


def test_the_readme_block_equals_the_record_and_a_wrong_block_is_found(tmp_path):
    readme = manual()
    assert readme.count(ms.README_START) == 1 and readme.count(ms.README_END) == 1
    current = readme[readme.index(ms.README_START) + len(ms.README_START) + 1:readme.index(ms.README_END)]
    assert current == ms.block(json.loads((ROOT / "benchmarks" / "measured_sets.json").read_text(encoding="utf-8")))
    copy_of = tmp_path / "README.md"
    copy_of.write_text(readme.replace(current, "stale\n"), encoding="utf-8")
    assert ms.main(["render", "--check", "--readme", str(copy_of)]) == 1
    assert ms.main(["render", "--readme", str(copy_of)]) == 0
    assert ms.main(["render", "--check", "--readme", str(copy_of)]) == 0
    assert copy_of.read_text(encoding="utf-8") == readme
    with pytest.raises(ValueError):
        ms.with_block("no markers", "x")


# --- the release workflow runs the gate (claim 30) --------------------------------------------------------------------------------------

def test_the_release_workflow_runs_the_gate_in_the_build_job_before_the_checks():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    runs = [step.get("run", "") for step in workflow["jobs"]["build"]["steps"]]
    gate = "uv run --locked python benchmarks/rule_benchmark.py check-measured --release"
    checks = ["uv run --locked ruff check src tests benchmarks", "make check-node", "uv build"]  # the suite itself: the job `tests` (2.4.0)
    assert runs.count(gate) == 1 and all(runs.index(gate) < runs.index(check) for check in checks)
    step = next(step for step in workflow["jobs"]["build"]["steps"] if step.get("run") == gate)
    assert re.fullmatch(r"[A-Za-z][^`$]*", step["name"])


# --- a measured record with a missing, null or out-of-range member is a problem line, never a traceback (r0:F5) ---------------------

def _without(record: dict, *names: str) -> dict:
    return {key: value for key, value in record.items() if key not in names}


def _holdout_without(name: str) -> dict:
    record = measured()
    record["holdout"] = _without(record["holdout"], name)
    return record


@pytest.mark.parametrize("record", [
    _holdout_without("flagged"), _holdout_without("positive"),
    measured(g0=None), measured(g0={}), measured(g0={"flagged_units": 80}),
    measured(precision=None), measured(precision={"value": 0.75}),
    measured(frame=None), measured(frame={}), measured(split=None), measured(tuning=None), measured(owner_audit={}),
    measured(holdout=None), measured(holdout={}),
    measured(kinds=7), measured(kinds=[]), measured(kinds=["nonsense"]), measured(kinds=[3]),
    measured(tuning={"rounds": 99, "flagged": 40, "positive": 30, "benign": 10}),
    measured(tuning={"rounds": 0, "flagged": 40, "positive": 30, "benign": 10}),
])
def test_a_measured_record_with_a_missing_null_or_out_of_range_member_is_a_problem_not_a_traceback(record):
    problems = ms.check_record("SW-MCP-013", record)
    assert problems and all(isinstance(line, str) and "\n" not in line for line in problems)
    assert ms.check_document(document(SW_MCP_013=record)) == problems


def test_a_null_frame_makes_the_release_check_exit_1_and_nothing_renders(tmp_path):
    code, _, _ = _run(tmp_path, document(SW_MCP_013=measured(frame=None)), "--release")
    assert code == 1


def test_the_rounds_of_tuning_may_be_one_to_three():
    for rounds in (1, 2, 3):
        assert ms.check_record("SW-MCP-013", measured(tuning={"rounds": rounds, "flagged": 40, "positive": 30, "benign": 10})) == []


# --- whole-frame records and version 2 (spec 8.6 and 8.1a, claims 31 to 35) --------------------------------------------------------

LIMIT_WHOLE = "The set was scored whole: no part of it was held out, and the rule was not tuned on it."
# The records the `code` tooling wrote are committed here byte for byte (benchmarks/measured_sets.json, current and superseded), so
# claims 33 and 35 read those copies and run everywhere. Setting SPELLWARDEN_RULE_SETS to the tooling's rule-sets directory also
# checks each copy against the tooling's own record.json.
RULE_SETS_ENV = "SPELLWARDEN_RULE_SETS"


def whole_frame(positive: int = 22, benign: int = 0, **more) -> dict:
    """A valid whole-frame `measured` record (spec 8.6): no split, tuning or holdout; `scored` holds the flagged units of the frame."""
    record = measured(positive, benign, set="sw-cfg-015-v2", design="whole_frame")
    for name in ("split", "tuning", "holdout"):
        del record[name]
    record["g0"] = {"flagged_units": positive + benign, "components": 16, "passed": True}
    record["scored"] = {"flagged": positive + benign, "positive": positive, "benign": benign, "ambiguous": 0, "error": 0}
    record["limits"] = ["It does not see local servers.", LIMIT_WHOLE]
    record.update(more)
    return record


def whole_withdrawn(reason: str, positive: int, benign: int, **more) -> dict:
    record = whole_frame(positive, benign, status="withdrawn", reason=reason)
    del record["severity"]
    record.update(more)
    return record


def not_assessable(**more) -> dict:
    """22 flagged units of which only 10 are labelled positive or benign: fewer than 20, so the set cannot be assessed."""
    low, high = ms.wilson(5, 10)
    return whole_withdrawn("not_assessable", 5, 5, g0={"flagged_units": 22, "components": 16, "passed": True},
                           scored={"flagged": 22, "positive": 5, "benign": 5, "ambiguous": 10, "error": 2},
                           precision={"value": 0.5, "low": round(low, 3), "high": round(high, 3)}, **more)


def document2(rules: dict, superseded: dict) -> dict:
    return {"measured_sets": 2, "rules": rules, "superseded": superseded}


def real_record(name: str) -> dict:
    """The record of the set `name` as the `code` tooling wrote it: its committed copy, checked against the tooling's file when
    SPELLWARDEN_RULE_SETS names their directory."""
    loaded = committed()
    copies = {record["set"]: record for record in [*loaded["rules"].values(), *(r for rs in loaded["superseded"].values() for r in rs)]}
    record = copies[name]
    directory = os.environ.get(RULE_SETS_ENV)
    if directory:
        tooling = json.loads((Path(directory) / name / "record.json").read_text(encoding="utf-8"))
        assert set(tooling) == {"rule", "record"} and tooling["record"] == record, name
    return record


def test_the_designs_and_the_band_of_a_whole_frame_set_are_the_specs():  # claim 32
    assert ms.DESIGNS == ("split", "whole_frame", "oracle") and ms.WHOLE_FRAME_G0 == (20, 10)  # 1.31.0 added the oracle design


def test_a_whole_frame_record_measured_or_withdrawn_is_valid():  # claim 31
    assert ms.check_record("SW-CFG-015", whole_frame()) == []
    assert ms.check_record("SW-CFG-015", whole_frame(recall=None, planted_catch=None)) == []
    assert ms.check_record("SW-MCP-013", whole_frame(36, 18, set="sw-mcp-013-v2")) == []  # 0.667: medium
    assert whole_frame(36, 18)["severity"] == "medium" and whole_frame()["severity"] == "high"
    below = whole_withdrawn("precision_below_bar", 10, 15)
    assert ms.check_record("SW-CFG-015", below) == []
    short = not_assessable()
    assert ms.check_record("SW-CFG-015", short) == []
    assert any("precision" in p for p in ms.check_record("SW-CFG-015", _without(short, "precision")))  # both withdrawals keep it


def test_a_whole_frame_record_holds_no_split_tuning_or_holdout():  # claim 31
    for name, block in (("split", {"tuning_units": 1, "holdout_units": 1}), ("tuning", {"rounds": 1, "flagged": 1, "positive": 1, "benign": 0}),
                        ("holdout", {"flagged": 1, "positive": 1, "benign": 0, "ambiguous": 0, "error": 0})):
        assert any(name in p for p in ms.check_record("SW-CFG-015", whole_frame(**{name: block}))), name
    assert any("scored" in p for p in ms.check_record("SW-CFG-015", _without(whole_frame(), "scored")))
    assert any("scored" in p for p in ms.check_record("SW-CFG-015", whole_frame(scored={"flagged": 22})))


def test_a_whole_frame_g0_must_have_passed_and_lie_in_the_band():  # claim 31
    def problems(**g0):
        units = g0.get("flagged_units", 22)  # the scored units are the flagged units of the frame
        return ms.check_record("SW-CFG-015", whole_frame(units, g0={"flagged_units": units, "components": 16, "passed": True, **g0}))
    assert problems() == []
    assert problems(flagged_units=20, components=10) == []
    for g0 in ({"passed": False}, {"flagged_units": 19}, {"components": 9}, {"flagged_units": 60, "components": 20}):
        assert any("count gate" in p for p in problems(**g0)), g0
    assert problems(flagged_units=60, components=19) == [] and problems(flagged_units=59, components=20) == []
    assert any("count gate" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn(
        "precision_below_bar", 10, 15, g0={"flagged_units": 25, "components": 16, "passed": False})))


def test_a_whole_frame_record_is_never_withdrawn_by_g0_and_a_withdrawal_agrees_with_its_counts():  # claim 31
    assert any("reason" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("g0_failed", 10, 15)))
    assert any("reason" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("because", 10, 15)))
    assert any("scored" in p or "g0" in p for p in ms.check_record("SW-CFG-015", _without(whole_withdrawn("precision_below_bar", 10, 15), "scored")))
    assert any("precision_below_bar" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("precision_below_bar", 20, 2)))  # meets the bar
    assert any("not_assessable" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("not_assessable", 10, 15)))  # 25 are enough
    assert any("precision_below_bar" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("precision_below_bar", 5, 5)))  # too few
    assert any("precision" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn(
        "precision_below_bar", 10, 15, precision={"value": 0.9, "low": 0.8, "high": 0.95})))


@pytest.mark.parametrize("name", ["frozen_sha256", "frozen_at", "measured_on", "candidate_commit", "frame", "owner_audit", "kinds"])
@pytest.mark.parametrize("make", [lambda: whole_withdrawn("precision_below_bar", 10, 15), not_assessable, whole_frame])
def test_a_whole_frame_record_holds_every_member_of_the_spec_for_both_statuses(make, name):  # claim 31
    assert ms.check_record("SW-CFG-015", make()) == []
    assert any(name in p for p in ms.check_record("SW-CFG-015", _without(make(), name))), name


def test_a_whole_frame_record_holds_a_severity_only_when_measured_and_a_reason_only_when_withdrawn():  # claim 31
    assert any("severity" in p for p in ms.check_record("SW-CFG-015", whole_withdrawn("precision_below_bar", 10, 15, severity="high")))
    assert any("severity" in p for p in ms.check_record("SW-CFG-015", not_assessable(severity="medium")))
    assert any("reason" in p for p in ms.check_record("SW-MCP-013", whole_frame(36, 18, set="sw-mcp-013-v2", reason="precision_below_bar")))
    assert any("severity" in p for p in ms.check_record("SW-CFG-015", _without(whole_frame(), "severity")))


def test_a_whole_frame_withdrawal_keeps_its_precision_for_either_reason():  # claim 31
    assert any("precision" in p for p in ms.check_record("SW-CFG-015", _without(whole_withdrawn("precision_below_bar", 10, 15), "precision")))
    assert any("precision" in p for p in ms.check_record("SW-CFG-015", _without(not_assessable(), "precision")))


@pytest.mark.parametrize("make", (lambda: whole_withdrawn("precision_below_bar", 10, 15), not_assessable))
@pytest.mark.parametrize("name", ("precision", "frame", "owner_audit", "g0", "scored"))
def test_a_whole_frame_withdrawal_with_a_null_block_is_refused(make, name):  # claim 31 (r1:F1)
    record = {**make(), name: None}
    assert any(name in p for p in ms.check_record("SW-CFG-015", record)), name
    assert ms.check_document(document2({"SW-CFG-015": record}, {})) != []


@pytest.mark.parametrize("make", (lambda: whole_withdrawn("precision_below_bar", 10, 15), not_assessable))
def test_a_valid_whole_frame_withdrawal_renders(make):  # claims 31 and 34 (r1:F1)
    record = make()
    assert ms.check_record("SW-CFG-015", record) == []
    assert "SW-CFG-015 was measured and withdrawn before release" in ms.block(document2({"SW-CFG-015": record}, {}))


@pytest.mark.parametrize("make", (whole_frame, lambda: whole_withdrawn("precision_below_bar", 10, 15), not_assessable))
def test_a_whole_frame_record_says_it_was_scored_whole(make):  # claim 31 (r1:F3)
    record = make()
    record["limits"] = [text for text in record["limits"] if text != LIMIT_WHOLE]
    assert any("scored whole" in p for p in ms.check_record("SW-CFG-015", record))
    assert ms.WHOLE_FRAME_LIMIT == LIMIT_WHOLE


def test_the_flagged_units_of_g0_are_the_flagged_units_scored_of_a_whole_frame_set():  # claim 31
    record = whole_frame(36, 18, set="sw-mcp-013-v2")
    assert any("flagged_units" in p for p in ms.check_record("SW-MCP-013", {**record, "g0": {**record["g0"], "flagged_units": 20}}))
    withdrawn = whole_withdrawn("precision_below_bar", 10, 15)
    assert any("flagged_units" in p for p in ms.check_record("SW-CFG-015", {**withdrawn, "g0": {**withdrawn["g0"], "flagged_units": 30}}))
    assert any("flagged_units" in p for p in ms.check_record("SW-CFG-015", not_assessable() | {"g0": {"flagged_units": 21, "components": 16, "passed": True}}))


def test_a_whole_frame_precision_and_severity_are_recomputed_from_scored():  # claim 31
    record = whole_frame(36, 18, set="sw-mcp-013-v2")
    assert any("precision.value" in p for p in ms.check_record("SW-MCP-013", {**record, "precision": {**record["precision"], "value": 0.7}}))
    assert any("severity" in p for p in ms.check_record("SW-MCP-013", {**record, "severity": "high"}))
    assert any("scored.flagged" in p for p in ms.check_record("SW-MCP-013", {**record, "scored": {**record["scored"], "flagged": 55}}))
    assert any("does not meet the bar" in p for p in ms.check_record("SW-MCP-013", whole_frame(10, 10, severity="medium")))
    assert any("planted_catch" in p for p in ms.check_record("SW-MCP-013", {**record, "planted_catch": {"caught": 101, "planted": 100}}))


def test_a_design_that_is_unknown_and_a_split_record_with_scored_are_refused_and_a_record_without_design_is_a_split_record():  # claim 31
    assert any("design" in p for p in ms.check_record("SW-CFG-015", whole_frame(design="halves")))
    assert any("design" in p for p in ms.check_record("SW-CFG-015", whole_frame(design=None)))
    split = measured()
    assert "design" not in split and ms.check_record("SW-MCP-013", split) == []
    assert ms.check_record("SW-MCP-013", {**split, "design": "split"}) == []
    assert any("scored" in p for p in ms.check_record("SW-MCP-013", {**split, "scored": split["holdout"]}))
    assert any("split" in p for p in ms.check_record("SW-CFG-015", _without(whole_frame(design="split"), "scored")))


def test_a_version_2_document_checks_each_superseded_record_by_its_own_design():  # claim 33
    split_withdrawn = {**pending("SW-CFG-015"), "status": "withdrawn", "reason": "g0_failed",
                       "g0": {"flagged_units": 22, "components": 16, "passed": False}}
    rules = {"SW-CFG-015": whole_frame(), "SW-MCP-013": measured(set="sw-mcp-013-v2")}
    assert ms.check_document(document2(rules, {"SW-CFG-015": [split_withdrawn]})) == []
    assert ms.check_document(document2(rules, {})) == []
    second = whole_withdrawn("precision_below_bar", 10, 15, set="sw-cfg-015-v3")
    assert ms.check_document(document2({**rules, "SW-CFG-015": second}, {"SW-CFG-015": [split_withdrawn, whole_frame()]})) == []


@pytest.mark.parametrize("document_, needle", [
    (lambda _w, r: {"measured_sets": 2, "rules": r}, "the file is not"),
    (lambda _w, r: {**document2(r, {}), "extra": 1}, "the file is not"),
    (lambda _w, _r: {**document(**{"SW_CFG_015": whole_frame()}), "superseded": {}}, "the file is not"),
    (lambda _w, r: {"measured_sets": 3, "rules": r, "superseded": {}}, "the file is not"),
    (lambda _w, r: document2(r, []), "superseded is not an object"),
    (lambda w, r: document2(r, {"SW-CFG-015": w}), "list of records"),
    (lambda w, r: document2(r, {"SW-SKL-038": [w]}), "not in rules"),
    (lambda w, r: document2(r, {"SW-CFG-015": [{**w, "set": "sw-cfg-015-v2"}]}), "same set"),
    (lambda w, r: document2(r, {"SW-CFG-015": [w, w]}), "same set"),
    (lambda _w, r: document2(r, {"SW-CFG-015": [pending("SW-CFG-015")]}), "superseded"),
    (lambda w, r: document2(r, {"SW-CFG-015": [{**w, "reason": "g0_failed"}]}), "reason"),
    (lambda w, r: document2(r, {"SW-CFG-015": [{**w, "g0": {"flagged_units": 22, "components": 16}}]}), "superseded"),
])
def test_a_version_2_document_with_a_bad_superseded_member_is_refused(document_, needle):  # claim 33
    withdrawn = whole_withdrawn("precision_below_bar", 10, 15, set="sw-cfg-015-v1")
    rules = {"SW-CFG-015": whole_frame(), "SW-MCP-013": measured(set="sw-mcp-013-v2")}
    problems = ms.check_document(document_(withdrawn, rules))
    assert problems and any(needle in p for p in problems), problems


def test_the_superseded_records_are_in_set_order():  # claim 33
    older = whole_withdrawn("precision_below_bar", 10, 15, set="sw-cfg-015-v1")
    newer = whole_withdrawn("precision_below_bar", 10, 15, set="sw-cfg-015-v2")
    rules = {"SW-CFG-015": whole_frame(set="sw-cfg-015-v3")}
    assert ms.check_document(document2(rules, {"SW-CFG-015": [older, newer]})) == []
    assert any("set order" in p for p in ms.check_document(document2(rules, {"SW-CFG-015": [newer, older]})))


def test_the_current_record_is_of_a_later_set_than_each_superseded_one():  # claim 33
    older = whole_withdrawn("precision_below_bar", 10, 15, set="sw-mcp-013-v2")
    assert ms.check_document(document2({"SW-MCP-013": whole_frame(36, 18, set="sw-mcp-013-v3")}, {"SW-MCP-013": [older]})) == []
    for current in ("sw-mcp-013-v0", "sw-mcp-013-v1"):
        problems = ms.check_document(document2({"SW-MCP-013": whole_frame(36, 18, set=current)}, {"SW-MCP-013": [older]}))
        assert any("later set" in p for p in problems), current


def test_the_gate_reads_a_version_2_document(tmp_path):  # claim 33
    rules = {rule_id: pending(rule_id) for rule_id in ms.PENDING_RULES}
    code, _out, _err = _run(tmp_path, document2(rules, {}))
    assert code == 0


def test_the_block_says_flagged_units_scored_with_the_design_in_words():  # claim 34
    text = ms.block(document2({"SW-CFG-015": whole_frame(), "SW-MCP-013": measured(set="sw-mcp-013-v2")}, {}))
    lines = text.splitlines()
    assert "| Flagged units scored |" in lines[0] and "Holdout flagged" not in text
    assert "| 22 (whole frame) |" in lines[2] and "| 42 (holdout half) |" in lines[3]


def test_the_block_shows_a_withdrawn_precision_or_counts_and_one_line_for_each_superseded_record():  # claim 34
    below = whole_withdrawn("precision_below_bar", 10, 15)
    short = not_assessable()
    split_withdrawn = {**pending("SW-MCP-013"), "status": "withdrawn", "reason": "g0_failed",
                       "g0": {"flagged_units": 54, "components": 47, "passed": False}}
    text = ms.block(document2({"SW-CFG-015": below, "SW-MCP-013": short}, {"SW-MCP-013": [split_withdrawn]}))
    lines = text.splitlines()
    assert lines[0] == "No rule is measured on a set of its own in this version." and lines[1] == ""
    assert lines[2] == "SW-CFG-015 was measured and withdrawn before release (precision below bar): precision 40.0% (23.4% to 59.3%) "\
        "over 25 flagged units scored on the whole frame; its id stays reserved."
    assert lines[4] == "SW-MCP-013 was measured and withdrawn before release (not assessable): 5 positive, 5 benign, 10 ambiguous and "\
        "2 error among 22 flagged units scored on the whole frame; its id stays reserved."
    assert lines[6] == "SW-MCP-013 was first measured on a split design and withdrawn by the count gate: 54 flagged units from 47 "\
        "components, where 60 and 20 were needed."
    assert len(lines) == 7 and not any(line.startswith("|") for line in lines)
    only = ms.block(document2({"SW-MCP-013": whole_frame(36, 18, set="sw-mcp-013-v2")}, {"SW-MCP-013": [split_withdrawn]}))
    assert only.splitlines()[-1] == lines[6] and only.splitlines()[-2] == ""


def test_a_superseded_line_carries_the_precision_or_the_counts_of_its_record():  # claim 34 (r1:F2)
    below = whole_withdrawn("precision_below_bar", 10, 15, set="sw-cfg-015-v2")
    short = not_assessable(set="sw-cfg-015-v3")
    earlier = whole_frame(18, 2, set="sw-cfg-015-v1")
    current = whole_frame(set="sw-cfg-015-v4")
    lines = [line for line in ms.block(document2({"SW-CFG-015": current}, {"SW-CFG-015": [earlier, below, short]})).splitlines()
             if line]
    assert lines[-3] == "SW-CFG-015 was first measured on a whole-frame design at high (precision 90.0% (69.9% to 97.2%) over 20 "\
        "flagged units scored on the whole frame), and measured again."
    assert lines[-2] == "SW-CFG-015 was then measured on a whole-frame design and withdrawn (precision below bar): precision 40.0% "\
        "(23.4% to 59.3%) over 25 flagged units scored on the whole frame."
    assert lines[-1] == "SW-CFG-015 was then measured on a whole-frame design and withdrawn (not assessable): 5 positive, 5 benign, "\
        "10 ambiguous and 2 error among 22 flagged units scored on the whole frame."


def test_the_block_of_a_version_2_document_without_superseded_records_is_the_one_of_version_1():  # claim 34
    assert ms.block(document2({rule_id: pending(rule_id) for rule_id in ms.PENDING_RULES}, {})) == ms.block(all_pending())


def test_a_whole_frame_record_of_the_code_tooling_passes_unchanged():  # claim 35
    for rule_id, name in (("SW-CFG-015", "sw-cfg-015-v2"), ("SW-MCP-013", "sw-mcp-013-v2")):
        record = real_record(name)
        assert record["design"] == "whole_frame" and record["set"] == name
        assert ms.check_record(rule_id, record) == [], name


def test_the_five_records_of_the_code_tooling_make_a_valid_version_2_document():  # claims 33 and 35
    records = {name: real_record(name) for name in ("sw-cfg-015-v1", "sw-cfg-015-v2", "sw-mcp-013-v1", "sw-mcp-013-v2", "sw-skl-038-v1")}
    for rule_id, name in (("SW-CFG-015", "sw-cfg-015-v1"), ("SW-MCP-013", "sw-mcp-013-v1"), ("SW-SKL-038", "sw-skl-038-v1")):
        assert ms.check_record(rule_id, records[name]) == [], name  # the v1 records pass unchanged, each by its own design
    built = document2({"SW-CFG-015": records["sw-cfg-015-v2"], "SW-MCP-013": records["sw-mcp-013-v2"], "SW-SKL-038": records["sw-skl-038-v1"]},
                      {"SW-CFG-015": [records["sw-cfg-015-v1"]], "SW-MCP-013": [records["sw-mcp-013-v1"]]})
    assert ms.check_document(built) == []
    assert text_is_file_form(built)
    text = ms.block(built)
    assert "SW-CFG-015 was first measured on a split design and withdrawn by the count gate: 22 flagged units from 16 components" in text
    assert "SW-MCP-013 was first measured on a split design and withdrawn by the count gate: 54 flagged units from 47 components" in text
    assert "SW-SKL-038 was withdrawn by the count gate before release: 2 flagged units from 2 components, where 60 and 20 were needed; its id stays reserved." in text
    assert "| 22 (whole frame) |" in text and "| 54 (whole frame) |" in text


def text_is_file_form(built: dict) -> bool:
    text = ms.dump(built)
    return json.loads(text) == built and text.isascii() and text.endswith("\n")


# --- the records of the rules that are measured (1.25.0) ----------------------------------------------------------------------------

# rule: (severity, precision value, precision low, precision high, recall value, scored flagged, scored positive, scored benign).
MEASURED_1_25_0 = {
    "SW-CFG-015": ("high", 1.0, 0.851345, 1.0, 0.661271, 22, 22, 0),
    "SW-MCP-013": ("medium", 0.666667, 0.53361, 0.777586, 0.131091, 54, 36, 18),
}


def committed() -> dict:
    return json.loads((ROOT / "benchmarks" / "measured_sets.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("rule_id", sorted(MEASURED_1_25_0))
def test_a_measured_rule_holds_its_whole_frame_record_and_keeps_the_withdrawn_split_record(rule_id):
    severity, value, low, high, recall, flagged, positive, benign = MEASURED_1_25_0[rule_id]
    loaded = committed()
    record = loaded["rules"][rule_id]
    assert loaded["measured_sets"] == 2 and record["status"] == "measured" and record["design"] == "whole_frame"
    assert record["severity"] == severity == ms.severity_for(positive, benign)
    assert record["precision"] == {"value": value, "low": low, "high": high} and record["recall"]["value"] == recall
    assert record["scored"] == {"flagged": flagged, "positive": positive, "benign": benign, "ambiguous": 0, "error": 0}
    assert record["frame"]["collected"] == "2026-11-25" and record["measured_on"] == "2026-11-26"
    assert [(old["status"], old["reason"], old["set"]) for old in loaded["superseded"][rule_id]] == [
        ("withdrawn", "g0_failed", rule_id.lower() + "-v1")]
    assert "whole frame" in ms.block(loaded)
    registered = {rule.id: rule.severity_default for rule in RuleSet.baseline()}
    assert registered[rule_id] == record["severity"]


def test_the_memory_rule_is_withdrawn_by_the_count_gate_its_id_stays_reserved_and_the_release_gate_passes(capsys):
    loaded = committed()
    record = loaded["rules"]["SW-SKL-038"]
    assert record["status"] == "withdrawn" and record["reason"] == "g0_failed" and record["set"] == "sw-skl-038-v1"
    assert record["g0"] == {"flagged_units": 2, "components": 2, "passed": False} and record["frame"]["units"] == 18789
    assert "SW-SKL-038" not in loaded["superseded"] and ms.check_record("SW-SKL-038", record) == []
    assert "SW-SKL-038" not in {rule.id for rule in RuleSet.baseline()}
    assert "SW-SKL-038 was withdrawn by the count gate before release: 2 flagged units from 2 components, where 60 and 20 were needed; its id stays reserved." in ms.block(loaded)
    capsys.readouterr()
    # Engine 1.31.0 (spec 5.13): SW-DEP-001 and SW-DEP-002 are measured on the oracle design
    for rule_id in ("SW-DEP-001", "SW-DEP-002"):
        assert loaded["rules"][rule_id]["status"] == "measured" and loaded["rules"][rule_id]["design"] == "oracle"
    # Engine 1.33.0 (skill recall spec 11): the two new rules are pending until the release measures them, so the release gate
    # names exactly those two and nothing else; the release's measurement step turns this into exit 0 with no line
    pending_now = [rule_id for rule_id in SKILL_RECALL if loaded["rules"][rule_id]["status"] == "pending"]
    assert rb.main(["check-measured", "--release"]) == (1 if pending_now else 0)
    lines = capsys.readouterr().out.splitlines()
    assert all(any(rule_id in line for rule_id in pending_now) for line in lines) and len(lines) >= len(pending_now)
    assert rb.main(["check-measured"]) == 0

# --- the oracle design (engine 1.31.0 spec 5.13, Q2; claim A25 in part) ------------------------------------------------------------

def oracle(positive: int = 60, benign: int = 5, **more) -> dict:
    """A valid `measured` oracle record whose scored units have `positive` and `benign` labels, everything else consistent."""
    labelled = positive + benign
    value, (low, high) = positive / labelled, ms.wilson(positive, labelled)
    record = {
        "status": "measured", "set": "sw-dep-001-v1", "design": "oracle", "frozen_sha256": "a" * 64, "frozen_at": "2026-12-10",
        "frame": {"units": 5000, "kind": "dependency units", "collected": "2026-12-09", "components": 300},
        "g0": {"flagged_units": labelled + 1, "components": 40, "passed": True},
        "scored": {"flagged": labelled + 1, "positive": positive, "benign": benign, "ambiguous": 1, "error": 0},
        "precision": {"value": round(value, 3), "low": round(low, 3), "high": round(high, 3)},
        "recall": {"value": 0.9, "low": 0.8, "high": 0.95, "method": "units OSV.dev flagged that the frozen matcher reports"},
        "measured_on": "2026-12-10", "candidate_commit": "b" * 40, "kinds": ["lockfile", "launch", "malicious-record"],
        "limits": [ms.ORACLE_LIMIT, "It does not see a package installed outside a lock file."],
    }
    record.update(more)
    return record


def test_the_oracle_design_is_registered_for_the_dependency_rules():
    assert ms.DESIGNS == ("split", "whole_frame", "oracle") and ms.ORACLE_RULES == ("SW-DEP-001", "SW-DEP-002")
    assert {"lockfile", "launch", "malicious-record"} <= set(ms.KINDS) and ms.SEVERITIES == ("low", "medium", "high")
    assert ms._RULE_ID.fullmatch("SW-DEP-001")


@pytest.mark.parametrize("rule_id", ["SW-DEP-001", "SW-DEP-002"])
def test_a_consistent_oracle_record_is_valid_and_holds_no_severity(rule_id):
    assert ms.check_record(rule_id, oracle()) == []
    assert ms.check_record(rule_id, {"status": "pending", "set": rule_id.lower() + "-v1", "limits": ["Not measured yet."]}) == []


@pytest.mark.parametrize("record, problem", [
    (oracle(severity="high"), "an oracle record holds no severity"),
    (oracle(owner_audit={"items": 10, "agreement": 1.0}), "an oracle record holds no owner_audit"),
    (oracle(planted_catch={"caught": 1, "planted": 1}), "an oracle record holds no planted_catch"),
    (oracle(holdout={"flagged": 1, "positive": 1, "benign": 0, "ambiguous": 0, "error": 0}), "an oracle record holds no holdout"),
    (oracle(recall=None), "recall is measured, never null"),
    (oracle(limits=["It does not see everything."]), "limits hold the sentence"),
    (oracle(45, 20), "do not meet the high bar"),
    (oracle(g0={"flagged_units": 66, "components": 10, "passed": False}), "count gate G0 needs 60 flagged units from 20 components"),
    (oracle(g0={"flagged_units": 50, "components": 40, "passed": True}), "the scored units of an oracle set are its flagged units"),
    (oracle(precision={"value": 0.5, "low": 0.4, "high": 0.6}), "precision.value is 0.5"),
    (oracle(design="whole_frame"), "measured on the oracle design"),
])
def test_an_oracle_record_that_breaks_a_rule_names_it(record, problem):
    found = ms.check_record("SW-DEP-001", record)
    assert any(problem in line for line in found), found


def test_only_the_dependency_rules_take_the_oracle_design_and_they_take_no_other():
    assert any("only the rules of ORACLE_RULES" in p for p in ms.check_record("SW-MCP-013", oracle()))
    whole = {key: value for key, value in oracle().items() if key not in ("design",)}
    assert any("measured on the oracle design" in p for p in ms.check_record("SW-DEP-002", whole))
    no_recall = {key: value for key, value in oracle().items() if key != "recall"}
    assert any("lacks recall" in p for p in ms.check_record("SW-DEP-001", no_recall))


def test_an_oracle_withdrawal_agrees_with_its_counts():
    below = oracle(45, 20, status="withdrawn", reason="precision_below_bar")
    assert ms.check_record("SW-DEP-001", below) == []
    wrong = oracle(status="withdrawn", reason="precision_below_bar")
    assert any("precision_below_bar needs" in p for p in ms.check_record("SW-DEP-001", wrong))
    small = oracle(20, 2, status="withdrawn", reason="g0_failed", g0={"flagged_units": 23, "components": 10, "passed": False})
    assert ms.check_record("SW-DEP-002", small) == []


def test_the_release_gate_does_not_compare_an_oracle_record_with_a_severity(monkeypatch):
    monkeypatch.setattr(ms, "PENDING_RULES", tuple(dict.fromkeys((*ms.PENDING_RULES, "SW-DEP-001", "SW-DEP-002"))))
    registered = {"SW-DEP-001": "high", "SW-DEP-002": "critical"}
    ready = document(SW_DEP_001=oracle(), SW_DEP_002=oracle(set="sw-dep-002-v1"))
    found = ms.release_problems(ready, registered, release=True)
    assert not [p for p in found if p.startswith("SW-DEP")], found


def test_the_readme_row_of_an_oracle_record_says_what_its_severity_is():
    lines = ms.block(document(SW_DEP_001=oracle(), SW_DEP_002=oracle(set="sw-dep-002-v1"))).splitlines()
    first = next(line for line in lines if line.startswith("| SW-DEP-001 |"))
    second = next(line for line in lines if line.startswith("| SW-DEP-002 |"))
    assert "| per advisory | 2026-12-10 |" in first and "| critical (malicious indicator) | 2026-12-10 |" in second
    assert "(whole frame, labelled by OSV.dev's matcher)" in first and ms.ORACLE_LIMIT in first



# --- records reason by reason (engine 1.33.0, skill recall spec 11.2, 11.3, claims C54 and C55) ------------------------------------

def scored(true: int, false: int, *, harmful: int | None = None, on_purpose: int = 0, by_accident: int = 0, cannot_tell: int = 0,
           error: int = 0) -> dict:
    harmful = true - on_purpose - by_accident - cannot_tell if harmful is None else harmful
    return {"flagged": true + false + error, "true": true, "false": false, "error": error, "harmful_or_unexplained": harmful,
            "honest_on_purpose": on_purpose, "honest_by_accident": by_accident, "cannot_tell": cannot_tell}


def _interval(found: int, total: int) -> dict:
    low, high = ms.wilson(found, total)
    return {"value": round(found / total if total else 0.0, 3), "low": round(low, 3), "high": round(high, 3)}


def reason(counts: dict, *, design: str = "whole_frame", status: str = "measured", withdrawn: str | None = None,
           severity: str | None = None, flagged_units: int | None = None, owners: int = 12) -> dict:
    """One reason block, consistent with `counts` unless a member is given."""
    counts = dict(counts)
    block: dict = {"status": status, "design": design, "scored": counts}
    if design in ("split", "whole_frame"):
        units = counts["flagged"] if flagged_units is None else flagged_units
        block["g0"] = {"flagged_units": units, "components": owners,
                       "passed": units >= 20 and owners >= 10}
    if design == "split":
        block["split"] = {"tuning_units": 400, "holdout_units": 400}
        block["tuning"] = {"rounds": 1, "flagged": 40, "positive": 30, "benign": 10}
    labelled = counts["true"] + counts["false"]
    if status == "measured" or withdrawn == "precision_below_bar":
        block["precision"] = _interval(counts["true"], labelled)
        block["harmful"] = _interval(counts["harmful_or_unexplained"], labelled - counts["cannot_tell"])
    if status == "measured":
        block["severity"] = severity or ms.reason_severity(counts)
    if status == "verified":
        block["severity"] = severity or "high"
    if status == "withdrawn":
        block["reason"] = withdrawn
    return block


def per_reason(rule_id: str, reasons: dict, **more) -> dict:
    structural = rule_id in ms.STRUCTURAL_RULES
    released = [block["severity"] for block in reasons.values() if block["status"] in ("measured", "verified")]
    verified = any(block["status"] == "verified" for block in reasons.values())
    record = {
        "status": "withdrawn" if not released else "verified" if verified else "measured",
        "set": rule_id.lower() + "-v1", "frozen_sha256": "a" * 64, "frozen_at": "2026-12-20", "measured_on": "2026-12-21",
        "candidate_commit": "b" * 40, "kinds": ["bytecode" if rule_id == "SW-SKL-041" else "container" if structural else "skill"],
        "frame": {"units": 5000, "kind": "public skill packages", "collected": "2026-12-15", "components": 700},
        "limits": [ms.STRUCTURAL_LIMIT if structural else ms.AUDIT_LIMIT], "reasons": reasons,
        "recall": None, "planted_catch": {"caught": 9, "planted": 10},
    }
    if released:
        record["severity"] = ms.worst(released)
    if not structural:
        record["audit"] = {"items": 150, "agreement": 0.93}
    if verified:
        record["owner_decision"] = {"quote": "Release SW-SKL-041 reason D as verified at high.", "date": "2026-12-22"}
    record.update(more)
    return record


HIGH_UNITS, MEDIUM_UNITS, LOW_UNITS = scored(19, 1), scored(15, 5, harmful=10, on_purpose=5), scored(10, 15)


@pytest.fixture
def text_rules(monkeypatch):
    """The model-labelled reason tables of the two text rules, which ship in 1.34.0 under their own spec (owner decision D49):
    registered here only, so the reason-by-reason checks of spec 11.2 keep their tests while 1.33.0 measures the structural
    rules alone. Fold 6 (verification r5 Y13): under the made-up ids SW-SKL-901 and SW-SKL-902, so no file names a rule
    1.33.0 does not have."""
    monkeypatch.setitem(ms.REASON_RULES, "SW-SKL-901", ("whole_environment",))
    monkeypatch.setitem(ms.REASON_RULES, "SW-SKL-902", ("R1p", "R1c", "R2", "R3", "R4", "R4a", "RL"))
    monkeypatch.setitem(ms.R1_FALLBACK, "SW-SKL-902", ("R1", ("R1p", "R1c")))
    monkeypatch.setattr(ms, "PENDING_RULES", (*ms.PENDING_RULES, "SW-SKL-901", "SW-SKL-902"))
    monkeypatch.setitem(ms.SET_WORDS, "SW-SKL-901", "script and Markdown files of public skill packages")
    monkeypatch.setitem(ms.SET_WORDS, "SW-SKL-902", "script, Markdown and package-source files of public skill packages")
    monkeypatch.setitem(ms.REASON_WORDS, "SW-SKL-901", {"whole_environment": "whole environment printed or written"})
    monkeypatch.setitem(ms.REASON_WORDS, "SW-SKL-902", {
        "R1p": "default source replaced, persistently", "R1c": "default source replaced, this command only",
        "R1": "default source replaced", "R2": "source added for every package", "R3": "scoped source",
        "R4": "integrity check off", "R4a": "trust to accepted hosts", "RL": "local folder"})


def test_reason_severity_follows_d11c_with_cannot_tell_out_of_the_high_bar():
    """D11c at 20 labelled units: high needs 18 true and harmful (17 gives medium at best), medium 14 true (13 gives none)."""
    assert ms.reason_severity(scored(18, 2)) == "high" and ms.reason_severity(scored(17, 3)) == "medium"
    assert ms.reason_severity(scored(14, 6)) == "medium" and ms.reason_severity(scored(13, 7)) is None
    assert ms.reason_severity(scored(19, 0)) is None  # fewer than 20 labelled: not assessable
    # 20 true, two of them cannot_tell: the high bar reads 18 harmful of 18, never 18 of 20
    assert ms.reason_severity(scored(20, 0, cannot_tell=2)) == "high"
    # honest units are true by label 1 (medium) but never harmful (high)
    assert ms.reason_severity(scored(20, 0, on_purpose=8)) == "medium"


@pytest.mark.usefixtures("text_rules")
def test_a_model_labelled_record_reason_by_reason_is_valid_and_its_severity_is_the_worst_released_reasons():
    reasons = {"R1p": reason(HIGH_UNITS, design="split", flagged_units=70, owners=25), "R1c": reason(HIGH_UNITS),
               "R2": reason(HIGH_UNITS), "R3": reason(MEDIUM_UNITS), "R4": reason(HIGH_UNITS), "R4a": reason(MEDIUM_UNITS),
               "RL": reason(MEDIUM_UNITS)}
    record = per_reason("SW-SKL-902", reasons)
    assert ms.check_record("SW-SKL-902", record) == [] and record["severity"] == "high"
    assert ms.check_record("SW-SKL-902", {**record, "severity": "medium"}) == [
        "SW-SKL-902: severity is 'medium' and the worst released reason's is 'high'"]
    # D35: R1p and R1c scored together as R1
    fallback = {"R1": reason(HIGH_UNITS), **{name: block for name, block in reasons.items() if name not in ("R1p", "R1c")}}
    assert ms.check_record("SW-SKL-902", per_reason("SW-SKL-902", fallback)) == []
    both = {**reasons, "R1": reason(HIGH_UNITS)}
    assert any("reasons is not an object with a block for each of" in p for p in ms.check_record("SW-SKL-902", per_reason("SW-SKL-902", both)))


@pytest.mark.usefixtures("text_rules")
@pytest.mark.parametrize("change, problem", [
    (lambda r: r["reasons"]["whole_environment"].update(severity="high"), "severity is 'high' and the counts give 'medium'"),
    (lambda r: r["reasons"]["whole_environment"]["scored"].update(flagged=99), "scored.flagged is not the sum"),
    (lambda r: r["reasons"]["whole_environment"]["scored"].update(true=16), "scored.true is not the sum of the four values"),
    (lambda r: r["reasons"]["whole_environment"]["precision"].update(value=0.5), "precision.value is 0.5"),
    (lambda r: r["reasons"]["whole_environment"].update(design="structural"), "design is not one of split, whole_frame"),
    (lambda r: r["reasons"]["whole_environment"].update(status="verified"), "only a reason of a rule of STRUCTURAL_RULES"),
    (lambda r: r.pop("audit"), "an audit by a model that is not a labeller"),
    (lambda r: r.update(limits=["It does not see everything."]), "hold the sentence"),
    (lambda r: r.update(status="withdrawn"), "status is 'withdrawn' and its reasons make it 'measured'"),
    (lambda r: r["reasons"]["whole_environment"]["g0"].update(flagged_units=80, components=30, passed=True),
     "a whole-frame design needs 20 to 59 flagged units"),
    (lambda r: r.update(design="split"), "has its design in each reason"),
])
def test_a_model_labelled_record_that_breaks_a_rule_of_spec_11_2_names_it(change, problem):
    record = per_reason("SW-SKL-901", {"whole_environment": reason(MEDIUM_UNITS)})
    assert ms.check_record("SW-SKL-901", record) == []
    change(record)
    found = ms.check_record("SW-SKL-901", record)
    assert any(problem in line for line in found), found


@pytest.mark.usefixtures("text_rules")
def test_a_reason_is_withdrawn_by_its_own_counts_and_a_rule_with_no_released_reason_is_withdrawn():
    below_gate = {"status": "withdrawn", "reason": "g0_failed", "g0": {"flagged_units": 12, "components": 9, "passed": False}}
    reasons = {"whole_environment": below_gate}
    record = per_reason("SW-SKL-901", reasons)
    assert record["status"] == "withdrawn" and "severity" not in record and ms.check_record("SW-SKL-901", record) == []
    low = reason(LOW_UNITS, status="withdrawn", withdrawn="precision_below_bar")
    assert ms.check_record("SW-SKL-901", per_reason("SW-SKL-901", {"whole_environment": low})) == []
    wrong = reason(HIGH_UNITS, status="withdrawn", withdrawn="precision_below_bar")
    assert any("precision_below_bar needs" in p for p in ms.check_record("SW-SKL-901", per_reason("SW-SKL-901", {"whole_environment": wrong})))
    few = reason(scored(8, 3, error=10), status="withdrawn", withdrawn="not_assessable")  # 21 flagged, 11 labelled
    assert ms.check_record("SW-SKL-901", per_reason("SW-SKL-901", {"whole_environment": few})) == []
    passed_gate = {**below_gate, "g0": {"flagged_units": 30, "components": 12, "passed": True}}
    assert any("g0_failed needs a count gate that did not pass" in p
               for p in ms.check_record("SW-SKL-901", per_reason("SW-SKL-901", {"whole_environment": passed_gate})))


def test_a_structural_record_is_measured_at_20_labelled_and_verified_below_only_with_the_owners_quoted_decision():
    reasons = {"A": reason(HIGH_UNITS, design="structural"), "B": reason(scored(6, 1), design="structural", status="verified"),
               "C": reason(MEDIUM_UNITS, design="structural"),
               "D": reason(scored(3, 0), design="structural", status="withdrawn", withdrawn="not_assessable")}
    record = per_reason("SW-SKL-041", reasons)
    assert record["status"] == "verified" and ms.check_record("SW-SKL-041", record) == []
    no_quote = {key: value for key, value in record.items() if key != "owner_decision"}
    assert any("owner_decision with the owner's own message quoted" in p for p in ms.check_record("SW-SKL-041", no_quote))
    assert any("owner_decision with the owner's own message quoted" in p
               for p in ms.check_record("SW-SKL-041", {**record, "owner_decision": {"quote": " ", "date": "2026-12-22"}}))
    many = per_reason("SW-SKL-041", {**reasons, "B": reason(HIGH_UNITS, design="structural", status="verified")})
    assert any("enough for a precision figure, so the reason is measured, never verified" in p for p in ms.check_record("SW-SKL-041", many))
    with_audit = {**record, "audit": {"items": 10, "agreement": 1.0}}
    assert any("a census record holds no audit" in p for p in ms.check_record("SW-SKL-041", with_audit))
    split = per_reason("SW-SKL-042", {"a": reason(HIGH_UNITS), "b": reason(HIGH_UNITS, design="structural"),
                                      "c1": reason(HIGH_UNITS, design="structural"), "c2": reason(HIGH_UNITS, design="structural")})
    assert any("reason a: design is not one of structural" in p for p in ms.check_record("SW-SKL-042", split))
    # `verified` is never a status of another rule, reason by reason or not
    assert ms.check_record("SW-MCP-013", {**pending("SW-MCP-013"), "status": "verified"}) == [
        "SW-MCP-013: only a rule of STRUCTURAL_RULES may be verified, reason by reason"]


@pytest.mark.usefixtures("text_rules")
def test_the_readme_rows_render_the_per_reason_severity_cell_the_verified_row_and_a_line_per_reason():
    """C54, C56: the cell of spec 6.7, the `verified` row of 11.3, every reason's figures, withdrawals and the sensitivity lines."""
    pkg = per_reason("SW-SKL-902", {"R1p": reason(HIGH_UNITS), "R1c": reason(HIGH_UNITS), "R2": reason(HIGH_UNITS),
                                    "R3": reason(MEDIUM_UNITS), "R4": reason(scored(20, 0, cannot_tell=2)),
                                    "R4a": reason(MEDIUM_UNITS), "RL": reason(MEDIUM_UNITS)})
    rare = per_reason("SW-SKL-041", {"A": reason(scored(7, 0), design="structural", status="verified"),
                                     "B": reason(scored(2, 0), design="structural", status="withdrawn", withdrawn="not_assessable"),
                                     "C": reason(scored(4, 1), design="structural", status="verified", severity="medium"),
                                     "D": reason(scored(1, 0), design="structural", status="withdrawn", withdrawn="not_assessable")})
    gone = per_reason("SW-SKL-042", {name: reason(scored(1, 0), design="structural", status="withdrawn", withdrawn="not_assessable")
                                     for name in ms.REASON_RULES["SW-SKL-042"]})
    text = ms.block(document(SW_SKL_902=pkg, SW_SKL_041=rare, SW_SKL_042=gone))
    row = next(line for line in text.splitlines() if line.startswith("| SW-SKL-902 |"))
    assert "| high (scoped source, trust to accepted hosts, local folder: medium) | 2026-12-21 |" in row and "| by reason, below |" in row
    verified = next(line for line in text.splitlines() if line.startswith("| SW-SKL-041 |"))
    assert ("checked against an independent reader on 5,000 units of 700 owners; 11 found in public skills; too rare for a "
            "precision figure") in verified and "| high (loadable: medium) |" in verified
    assert "SW-SKL-902 reason R3 (scoped source): medium, precision 75.0% (53.1% to 88.8%)" in text
    assert "SW-SKL-902 reason R4 (integrity check off): high" in text and "with its 2 cannot-tell units counted as harmful" in text
    assert "SW-SKL-041 reason A (unchecked cache): high, verified by the owner's decision of 2026-12-22" in text
    assert "SW-SKL-041 reason B (loadable, divergent) was measured and withdrawn before release (not assessable)" in text
    assert "SW-SKL-042 was measured reason by reason and every reason was withdrawn before release; its id stays reserved." in text


@pytest.mark.usefixtures("text_rules")
def test_the_release_gate_compares_the_registered_severity_and_the_engines_table_by_reason():
    """C55: a pending record of the four stops a release; a released one is registered at its worst released reason's severity,
    and each released reason is in the engine's table at its severity while no withdrawn reason is."""
    monkey_rules = {"SW-SKL-901": "high"}
    env = per_reason("SW-SKL-901", {"whole_environment": reason(HIGH_UNITS)})
    ready = document(**{rule_id.replace("-", "_"): pending(rule_id) for rule_id in ms.PENDING_RULES})
    ready["rules"] = {rule_id: record for rule_id, record in ready["rules"].items() if rule_id in ("SW-SKL-901", "SW-SKL-902")}
    ready["rules"]["SW-SKL-901"] = env
    registered = {"SW-SKL-901": "high", "SW-SKL-902": "high"}
    assert ms.release_problems(ready, registered, release=True) == ["SW-SKL-902: not measured yet, so it cannot be released"]
    del ready["rules"]["SW-SKL-902"], registered["SW-SKL-902"]
    assert ms.release_problems(ready, monkey_rules, release=True,
                               reason_severities={"SW-SKL-901": {"whole_environment": "high"}}) == []
    assert ms.release_problems(ready, {"SW-SKL-901": "medium"}, release=True) == [
        "SW-SKL-901: registered at medium and measured at high"]
    assert ms.release_problems(ready, monkey_rules, release=True,
                               reason_severities={"SW-SKL-901": {"whole_environment": "medium"}}) == [
        "SW-SKL-901: reason whole_environment is 'medium' in the engine and released at 'high' by its record"]
    pkg = per_reason("SW-SKL-902", {"R1": reason(HIGH_UNITS), "R2": reason(HIGH_UNITS),
                                    "R3": reason(LOW_UNITS, status="withdrawn", withdrawn="precision_below_bar"),
                                    "R4": reason(HIGH_UNITS), "R4a": reason(MEDIUM_UNITS), "RL": reason(MEDIUM_UNITS)})
    ready["rules"]["SW-SKL-902"] = pkg
    table = {"R1p": "high", "R1c": "high", "R2": "high", "R3": "medium", "R4": "high", "R4a": "medium", "RL": "medium"}
    found = ms.release_problems(ready, {**monkey_rules, "SW-SKL-902": "high"}, release=True,
                                reason_severities={"SW-SKL-901": {"whole_environment": "high"}, "SW-SKL-902": table})
    assert found == ["SW-SKL-902: reason R3 is withdrawn by its record and the engine still reports it"]
    assert ms.release_problems(ready, {**monkey_rules, "SW-SKL-902": "high"}, release=True,
                               reason_severities={"SW-SKL-901": {"whole_environment": "high"}}) == [
        "SW-SKL-902: the engine's severity by reason could not be read"]


# --- floor reasons (engine 1.34.0, text reading model spec 14.2; D60 as amended, D51) -----------------------------------------------

FLOOR_HIGH_UNITS = scored(20, 0)  # reason_severity: high


def text_rule(rule_id: str, **blocks: dict) -> dict:
    """A record of SW-SKL-039 or SW-SKL-040 with `blocks`; SW-SKL-039's E1 withdrawn below the bar unless given."""
    if rule_id == "SW-SKL-039":
        blocks.setdefault("E1", reason(LOW_UNITS, design="split", status="withdrawn", withdrawn="precision_below_bar",
                                       flagged_units=688, owners=123))
    return per_reason(rule_id, blocks)


def floor(counts: dict, **more) -> dict:
    return reason(counts, severity=ms.floor_severity(counts), **more)


def test_the_floor_reasons_are_u_and_us_of_039_and_u_of_040_and_low_is_a_severity():
    assert ms.FLOOR_REASONS == {"SW-SKL-039": ("U", "Us"), "SW-SKL-040": ("U",)}
    assert "low" in ms.SEVERITIES
    assert all(set(reasons) <= set(ms.REASON_RULES[rule_id]) for rule_id, reasons in ms.FLOOR_REASONS.items())
    assert ms.is_floor("SW-SKL-039", "Us") and not ms.is_floor("SW-SKL-039", "E1") and not ms.is_floor("SW-SKL-041", "A")


def test_a_floor_reason_is_low_exactly_when_reason_severity_gives_none_and_never_high():
    for counts in (LOW_UNITS, scored(13, 7), scored(19, 0), scored(0, 0), scored(4, 295, error=1)):
        assert ms.reason_severity(counts) is None and ms.floor_severity(counts) == "low"
    assert ms.reason_severity(MEDIUM_UNITS) == "medium" and ms.floor_severity(MEDIUM_UNITS) == "medium"
    assert ms.reason_severity(FLOOR_HIGH_UNITS) == "high" and ms.floor_severity(FLOOR_HIGH_UNITS) == "medium"


def test_a_floor_reason_below_the_bar_is_measured_at_low_and_the_rule_takes_its_worst_released_reason():
    record = text_rule("SW-SKL-039", U=floor(scored(4, 295, error=1, harmful=0, cannot_tell=4), design="split", flagged_units=2893,
                                              owners=321),
                       Us=floor(scored(7, 157, error=4, harmful=0, cannot_tell=7), flagged_units=168, owners=15))
    assert record["reasons"]["U"]["severity"] == record["reasons"]["Us"]["severity"] == "low"
    assert record["status"] == "measured" and record["severity"] == "low" and ms.check_record("SW-SKL-039", record) == []
    few = text_rule("SW-SKL-040", U=floor(scored(10, 5, error=10)))  # fewer than 20 labelled units: low as well
    assert few["severity"] == "low" and ms.check_record("SW-SKL-040", few) == []
    above = text_rule("SW-SKL-040", U=floor(MEDIUM_UNITS))
    assert above["severity"] == "medium" and ms.check_record("SW-SKL-040", above) == []


@pytest.mark.parametrize("counts, given, wanted", [
    (FLOOR_HIGH_UNITS, "high", "medium"),   # never high: capped at medium
    (LOW_UNITS, "medium", "low"),            # below the bar: low, not medium
    (MEDIUM_UNITS, "low", "medium"),         # at the bar: medium, not low
])
def test_a_floor_reason_at_another_severity_than_its_counts_give_is_refused(counts, given, wanted):
    record = text_rule("SW-SKL-040", U=reason(counts, severity=given))
    record["severity"] = given
    assert f"SW-SKL-040 reason U: severity is {given!r} and the counts give {wanted!r}" in ms.check_record("SW-SKL-040", record)


@pytest.mark.parametrize("block", [
    reason(LOW_UNITS, status="withdrawn", withdrawn="precision_below_bar"),
    reason(scored(8, 3, error=10), status="withdrawn", withdrawn="not_assessable"),
    {"status": "withdrawn", "reason": "g0_failed", "g0": {"flagged_units": 12, "components": 9, "passed": False}},
])
def test_a_floor_reason_is_never_withdrawn(block):
    found = ms.check_record("SW-SKL-040", text_rule("SW-SKL-040", U=block))
    assert any("SW-SKL-040 reason U: a reason of FLOOR_REASONS is never withdrawn" in line for line in found), found
    us = text_rule("SW-SKL-039", U=floor(LOW_UNITS), Us=block)
    assert any("SW-SKL-039 reason Us: a reason of FLOOR_REASONS is never withdrawn" in line
               for line in ms.check_record("SW-SKL-039", us))


def test_low_is_refused_for_a_reason_that_is_not_a_floor_reason():
    e1 = reason(LOW_UNITS, design="split", severity="low", flagged_units=688, owners=123)
    found = ms.check_record("SW-SKL-039", text_rule("SW-SKL-039", E1=e1, U=floor(LOW_UNITS), Us=floor(LOW_UNITS)))
    assert "SW-SKL-039 reason E1: low is the severity of a reason of FLOOR_REASONS only (D60)" in found
    structural = per_reason("SW-SKL-041", {"A": reason(HIGH_UNITS, design="structural"),
                                           "B": reason(LOW_UNITS, design="structural", severity="low"),
                                           "C": reason(MEDIUM_UNITS, design="structural"),
                                           "D": reason(MEDIUM_UNITS, design="structural")})
    assert "SW-SKL-041 reason B: low is the severity of a reason of FLOOR_REASONS only (D60)" in ms.check_record("SW-SKL-041",
                                                                                                                  structural)
    assert ms.reason_severity(LOW_UNITS) is None  # E1 below the bar is withdrawn, never low
    withdrawn = reason(LOW_UNITS, design="split", status="withdrawn", withdrawn="precision_below_bar", flagged_units=688,
                       owners=123)
    assert ms.check_record("SW-SKL-039", text_rule("SW-SKL-039", E1=withdrawn, U=floor(LOW_UNITS), Us=floor(LOW_UNITS))) == []


def test_worst_orders_high_then_medium_then_low():
    assert ms.worst(["low", "medium"]) == "medium" and ms.worst(["low", "high", "medium"]) == "high"
    assert ms.worst(["low", "low"]) == "low" and ms.worst([]) is None


def test_the_readme_renders_a_low_rule_a_low_reason_and_a_cell_ordered_worst_first():
    low = text_rule("SW-SKL-039", U=floor(scored(4, 295, error=1, harmful=0, cannot_tell=4)), Us=floor(LOW_UNITS))
    text = ms.block(document(SW_SKL_039=low))
    row = next(line for line in text.splitlines() if line.startswith("| SW-SKL-039 |"))
    assert "| low | 2026-12-21 |" in row and "text files of public skill packages" in row
    assert ("SW-SKL-039 reason U (unproven): low (below the medium bar; this reason is never withdrawn), precision 1.3% "
            "(0.5% to 3.4%)") in text
    assert "label 2 (harmful or not) was not asked, because this reason is never high." in text  # every true unit cannot_tell
    assert "true and harmful or unexplained" not in text.split("SW-SKL-039 reason U (unproven)")[1].split("\n")[0]
    assert "SW-SKL-039 reason E1 (linked to a print or write) was measured and withdrawn before release (precision below bar)" \
        in text
    # a rule released at high with a reason at medium and one at low: the cell names them worst first, whatever their order
    mixed = text_rule("SW-SKL-039", E1=reason(HIGH_UNITS, design="split", flagged_units=688, owners=123), U=floor(LOW_UNITS),
                      Us=floor(MEDIUM_UNITS))
    assert mixed["severity"] == "high" and ms.check_record("SW-SKL-039", mixed) == []
    assert ms.severity_cell("SW-SKL-039", mixed) == "high (unproven, in a file that sends: medium; unproven: low)"
    assert ms.severity_cell("SW-SKL-040", text_rule("SW-SKL-040", U=floor(LOW_UNITS))) == "low"


def test_the_release_gate_passes_a_low_rule_registered_at_low_with_its_engine_table(monkeypatch):
    if "SW-SKL-039" not in ms.PENDING_RULES:
        monkeypatch.setattr(ms, "PENDING_RULES", (*ms.PENDING_RULES, "SW-SKL-039"))
    record = text_rule("SW-SKL-039", U=floor(LOW_UNITS), Us=floor(LOW_UNITS))
    ready = document(SW_SKL_039=record)
    table = {"U": "low", "Us": "low"}
    assert ms.release_problems(ready, {"SW-SKL-039": "low"}, release=True, reason_severities={"SW-SKL-039": table}) == []
    assert ms.release_problems(ready, {"SW-SKL-039": "medium"}, release=True, reason_severities={"SW-SKL-039": table}) == [
        "SW-SKL-039: registered at medium and measured at low"]
    assert ms.release_problems(ready, {"SW-SKL-039": "low"}, release=True,
                               reason_severities={"SW-SKL-039": {**table, "E1": "high"}}) == [
        "SW-SKL-039: reason E1 is withdrawn by its record and the engine still reports it"]


def untuned(counts: dict, **more) -> dict:
    block = floor(counts, design="split", flagged_units=749, owners=43, **more)
    block["tuning"] = {"rounds": 0, "flagged": 37, "positive": 0, "benign": 0}
    return block


def test_a_text_rule_may_hold_zero_tuning_rounds_with_nothing_labelled_and_says_so_in_its_limits():
    """Spec 14.2: no tuning round was run for SW-SKL-039 and SW-SKL-040, so their split reasons hold rounds 0, positive and
    benign 0, and the record holds UNTUNED_LIMIT; any other rule keeps one to three rounds."""
    assert ms.UNTUNED_RULES == ("SW-SKL-039", "SW-SKL-040") and ms.TUNING_ROUNDS == (1, 2, 3)
    record = text_rule("SW-SKL-040", U=untuned(LOW_UNITS))
    record["limits"].append(ms.UNTUNED_LIMIT)
    assert ms.check_record("SW-SKL-040", record) == []
    without = {**record, "limits": [ms.AUDIT_LIMIT]}
    assert any("a record with a reason of tuning.rounds 0 holds the sentence" in p for p in ms.check_record("SW-SKL-040", without))
    labelled = text_rule("SW-SKL-040", U=untuned(LOW_UNITS))
    labelled["limits"].append(ms.UNTUNED_LIMIT)
    labelled["reasons"]["U"]["tuning"]["positive"] = 3
    assert "SW-SKL-040 reason U: tuning.rounds 0 means the tuning half was never labelled, so positive and benign are 0" in \
        ms.check_record("SW-SKL-040", labelled)
    four = text_rule("SW-SKL-040", U=floor(LOW_UNITS, design="split", flagged_units=749, owners=43))
    four["reasons"]["U"]["tuning"]["rounds"] = 4
    assert "SW-SKL-040 reason U: tuning.rounds is not one of 1, 2, 3" in ms.check_record("SW-SKL-040", four)


@pytest.mark.usefixtures("text_rules")
def test_zero_tuning_rounds_are_refused_for_a_rule_that_is_not_untuned():
    block = reason(MEDIUM_UNITS, design="split", flagged_units=70, owners=25)
    block["tuning"] = {"rounds": 0, "flagged": 40, "positive": 0, "benign": 0}
    record = per_reason("SW-SKL-901", {"whole_environment": block})
    record["limits"].append(ms.UNTUNED_LIMIT)
    assert ("SW-SKL-901 reason whole_environment: tuning.rounds is not one of 1, 2, 3 (0 for a rule of UNTUNED_RULES only)"
            in ms.check_record("SW-SKL-901", record))


def test_the_committed_records_of_the_text_rules_ship_their_floor_reasons_at_low_and_withdraw_e1():
    loaded = committed()
    assert {"SW-SKL-039", "SW-SKL-040"} <= set(ms.PENDING_RULES)
    first, second = loaded["rules"]["SW-SKL-039"], loaded["rules"]["SW-SKL-040"]
    assert ms.check_record("SW-SKL-039", first) == [] and ms.check_record("SW-SKL-040", second) == []
    assert first["severity"] == second["severity"] == "low"
    assert {name: (block["status"], block.get("severity")) for name, block in first["reasons"].items()} == {
        "E1": ("withdrawn", None), "U": ("measured", "low"), "Us": ("measured", "low")}
    assert first["reasons"]["E1"]["reason"] == "precision_below_bar" and first["reasons"]["Us"]["design"] == "whole_frame"
    assert second["reasons"]["U"]["severity"] == "low" and second["reasons"]["U"]["design"] == "split"
    for record in (first, second):
        assert ms.UNTUNED_LIMIT in record["limits"] and ms.AUDIT_LIMIT in record["limits"]
        for block in record["reasons"].values():  # label 2 was not asked: every true unit is cannot_tell
            assert block["scored"]["cannot_tell"] == block["scored"]["true"]


# --- declared floor reasons and the outcome matrix (engine 1.35.0, spec 8.2, D103) ----------------------------------------------

FLOOR_ENTRY = {"rule": "SW-SKL-041", "reason": "A", "decision": "D103"}


def test_a_record_declares_floor_reasons_beside_the_default_and_the_constant_stays_the_default():
    floors, problems = ms.declared_floors({"floor_reasons": [FLOOR_ENTRY]})
    assert problems == [] and floors["SW-SKL-041"] == ("A",) and floors["SW-SKL-039"] == ("U", "Us")
    assert ms.is_floor("SW-SKL-041", "A", floors) and not ms.is_floor("SW-SKL-041", "A")
    assert ms.declared_floors({}) == (ms.FLOOR_REASONS, []) and ms.FLOOR_REASONS == {"SW-SKL-039": ("U", "Us"),
                                                                                      "SW-SKL-040": ("U",)}


@pytest.mark.parametrize("entries, problem", [
    ("x", "floor_reasons is not a list"),
    ([{"rule": "SW-SKL-041", "reason": "A"}], "entry 1: not an object with the members"),
    ([{**FLOOR_ENTRY, "decision": "later"}], "decision is not a decision number"),
    ([{**FLOOR_ENTRY, "decision": 103}], "decision is not a decision number"),
    ([{**FLOOR_ENTRY, "rule": "SW-SKL-038"}], "rule is not a rule of REASON_RULES"),
    ([{**FLOOR_ENTRY, "reason": "Z"}], "reason is not a reason of SW-SKL-041"),
    ([{"rule": "SW-SKL-039", "reason": "U", "decision": "D60"}], "is a floor reason already"),
    ([FLOOR_ENTRY, FLOOR_ENTRY], "is declared twice"),
])
def test_a_malformed_floor_entry_is_refused_by_name(entries, problem):
    found = ms.check_document({**document(), "floor_reasons": entries})
    assert any(problem in line for line in found), found


def test_a_declared_floor_reason_must_be_one_the_engine_reports():
    ready = {**document(), "floor_reasons": [FLOOR_ENTRY]}
    assert ms.release_problems(ready, {}, release=False, reason_severities={"SW-SKL-041": {"A": "low"}}) == []
    assert ms.release_problems(ready, {}, release=False, reason_severities={"SW-SKL-041": {"B": "low"}}) == [
        "SW-SKL-041: floor reason A is declared by D103 and the engine does not report it"]
    assert ms.release_problems(ready, {}, release=False, reason_severities={}) == [
        "SW-SKL-041: the engine's severity by reason could not be read, for floor reason A"]


OUTCOMES = ("high", "medium", "low", "g0_failed", "precision_below_bar", "not_assessable", "verified")
SPLIT_G0 = {"flagged_units": 70, "components": 25}


def _cell(outcome: str, design: str, floor_reason: bool):
    """(document, the problem the tool must name or None) for one outcome of one design on a reason that is (or is not) a floor
    reason. The target reason is alone in what varies; the other reasons of its rule are valid and medium."""
    structural = design == "structural"
    extra = dict(flagged_units=70, owners=25) if design == "split" else {}
    counts = {"high": HIGH_UNITS, "medium": MEDIUM_UNITS, "low": LOW_UNITS, "precision_below_bar": LOW_UNITS,
              "not_assessable": scored(8, 3, error=10), "verified": scored(6, 1), "g0_failed": LOW_UNITS}[outcome]
    if outcome == "g0_failed":
        block = {"status": "withdrawn", "reason": "g0_failed", "g0": {"flagged_units": 12, "components": 9, "passed": False}}
    elif outcome == "verified":
        block = reason(counts, design=design, status="verified", severity="medium" if floor_reason else "high")
    elif outcome in ("precision_below_bar", "not_assessable"):
        block = reason(counts, design=design, status="withdrawn", withdrawn=outcome, **extra)
    else:
        block = reason(counts, design=design, severity=outcome, **extra)
    if structural:
        rule_id, name, others = "SW-SKL-041", "A", ("B", "C", "D")
    elif floor_reason:
        rule_id, name, others = "SW-SKL-040", "U", ()
    else:
        rule_id, name, others = "SW-SKL-039", "E1", ("U", "Us")
    blocks = {name: block, **{other: reason(MEDIUM_UNITS, design="structural" if structural else "whole_frame")
                              for other in others}}
    if outcome == "verified":
        blocks = {**blocks, **({"B": reason(MEDIUM_UNITS, design="structural")} if structural else {})}
    record = per_reason(rule_id, blocks)
    if "owner_decision" not in record and outcome == "verified":
        record["owner_decision"] = {"quote": "Release it as verified.", "date": "2026-12-22"}
    if not floor_reason and rule_id == "SW-SKL-039":
        for other in others:
            blocks[other] = floor(MEDIUM_UNITS)
        record = per_reason(rule_id, blocks)
    where = f"{rule_id} reason {name}"
    declared = {"floor_reasons": [{**FLOOR_ENTRY}]} if structural and floor_reason else {}
    allowed_floor = {"high": f"{where}: severity is 'high' and the counts give 'medium'",
                     "g0_failed": f"{where}: a reason of FLOOR_REASONS is never withdrawn",
                     "precision_below_bar": f"{where}: a reason of FLOOR_REASONS is never withdrawn",
                     "not_assessable": f"{where}: a reason of FLOOR_REASONS is never withdrawn"}
    if floor_reason:
        refused = allowed_floor.get(outcome)
        if outcome == "verified" and not structural:
            refused = f"{where}: only a reason of a rule of STRUCTURAL_RULES may be verified"
    else:
        refused = {"low": f"{where}: low is the severity of a reason of FLOOR_REASONS only (D60)"}.get(outcome)
        if outcome == "verified" and not structural:
            refused = f"{where}: only a reason of a rule of STRUCTURAL_RULES may be verified"
    if structural and outcome == "g0_failed":
        refused = f"{where}: a census reason is never below the count gate"
    if outcome == "verified" and structural and floor_reason is False:
        refused = None
    full = all_pending()  # every other rule of PENDING_RULES is registered and holds its pending record
    full["rules"][rule_id] = record
    return {**full, **declared}, refused


def _readme(tmp_path) -> Path:
    path = tmp_path / "README.md"
    path.write_text(f"# x\n\n{ms.README_START}\n{ms.README_END}\n", encoding="utf-8")
    return path


@pytest.mark.parametrize("floor_reason", [False, True])
@pytest.mark.parametrize("design", ["split", "whole_frame", "structural"])
@pytest.mark.parametrize("outcome", OUTCOMES)
def test_the_outcome_matrix_every_outcome_of_every_design_is_accepted_when_allowed_and_refused_by_name_when_not(
        tmp_path, outcome, design, floor_reason):
    doc, refused = _cell(outcome, design, floor_reason)
    found = ms.check_document(doc)
    code, out, _err = _run(tmp_path, doc)
    readme = _readme(tmp_path)
    render = ["render", "--check", "--records", str(tmp_path / "measured_sets.json"), "--readme", str(readme)]
    if refused is None:
        assert found == [], found
        assert code == 0, out
        assert ms.main(["render", "--records", str(tmp_path / "measured_sets.json"), "--readme", str(readme)]) == 0
        assert ms.main(render) == 0
    else:
        assert any(line.startswith(refused) for line in found), (refused, found)
        assert code == 1 and refused in out
        assert ms.main(render) == 1


def test_low_on_a_reason_that_is_not_declared_a_floor_reason_is_refused_and_accepted_once_declared(tmp_path):
    doc, refused = _cell("low", "structural", False)
    assert refused is not None and any(line.startswith(refused) for line in ms.check_document(doc))
    declared = {**doc, "floor_reasons": [FLOOR_ENTRY]}
    assert ms.check_document(declared) == []
    assert _run(tmp_path, declared)[0] == 0
    withdrawn, _ = _cell("precision_below_bar", "structural", False)
    assert ms.check_document({**withdrawn, "floor_reasons": [FLOOR_ENTRY]})[0].startswith("SW-SKL-041 reason A: a reason of FLOOR")


def test_the_committed_file_declares_no_floor_reasons_beyond_the_default():
    assert "floor_reasons" not in committed() and ms.declared_floors(committed())[0] == ms.FLOOR_REASONS
