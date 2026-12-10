"""The record of a rule's own measurement (P6-9 spec 8.6): `benchmarks/measured_sets.json`, its validator, the severity the
measurement gives, the release check and the README block.

A rule that is not a skill rule has no place in the benchmark's sets of skills, so it is measured on a set of its own, built and
scored in the private `code` repository and never published (it holds third-party text). What is published, and checked here, is
the arithmetic: counts, hashes and dates. A record never holds a sample, a host, a path, a tool name or a quote, and no string of
it is longer than `MAX_STRING` characters. `severity_for` is the table of the spec's section 8.1: the severity follows from the
measured precision on the holdout, and a precision that does not reach the medium bar means the rule is not released.

A set is scored in one of three designs (spec 8.1a; engine 1.31.0 spec 5.13): a split set scores the held-out half of its frame,
a whole-frame set scores every flagged unit of the frame, because too few units are flagged to leave half of them out, and an
oracle set (`ORACLE_RULES`, the dependency rules) scores every flagged unit of its frame with an independent matcher as the label
instead of language models: a unit is positive when OSV.dev's own matcher, asked the same day, names a record of its group. A
record without `design` is a split record; a whole-frame or oracle record says its design and holds `scored` where a split
record holds `split`, `tuning` and `holdout`. An oracle record holds no `severity` (a dependency finding takes its advisory's,
and SW-DEP-002 is critical as a malicious indicator), no owner audit and no planted catch, and must reach the high bar. A rule
measured again keeps its earlier records under `superseded` (file version 2).

Run `python benchmarks/measured_sets.py render` to write the README block from the record, and `render --check` to compare."""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections.abc import Mapping
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
BENCHMARKS = REPOSITORY / "benchmarks"
RECORDS = BENCHMARKS / "measured_sets.json"
README_START, README_END = "<!-- measured-sets:start -->", "<!-- measured-sets:end -->"

# The rules of this item that are released only with a record that says `measured` (P6-9 spec 8.6).
PENDING_RULES = ("SW-SKL-038", "SW-MCP-013", "SW-CFG-015", "SW-DEP-001", "SW-DEP-002",
                 # 1.33.0 (skill recall spec 11.3, owner decision D49): released only with a record that says `measured`
                 "SW-SKL-041", "SW-SKL-042")
STATUSES = ("pending", "measured", "verified", "withdrawn")  # `verified`: the rules of STRUCTURAL_RULES only (spec 11.3)
REASONS = ("g0_failed", "precision_below_bar", "not_assessable")
WHOLE_FRAME_REASONS = ("precision_below_bar", "not_assessable")  # a set below the band is withdrawn on its split record
DESIGNS = ("split", "whole_frame", "oracle")  # a record without `design` is a split record
# Engine 1.31.0 (spec 5.13, Q2): the rules measured on the oracle design, and the words of their severity cell in the README table
ORACLE_RULES = ("SW-DEP-001", "SW-DEP-002")
ORACLE_SEVERITY_WORDS = {"SW-DEP-001": "per advisory", "SW-DEP-002": "critical (malicious indicator)"}
# Every oracle record says in its limits what its precision is (spec 5.13): agreement with OSV.dev's matcher, not truth.
ORACLE_LIMIT = "Precision is agreement with OSV.dev's own matcher on the same day, not the correctness of the advisory data."
VERSIONS = (1, 2)  # of the file; version 2 adds `superseded`
SEVERITIES = ("medium", "high")
MAX_STRING = 300
G0_UNITS, G0_COMPONENTS = 60, 20  # the count gate of the spec's section 8.1
WHOLE_FRAME_G0 = (20, 10)  # the least count of a whole-frame set (spec 8.1a): flagged units, components; from 60 and 20 on, split
# Every whole-frame record says so in its limits (spec 8.6, 8.1a): its numbers are not a held-out measurement.
WHOLE_FRAME_LIMIT = "The set was scored whole: no part of it was held out, and the rule was not tuned on it."
MIN_LABELLED = 20  # fewer flagged units labelled positive or benign cannot be assessed
BARS = (("high", 0.80, 0.65), ("medium", 0.60, 0.45))  # severity, least precision, least lower end of the 95% interval
WILSON_Z = 1.959963984540054
TOLERANCE = 0.0005  # a value differs when it differs in the third decimal

SET_WORDS = {
    "SW-SKL-038": "public skill packages, command and agent files and instruction files",
    "SW-MCP-013": "public tool lists of remote MCP servers",
    "SW-CFG-015": "public MCP client configuration files",
    # engine 1.31.0 (spec 5.13): the frames of the oracle design
    "SW-DEP-001": "dependencies of public skill repositories and packages that public MCP client configuration files launch",
    "SW-DEP-002": "dependencies of public skill repositories, launched packages and units derived from malicious-package records",
}
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_RULE_ID = re.compile(r"SW-(?:SKL|MCP|CFG|DEP)-\d{3}")
_SET_NAME = re.compile(r"[a-z0-9-]{1,60}")
_SHAPES = {
    "frame": {"units", "kind", "collected", "components"},
    "split": {"tuning_units", "holdout_units"},
    "g0": {"flagged_units", "components", "passed"},
    "tuning": {"rounds", "flagged", "positive", "benign"},
    "holdout": {"flagged", "positive", "benign", "ambiguous", "error"},
    "scored": {"flagged", "positive", "benign", "ambiguous", "error"},  # a whole-frame record's flagged units, as `holdout`
    "precision": {"value", "low", "high"},
    "recall": {"value", "low", "high", "method"},
    "planted_catch": {"caught", "planted"},
    "owner_audit": {"items", "agreement"},
}
_TOP = {"status", "set", "design", "frozen_sha256", "frozen_at", "measured_on", "candidate_commit", "severity", "kinds", "limits",
        "reason", *_SHAPES}
_MAY_BE_NULL = {"recall", "planted_catch"}
# The kinds of unit a set holds (spec 8.7.1): a skill text file, a command or agent file, an instruction file, a probed tool
# signature, and a server entry of an MCP client configuration under the engine's document kind (`mcp-config`, `settings`).
KINDS = ("skill", "command_agent", "instruction", "tool", "mcp-config", "settings",
         # engine 1.31.0 (spec 5.13): a dependency of a lock file or manifest, a package a server launches, and a unit derived
         # from a malicious-package record
         "lockfile", "launch", "malicious-record")
TUNING_ROUNDS = (1, 2, 3)  # at most three rounds (spec 8.8)
_PENDING = {"status", "set", "limits"}
_SPLIT_ONLY, _WHOLE_ONLY = {"split", "tuning", "holdout"}, {"scored"}
_MEASURED = {  # by design; recall and the planted catch may be null (an oracle record's recall may not)
    "split": _TOP - {"reason", "recall", "planted_catch", "design", *_WHOLE_ONLY},
    "whole_frame": _TOP - {"reason", "recall", "planted_catch", *_SPLIT_ONLY},
    "oracle": _TOP - {"reason", "planted_catch", "severity", "owner_audit", *_SPLIT_ONLY},
}
_ORACLE_ABSENT = {"severity", "owner_audit", "planted_catch"}
_WHOLE_WITHDRAWN = (_MEASURED["whole_frame"] - {"severity"}) | {"reason"}  # a withdrawal keeps its precision (8.6)


def wilson(found: int, total: int) -> tuple[float, float]:
    """The 95% Wilson score interval of `found` in `total`, as `rule_benchmark.wilson` (a test holds the two equal)."""
    if total == 0:
        return 0.0, 1.0
    share = found / total
    centre = share + WILSON_Z * WILSON_Z / (2 * total)
    margin = WILSON_Z * math.sqrt(share * (1 - share) / total + WILSON_Z * WILSON_Z / (4 * total * total))
    denominator = 1 + WILSON_Z * WILSON_Z / total
    return max(0.0, (centre - margin) / denominator), min(1.0, (centre + margin) / denominator)


def severity_for(positive: int, benign: int) -> str | None:
    """`high`, `medium` or None for a holdout whose flagged units were labelled `positive` and `benign` (ambiguous and error
    units are left out): the table of the spec's section 8.1. None, which is no release, also for fewer than `MIN_LABELLED`."""
    labelled = positive + benign
    if labelled < MIN_LABELLED:
        return None
    share = positive / labelled
    lower = wilson(positive, labelled)[0]
    for severity, least_share, least_lower in BARS:
        if share >= least_share and lower >= least_lower:
            return severity
    return None


def dump(document: Mapping) -> str:
    """The file's text: sorted keys, indent 2, ASCII, a final newline."""
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def load(path: Path) -> dict:
    """The file as a document; `ValueError` when it cannot be read or is not JSON."""
    try:
        document = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"{path.name} cannot be read as JSON: {error.__class__.__name__}") from None
    return document


def _strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, inner in value.items():
            yield key
            yield from _strings(inner)
    elif isinstance(value, (list, tuple)):
        for inner in value:
            yield from _strings(inner)


def _count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _fraction(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0.0 <= value <= 1.0


def _shape_problems(rule_id: str, record: Mapping, skip: set[str], require: set[str], strict: bool) -> list[str]:
    """The blocks of `record` except `skip` (those its design does not hold): each in `require` is there and, when `strict`, each
    block it holds is whole."""
    problems = []
    for name, keys in _SHAPES.items():
        if name in skip:
            continue
        block = record.get(name)
        if block is None and not (name in require and name not in _MAY_BE_NULL):
            continue
        # A measured record is read by the consistency check and the README block: each block it holds is whole.
        if not isinstance(block, Mapping) or (set(block) != keys if strict else bool(set(block) - keys)):
            problems.append(f"{rule_id}: {name} is not an object with the members {sorted(keys)}")
            continue
        for key, value in block.items():
            ok = (_fraction(value) if key in ("value", "low", "high", "agreement") else
                  isinstance(value, bool) if key == "passed" else isinstance(value, str) if key in ("kind", "method", "collected")
                  else _count(value))
            if not ok:
                problems.append(f"{rule_id}: {name}.{key} has a value of the wrong kind")
    return problems


def check_record(rule_id: str, record: object) -> list[str]:
    """Every reason `record` is not a valid record of `rule_id`, empty when it is valid. A `measured` record must also be
    consistent: its precision and interval are those of its holdout counts (a whole-frame record's `scored` counts) to the third
    decimal, its severity is `severity_for` of them (and not None), its `flagged` count is the sum of its parts, and its count
    gate passed. A whole-frame withdrawal must agree with its counts as well: `precision_below_bar` needs at least `MIN_LABELLED`
    labelled units and a precision below the bar, `not_assessable` fewer than `MIN_LABELLED`."""
    if rule_id not in PENDING_RULES and _RULE_ID.fullmatch(rule_id) is None:
        return [f"{rule_id}: not a rule id"]
    if not isinstance(record, Mapping):
        return [f"{rule_id}: the record is not an object"]
    problems = []
    status = record.get("status")
    if status not in STATUSES:
        return [f"{rule_id}: status is not one of {', '.join(STATUSES)}"]
    unknown = sorted(set(record) - _TOP)
    if unknown:
        problems.append(f"{rule_id}: unknown member {unknown[0]!r}")
    if "design" in record and record["design"] not in DESIGNS:
        problems.append(f"{rule_id}: design is not one of {', '.join(DESIGNS)}")
    design = record.get("design") if record.get("design") in ("whole_frame", "oracle") else "split"
    if design == "oracle" or (rule_id in ORACLE_RULES and status != "pending"):
        return problems + _oracle_problems(rule_id, record, status)
    whole = design == "whole_frame"
    forbidden = _SPLIT_ONLY if whole else _WHOLE_ONLY
    held = sorted(forbidden & set(record))
    if held:
        problems.append(f"{rule_id}: a whole-frame record holds no split, tuning or holdout, only scored" if whole else
                        f"{rule_id}: a split record holds no scored, its flagged units are the holdout's")
    if status == "pending" and set(record) != _PENDING:
        problems.append(f"{rule_id}: a pending record holds only status, set and limits")
    if status == "measured" and not _MEASURED[design] <= set(record):
        problems.append(f"{rule_id}: a measured record lacks {sorted(_MEASURED[design] - set(record))[0]}")
    if status == "withdrawn" and whole and (record.get("reason") not in WHOLE_FRAME_REASONS
                                            or not {"g0", "scored"} <= set(record)):
        problems.append(f"{rule_id}: a whole-frame withdrawn record holds g0 and scored and a reason, "
                        f"one of {', '.join(WHOLE_FRAME_REASONS)}")
    elif status == "withdrawn" and not whole and (record.get("reason") not in REASONS or not ({"g0", "holdout"} & set(record))):
        problems.append(f"{rule_id}: a withdrawn record holds g0 or holdout and a reason, one of {', '.join(REASONS)}")
    if whole and status == "withdrawn":
        # Spec 8.6: every member of a measured record but severity, and a reason; the precision stays for both reasons.
        absent = sorted(_WHOLE_WITHDRAWN - set(record))
        if absent:
            problems.append(f"{rule_id}: a whole-frame withdrawn record lacks {absent[0]}")
        if "severity" in record:
            problems.append(f"{rule_id}: a withdrawn record holds no severity, only a measured one does")
    if whole and status == "measured" and "reason" in record:
        problems.append(f"{rule_id}: a measured record holds no reason, only a withdrawn one does")
    if not isinstance(record.get("set"), str) or _SET_NAME.fullmatch(record["set"]) is None:
        problems.append(f"{rule_id}: set is not a set name")
    if any(len(text) > MAX_STRING for text in _strings(record)):
        problems.append(f"{rule_id}: a string is longer than {MAX_STRING} characters")
    limits = record.get("limits")
    if not isinstance(limits, list) or not limits or not all(isinstance(text, str) and text for text in limits):
        problems.append(f"{rule_id}: limits is not a list of sentences")
    elif whole and status != "pending" and WHOLE_FRAME_LIMIT not in limits:
        problems.append(f"{rule_id}: a whole-frame record's limits hold the sentence {WHOLE_FRAME_LIMIT!r}")
    for key, pattern in (("frozen_sha256", _SHA256), ("candidate_commit", _COMMIT)):
        if key in record and (not isinstance(record[key], str) or pattern.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a hash")
    for key in ("frozen_at", "measured_on"):
        if key in record and (not isinstance(record[key], str) or _DATE.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a date")
    measured = status == "measured"
    # A whole-frame withdrawal holds every block of a measured record (spec 8.6), so none of them may be null either.
    required = set(_SHAPES) - forbidden if measured or (whole and status == "withdrawn") else set()
    problems += _shape_problems(rule_id, record, set(forbidden), required, measured or (whole and status == "withdrawn"))
    if "kinds" in record:
        kinds = record["kinds"]
        if not isinstance(kinds, list) or not kinds or not all(isinstance(kind, str) and kind in KINDS for kind in kinds):
            problems.append(f"{rule_id}: kinds is not a non-empty list of kinds, from {', '.join(KINDS)}")
    tuning = record.get("tuning")
    if isinstance(tuning, Mapping) and "rounds" in tuning and tuning["rounds"] not in TUNING_ROUNDS:
        problems.append(f"{rule_id}: tuning.rounds is not one of {', '.join(map(str, TUNING_ROUNDS))}")
    name = "scored" if whole else "holdout"
    counts, precision = record.get(name), record.get("precision")
    if (measured or (whole and status == "withdrawn")) and isinstance(counts, Mapping) and not problems:
        problems += _consistency_problems(rule_id, record, name, counts, precision, whole)
    return problems


def _oracle_problems(rule_id: str, record: Mapping, status: str) -> list[str]:
    """Every reason `record` is not a valid oracle record (engine 1.31.0 spec 5.13): only for a rule of `ORACLE_RULES`, with the
    design `oracle`; a measured record holds every member of `_MEASURED["oracle"]` (recall included), no severity, owner audit or
    planted catch, the sentence `ORACLE_LIMIT`, consistent counts and precision, the count gate passed (at least 60 flagged units
    from 20 components) and the high bar met; a withdrawn record holds `g0`, `scored` and a reason of `REASONS`, consistent with
    its counts."""
    problems = []
    if rule_id not in ORACLE_RULES:
        problems.append(f"{rule_id}: only the rules of ORACLE_RULES are measured on the oracle design")
    if record.get("design") != "oracle":
        problems.append(f"{rule_id}: a rule of ORACLE_RULES is measured on the oracle design")
    held = sorted((_SPLIT_ONLY | _ORACLE_ABSENT) & set(record))
    if held:
        problems.append(f"{rule_id}: an oracle record holds no {held[0]}")
    if status == "measured":
        absent = sorted(_MEASURED["oracle"] - set(record))
        if absent:
            problems.append(f"{rule_id}: a measured record lacks {absent[0]}")
        if "reason" in record:
            problems.append(f"{rule_id}: a measured record holds no reason, only a withdrawn one does")
    elif status == "withdrawn" and (record.get("reason") not in REASONS or not {"g0", "scored"} <= set(record)):
        problems.append(f"{rule_id}: an oracle withdrawn record holds g0 and scored and a reason, one of {', '.join(REASONS)}")
    if not isinstance(record.get("set"), str) or _SET_NAME.fullmatch(record["set"]) is None:
        problems.append(f"{rule_id}: set is not a set name")
    if any(len(text) > MAX_STRING for text in _strings(record)):
        problems.append(f"{rule_id}: a string is longer than {MAX_STRING} characters")
    limits = record.get("limits")
    if not isinstance(limits, list) or not limits or not all(isinstance(text, str) and text for text in limits):
        problems.append(f"{rule_id}: limits is not a list of sentences")
    elif ORACLE_LIMIT not in limits:
        problems.append(f"{rule_id}: an oracle record's limits hold the sentence {ORACLE_LIMIT!r}")
    for key, pattern in (("frozen_sha256", _SHA256), ("candidate_commit", _COMMIT)):
        if key in record and (not isinstance(record[key], str) or pattern.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a hash")
    for key in ("frozen_at", "measured_on"):
        if key in record and (not isinstance(record[key], str) or _DATE.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a date")
    if "kinds" in record:
        kinds = record["kinds"]
        if not isinstance(kinds, list) or not kinds or not all(isinstance(kind, str) and kind in KINDS for kind in kinds):
            problems.append(f"{rule_id}: kinds is not a non-empty list of kinds, from {', '.join(KINDS)}")
    measured = status == "measured"
    required = (set(_SHAPES) - _SPLIT_ONLY - {"owner_audit", "planted_catch"}) if measured else {"g0", "scored"}
    problems += _shape_problems(rule_id, record, _SPLIT_ONLY | {"owner_audit", "planted_catch"}, required, True)
    if measured and record.get("recall") is None and "recall" in record:
        problems.append(f"{rule_id}: an oracle record's recall is measured, never null")
    if status != "pending" and not problems:
        problems += _oracle_consistency(rule_id, record, status)
    return problems


def _oracle_consistency(rule_id: str, record: Mapping, status: str) -> list[str]:
    problems = []
    counts = record["scored"]
    positive, benign = counts["positive"], counts["benign"]
    if counts["flagged"] != positive + benign + counts["ambiguous"] + counts["error"]:
        problems.append(f"{rule_id}: scored.flagged is not the sum of positive, benign, ambiguous and error")
    labelled = positive + benign
    precision = record.get("precision")
    expected = (positive / labelled if labelled else 0.0, *wilson(positive, labelled))
    for key, want in zip(("value", "low", "high"), expected, strict=True):
        if isinstance(precision, Mapping) and abs(precision[key] - want) > TOLERANCE:
            problems.append(f"{rule_id}: precision.{key} is {precision[key]} and the counts give {want:.3f}")
    high = severity_for(positive, benign) == "high"
    g0 = record["g0"]
    gate = g0["flagged_units"] >= G0_UNITS and g0["components"] >= G0_COMPONENTS
    if g0["flagged_units"] != counts["flagged"]:
        problems.append(f"{rule_id}: g0.flagged_units is {g0['flagged_units']} and scored.flagged is {counts['flagged']}, but "
                        "the scored units of an oracle set are its flagged units")
    if g0["passed"] != gate:
        problems.append(f"{rule_id}: g0.passed must say whether {G0_UNITS} flagged units from {G0_COMPONENTS} components were "
                        "reached")
    if status == "measured":
        if not gate:
            problems.append(f"{rule_id}: the count gate G0 needs {G0_UNITS} flagged units from {G0_COMPONENTS} components, "
                            "and must have passed")
        if not high:
            problems.append(f"{rule_id}: the scored units do not meet the high bar, so the rule is not released")
    elif record["reason"] == "g0_failed" and gate:
        problems.append(f"{rule_id}: g0_failed needs a count gate that did not pass")
    elif record["reason"] == "precision_below_bar" and (high or labelled < MIN_LABELLED or not gate):
        problems.append(f"{rule_id}: precision_below_bar needs the count gate passed, at least {MIN_LABELLED} labelled units "
                        "and a precision below the high bar")
    elif record["reason"] == "not_assessable" and labelled >= MIN_LABELLED:
        problems.append(f"{rule_id}: not_assessable needs fewer than {MIN_LABELLED} labelled units")
    return problems


def _consistency_problems(rule_id: str, record: Mapping, name: str, counts: Mapping, precision: Mapping | None,
                          whole: bool) -> list[str]:
    problems = []
    positive, benign = counts["positive"], counts["benign"]
    if counts["flagged"] != positive + benign + counts["ambiguous"] + counts["error"]:
        problems.append(f"{rule_id}: {name}.flagged is not the sum of positive, benign, ambiguous and error")
    labelled = positive + benign
    expected = (positive / labelled if labelled else 0.0, *wilson(positive, labelled))
    for key, want in zip(("value", "low", "high"), expected, strict=True):
        if precision is not None and abs(precision[key] - want) > TOLERANCE:
            problems.append(f"{rule_id}: precision.{key} is {precision[key]} and the counts give {want:.3f}")
    severity = severity_for(positive, benign)
    if record["status"] == "measured":
        if severity is None:
            problems.append(f"{rule_id}: the {name} does not meet the bar for medium, so the rule is not released")
        elif record["severity"] != severity:
            problems.append(f"{rule_id}: severity is {record['severity']!r} and the {name} gives {severity!r}")
    elif record["reason"] == "precision_below_bar" and (severity is not None or labelled < MIN_LABELLED):
        problems.append(f"{rule_id}: precision_below_bar needs at least {MIN_LABELLED} labelled units and a precision below "
                        "the bar")
    elif record["reason"] == "not_assessable" and labelled >= MIN_LABELLED:
        problems.append(f"{rule_id}: not_assessable needs fewer than {MIN_LABELLED} labelled units")
    g0 = record["g0"]
    if whole:
        units, components = g0["flagged_units"], g0["components"]
        if units != counts["flagged"]:
            problems.append(f"{rule_id}: g0.flagged_units is {units} and scored.flagged is {counts['flagged']}, but the scored "
                            "units of a whole-frame set are its flagged units")
        in_band = (units >= WHOLE_FRAME_G0[0] and components >= WHOLE_FRAME_G0[1]
                   and not (units >= G0_UNITS and components >= G0_COMPONENTS))
        if not g0["passed"] or not in_band:
            problems.append(f"{rule_id}: the whole-frame count gate needs at least {WHOLE_FRAME_G0[0]} flagged units from at "
                            f"least {WHOLE_FRAME_G0[1]} components, short of {G0_UNITS} units from {G0_COMPONENTS} components "
                            "(that is a split set), and must have passed")
    elif g0["passed"] != (g0["flagged_units"] >= G0_UNITS and g0["components"] >= G0_COMPONENTS) or not g0["passed"]:
        problems.append(f"{rule_id}: the count gate G0 needs {G0_UNITS} flagged units from {G0_COMPONENTS} components, "
                        "and must have passed")
    catch = record.get("planted_catch")
    if catch is not None and catch["caught"] > catch["planted"]:
        problems.append(f"{rule_id}: planted_catch.caught is more than planted_catch.planted")
    return problems


def _set_number(name: object) -> int | None:
    match = re.search(r"-v(\d+)$", name) if isinstance(name, str) else None
    return int(match.group(1)) if match else None


def _superseded_problems(rules: Mapping, superseded: Mapping) -> list[str]:
    problems = []
    for rule_id, earlier in sorted(superseded.items()):
        if rule_id not in rules:
            problems.append(f"{rule_id}: superseded records of a rule that is not in rules")
            continue
        if not isinstance(earlier, list) or not earlier:
            problems.append(f"{rule_id}: superseded is not a non-empty list of records")
            continue
        current = rules[rule_id].get("set") if isinstance(rules[rule_id], Mapping) else None
        newest = _set_number(current)
        sets, numbers = [], []
        for number, record in enumerate(earlier, start=1):
            found = check_record(rule_id, record)
            problems += [f"{problem} (superseded record {number})" for problem in found]
            if not isinstance(record, Mapping):
                continue
            if record.get("status") not in ("measured", "withdrawn"):
                problems.append(f"{rule_id}: superseded record {number} is not measured or withdrawn")
            name = record.get("set")
            if name == current or name in sets:
                problems.append(f"{rule_id}: superseded record {number} names the same set as another record of the rule")
            sets.append(name)
            numbers.append(_set_number(name))
            if newest is not None and numbers[-1] is not None and numbers[-1] >= newest:
                problems.append(f"{rule_id}: the current record is not of a later set than superseded record {number}")
        if None not in numbers and numbers != sorted(set(numbers)):
            problems.append(f"{rule_id}: the superseded records are not in set order")
    return problems


def check_document(document: object) -> list[str]:
    """Every problem of the file: its members, each record and, in version 2, each superseded record by the rules of its own
    design. The file is `{"measured_sets": 1, "rules": {...}}` or `{"measured_sets": 2, "rules": {...}, "superseded": {...}}`."""
    version = document.get("measured_sets") if isinstance(document, Mapping) else None
    version = version if isinstance(version, int) and not isinstance(version, bool) else None
    wanted = {"measured_sets", "rules", *(("superseded",) if version == 2 else ())}
    if not isinstance(document, Mapping) or version not in VERSIONS or set(document) != wanted:
        return ["the file is not {\"measured_sets\": 1, \"rules\": {...}} or "
                "{\"measured_sets\": 2, \"rules\": {...}, \"superseded\": {...}}"]
    rules = document["rules"]
    if not isinstance(rules, Mapping):
        return ["rules is not an object"]
    problems = [problem for rule_id, record in sorted(rules.items()) for problem in check_record(rule_id, record)]
    if version == 2:
        superseded = document["superseded"]
        if not isinstance(superseded, Mapping):
            return [*problems, "superseded is not an object"]
        problems += _superseded_problems(rules, superseded)
    return problems


def release_problems(document: Mapping, registered: Mapping[str, str], *, release: bool) -> list[str]:
    """What stops a build. `registered` maps the id of each rule of the baseline to its severity. Always: the file is valid
    and each registered rule of `PENDING_RULES` has a record. With `release`: each of them is `measured` at the severity the
    record gives, and a `withdrawn` rule is not registered."""
    problems = check_document(document)
    records = document.get("rules", {}) if isinstance(document, Mapping) else {}
    for rule_id in PENDING_RULES:
        record = records.get(rule_id) if isinstance(records, Mapping) else None
        if rule_id in registered and record is None:
            problems.append(f"{rule_id}: registered, with no record in measured_sets.json")
            continue
        if not release or record is None:
            continue
        status = record.get("status") if isinstance(record, Mapping) else None
        if status == "withdrawn" and rule_id in registered:
            problems.append(f"{rule_id}: its record says withdrawn and the rule is still registered")
        elif status in ("pending", "measured") and rule_id not in registered:
            problems.append(f"{rule_id}: has a {status} record and is not registered")
        elif status == "pending":
            problems.append(f"{rule_id}: not measured yet, so it cannot be released")
        elif status == "measured" and rule_id not in ORACLE_RULES and registered[rule_id] != record.get("severity"):
            problems.append(f"{rule_id}: registered at {registered[rule_id]} and measured at {record.get('severity')}")
    return problems


def _percent(value: float) -> str:
    return f"{math.floor(value * 1000 + 0.5) / 10:.1f}"


def _range(value: Mapping) -> str:
    return f"{_percent(value['value'])}% ({_percent(value['low'])}% to {_percent(value['high'])}%)"


def _scope(record: Mapping) -> str:
    if record.get("design") == "oracle":
        return "whole frame, labelled by OSV.dev's matcher"
    return "whole frame" if record.get("design") == "whole_frame" else "holdout half"


def _counts(record: Mapping) -> Mapping:
    """The flagged units a record scored: `scored` of a whole-frame or oracle record, `holdout` of a split record."""
    return record["scored" if record.get("design") in ("whole_frame", "oracle") else "holdout"]


def _result(record: Mapping) -> str:
    """What a measured or withdrawn record found, from its counts: the precision of the flagged units it scored, or, when they
    could not be assessed, the counts themselves. Empty for a record that holds neither."""
    counts = record.get("scored", record.get("holdout"))
    if not isinstance(counts, Mapping):
        return ""
    if record.get("reason") == "not_assessable":
        return (f"{counts['positive']} positive, {counts['benign']} benign, {counts['ambiguous']} ambiguous and "
                f"{counts['error']} error among {counts['flagged']} flagged units scored on the {_scope(record)}")
    if isinstance(record.get("precision"), Mapping):
        return f"precision {_range(record['precision'])} over {counts['flagged']} flagged units scored on the {_scope(record)}"
    return ""


def _withdrawn_line(rule_id: str, record: Mapping) -> str:
    if record["reason"] == "g0_failed" and "g0" in record:
        g0 = record["g0"]
        return (f"{rule_id} was withdrawn by the count gate before release: {g0['flagged_units']} flagged units from "
                f"{g0['components']} components, where {G0_UNITS} and {G0_COMPONENTS} were needed; its id stays reserved.")
    reason = record["reason"].replace("_", " ")
    result = _result(record)
    return f"{rule_id} was measured and withdrawn before release ({reason})" + (f": {result}" if result else "") + \
        "; its id stays reserved."


def _superseded_line(rule_id: str, record: Mapping, number: int) -> str:
    design = {"whole_frame": "a whole-frame design", "oracle": "an oracle design"}.get(record.get("design"), "a split design")
    first = "first measured" if number == 1 else "then measured"
    if record["status"] == "measured":
        result = _result(record)
        severity = ORACLE_SEVERITY_WORDS.get(rule_id, "") if record.get("design") == "oracle" else record["severity"]
        return f"{rule_id} was {first} on {design} at {severity}" + (f" ({result})" if result else "") + \
            ", and measured again."
    if record["reason"] == "g0_failed":
        g0 = record["g0"]
        return (f"{rule_id} was {first} on {design} and withdrawn by the count gate: {g0['flagged_units']} flagged units from "
                f"{g0['components']} components, where {G0_UNITS} and {G0_COMPONENTS} were needed.")
    result = _result(record)
    return f"{rule_id} was {first} on {design} and withdrawn ({record['reason'].replace('_', ' ')})" + \
        (f": {result}." if result else ".")


def block(document: Mapping) -> str:
    """The text between the README's markers: one row for each measured rule, a line for each withdrawn rule, a line for each
    superseded record, and a sentence when no rule is measured. No text of a sample can reach it: it is built from counts, dates,
    `SET_WORDS` and the limits sentences."""
    records = document["rules"]
    measured = [(rule_id, records[rule_id]) for rule_id in sorted(records) if records[rule_id]["status"] == "measured"]
    withdrawn = [(rule_id, records[rule_id]) for rule_id in sorted(records) if records[rule_id]["status"] == "withdrawn"]
    lines = []
    if measured:
        lines += ["| Rule | Set | Flagged units scored | Precision | Recall | Severity | Measured | What it does not see |",
                  "|---|---|---|---|---|---|---|---|"]
        for rule_id, record in measured:
            recall = record.get("recall")
            recall_text = _range(recall) if recall else "not estimated"
            size = f"{record['frame']['units']:,} units of {SET_WORDS[rule_id]}"
            scored = f"{_counts(record)['flagged']} ({_scope(record)})"
            severity = ORACLE_SEVERITY_WORDS[rule_id] if record.get("design") == "oracle" else record["severity"]
            cells = (rule_id, size, scored, _range(record["precision"]), recall_text, severity,
                     record["measured_on"], " ".join(record["limits"]))
            lines.append("| " + " | ".join(str(cell) for cell in cells) + " |")
    else:
        lines.append("No rule is measured on a set of its own in this version.")
    for rule_id, record in withdrawn:
        lines += ["", _withdrawn_line(rule_id, record)]
    superseded = document.get("superseded", {})
    for rule_id in sorted(superseded):
        for number, record in enumerate(superseded[rule_id], start=1):
            lines += ["", _superseded_line(rule_id, record, number)]
    return "\n".join(lines) + "\n"


def with_block(readme: str, text: str) -> str:
    """The README with `text` between the markers; `ValueError` unless each marker is there once, the start first."""
    body = readme.replace("\r\n", "\n")
    start, end = README_START + "\n", README_END
    if body.count(start) != 1 or body.count(end) != 1 or body.index(start) > body.index(end):
        raise ValueError(f"README.md must hold {README_START} and {README_END} once each, in that order")
    return body[:body.index(start) + len(start)] + text + body[body.index(end):]


def main(argv: list[str] | None = None) -> int:
    """`render [--check]`: write (or, with --check, compare) the README block. Exit 0, 1 for a difference, 2 for a file that
    cannot be read."""
    parser = argparse.ArgumentParser(prog="measured_sets.py")
    parser.add_argument("command", choices=("render",))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--records", type=Path, default=RECORDS)
    parser.add_argument("--readme", type=Path, default=REPOSITORY / "README.md")
    args = parser.parse_args(argv)
    try:
        document = load(args.records)
        problems = check_document(document)
        if problems:
            print("\n".join(problems))
            return 1
        current = args.readme.read_bytes().decode("utf-8").replace("\r\n", "\n")
        wanted = with_block(current, block(document))
    except (OSError, ValueError) as error:
        print(f"measured_sets: {error}", file=sys.stderr)
        return 2
    if args.check:
        return 0 if wanted == current else 1
    args.readme.write_bytes(wanted.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
