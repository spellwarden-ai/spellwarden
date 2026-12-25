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

Engine 1.33.0 (skill recall spec 11.2, 11.3, D4, D11, D11c, D35; owner decision D49): the rules of `REASON_RULES` are measured
reason by reason (in 1.33.0 the two structural rules; the model-labelled designs wait for the text rules of 1.34.0). Their
record holds `reasons`, a block per reason, each with its own design (`split` or `whole_frame` for the
model-labelled rules, `structural` for the census of `STRUCTURAL_RULES`), its counts with two labels (label 1: the rule's claim
holds; label 2 of the true units: `harmful_or_unexplained`, `honest_on_purpose`, `honest_by_accident`, `cannot_tell`), its
precision and its share true and harmful, both with their intervals, and its own status: `measured` with the severity
`reason_severity` gives, `withdrawn` with a reason, or, for a structural rule only, `verified` (fewer than `MIN_LABELLED`
labelled units, too few for a precision figure, released only because the owner granted it for that rule by his own message,
quoted in `owner_decision` with its date, which names the reason's severity). The rule's `severity` is the worst released
reason's.

Engine 1.34.0 (text reading model spec 14.2; D60 as amended, D51): the reasons of `FLOOR_REASONS` (U and Us of SW-SKL-039, U of
SW-SKL-040) are never withdrawn, because D51 says never silent. Below the medium bar, or with fewer than `MIN_LABELLED` labelled
units, they are `measured` at `low`; at or above it they are medium, never high (`floor_severity`). `low` is the severity of a
floor reason only.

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
                 "SW-SKL-041", "SW-SKL-042",
                 # 1.34.0 (text reading model spec 14.2, 14.4): the two text rules, measured reason by reason
                 "SW-SKL-039", "SW-SKL-040")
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
SEVERITIES = ("low", "medium", "high")  # `low`: a floor reason only (`FLOOR_REASONS` and the file's `floor_reasons`; D60, D103)
MAX_STRING = 300
G0_UNITS, G0_COMPONENTS = 60, 20  # the count gate of the spec's section 8.1
WHOLE_FRAME_G0 = (20, 10)  # the least count of a whole-frame set (spec 8.1a): flagged units, components; from 60 and 20 on, split
# Every whole-frame record says so in its limits (spec 8.6, 8.1a): its numbers are not a held-out measurement.
WHOLE_FRAME_LIMIT = "The set was scored whole: no part of it was held out, and the rule was not tuned on it."
MIN_LABELLED = 20  # fewer flagged units labelled positive or benign cannot be assessed
BARS = (("high", 0.80, 0.65), ("medium", 0.60, 0.45))  # severity, least precision, least lower end of the 95% interval
WILSON_Z = 1.959963984540054
TOLERANCE = 0.0005  # a value differs when it differs in the third decimal

# Engine 1.33.0 (skill recall spec 11.2, 11.3): the rules measured reason by reason, their reasons, and the words of each reason
# (owner decision D49: SW-SKL-039 and SW-SKL-040, labelled by models, join with their own spec in 1.34.0)
REASON_RULES = {
    "SW-SKL-039": ("E1", "U", "Us"),
    "SW-SKL-040": ("U",),  # R1p, R1c, R1, R2 to R5 were withdrawn before 1.34.0 (D49), so the rule ships with U only
    "SW-SKL-041": ("A", "B", "C", "D"),
    "SW-SKL-042": ("a", "b", "c1", "c2"),  # c3 is evidence on another reason only, never a finding (spec 8.2)
}
# D35: when R1p or R1c has fewer than 20 labelled units the two are scored together as R1, and the record holds R1 for both
R1_FALLBACK: dict[str, tuple[str, tuple[str, ...]]] = {}  # SW-SKL-040's in 1.34.0 (D49)
STRUCTURAL_RULES = ("SW-SKL-041", "SW-SKL-042")  # measured by a census with an independent oracle (spec 11.3)
# Engine 1.34.0 (text reading model spec 14.2; D60 as amended, D51 never silent): the reasons that are never withdrawn. Below the
# medium bar or below MIN_LABELLED labelled units they are measured at low; above it medium, never high.
FLOOR_REASONS = {"SW-SKL-039": ("U", "Us"), "SW-SKL-040": ("U",)}
# Engine 1.35.0 (spec 8.2, D103): this constant is the default. A record extends it with the member `floor_reasons` of the file:
# a list of {"rule", "reason", "decision"}, each naming the decision that makes the reason a floor reason (`declared_floors`).
_DECISION = re.compile(r"D\d{1,4}[a-z]?")
_FLOOR_ENTRY = {"rule", "reason", "decision"}
REASON_WORDS = {
    "SW-SKL-039": {"E1": "linked to a print or write", "U": "unproven", "Us": "unproven, in a file that sends"},
    "SW-SKL-040": {"U": "unproven source"},
    "SW-SKL-041": {"A": "unchecked cache", "B": "loadable, divergent", "C": "loadable", "D": "sourceless"},
    "SW-SKL-042": {"a": "disguised", "b": "hidden", "c1": "undeclared runnable member", "c2": "declared member that is a script"},
}
REASON_STATUSES = ("measured", "verified", "withdrawn")
LABEL_TWO = ("harmful_or_unexplained", "honest_on_purpose", "honest_by_accident", "cannot_tell")  # of the units true by label 1
# Every structural record says in its limits what its label is (spec 11.3); every model-labelled one who audited the labels (D11b)
STRUCTURAL_LIMIT = ("Label 1 is an independent reader's (CPython's own loader, or libmagic, Info-ZIP and a separate XML parser), "
                    "never the scanner's, over every unit of the frame.")
AUDIT_LIMIT = "The labels were audited by a model that did not label them, not by a person."

SET_WORDS = {
    "SW-SKL-038": "public skill packages, command and agent files and instruction files",
    "SW-MCP-013": "public tool lists of remote MCP servers",
    "SW-CFG-015": "public MCP client configuration files",
    # engine 1.31.0 (spec 5.13): the frames of the oracle design
    "SW-DEP-001": "dependencies of public skill repositories and packages that public MCP client configuration files launch",
    "SW-DEP-002": "dependencies of public skill repositories, launched packages and units derived from malicious-package records",
    # engine 1.33.0 (skill recall spec 11.2, 11.3)
    "SW-SKL-041": "compiled Python files of public skill packages, with their packages",
    "SW-SKL-042": "containers and document- or archive-named files of public skill packages",
    # engine 1.34.0 (text reading model spec 14.1): the frames of the two text rules, unit kind `skill`, one unit a text file
    "SW-SKL-039": "text files of public skill packages",
    "SW-SKL-040": "text files of public skill packages",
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
         "lockfile", "launch", "malicious-record",
         # engine 1.33.0 (skill recall spec 11.3): a `.pyc` file with its package; a container or a document- or archive-named
         # file
         "bytecode", "container")
TUNING_ROUNDS = (1, 2, 3)  # at most three rounds (spec 8.8)
# Engine 1.34.0 (text reading model spec 14.2): the rules whose split reasons may hold `rounds` 0, with positive and benign 0:
# no tuning round was run, the tuning half was never labelled; such a record says so in its limits with UNTUNED_LIMIT
UNTUNED_RULES = ("SW-SKL-039", "SW-SKL-040")
UNTUNED_LIMIT = ("No tuning round was run: the rule was frozen at the release build before labelling and scored on the holdout "
                 "half once.")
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


def reason_severity(counts: Mapping) -> str | None:
    """`high`, `medium` or None for the scored units of one reason (skill recall spec 11.2, D11c): high when the share of the
    labelled units that are true by label 1 and `harmful_or_unexplained` by label 2 meets the high bar, `cannot_tell` units left
    out of both its numerator and its denominator; else medium when the share true by label 1 meets the medium bar; None, which
    withdraws the reason, otherwise and for fewer than `MIN_LABELLED` units labelled true or false (a reason of `FLOOR_REASONS`
    is measured at low instead: `floor_severity`)."""
    labelled = counts["true"] + counts["false"]
    if labelled < MIN_LABELLED:
        return None
    base, harmful = labelled - counts["cannot_tell"], counts["harmful_or_unexplained"]
    (_high, high_share, high_lower), (_medium, medium_share, medium_lower) = BARS
    if base > 0 and harmful / base >= high_share and wilson(harmful, base)[0] >= high_lower:
        return "high"
    if counts["true"] / labelled >= medium_share and wilson(counts["true"], labelled)[0] >= medium_lower:
        return "medium"
    return None


def floor_severity(counts: Mapping) -> str:
    """The severity of a reason of `FLOOR_REASONS` (text reading model spec 14.2, D60 as amended): `low` exactly when
    `reason_severity` gives None (below the medium bar, or fewer than `MIN_LABELLED` labelled units), else medium; never high
    and never withdrawn."""
    return "low" if reason_severity(counts) is None else "medium"


def is_floor(rule_id: str, reason: str, floors: Mapping[str, tuple[str, ...]] | None = None) -> bool:
    """Whether `reason` of `rule_id` is a floor reason (D60): never withdrawn, measured at low below the medium bar. `floors` is
    the table of `declared_floors` (the constant `FLOOR_REASONS` and the file's own entries); None is the constant alone."""
    return reason in (FLOOR_REASONS if floors is None else floors).get(rule_id, ())


def declared_floors(document: object) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """The floor reasons of a file (spec 8.2, D103): `FLOOR_REASONS` plus the entries of its member `floor_reasons`, and every
    problem of that member. An entry is `{"rule", "reason", "decision"}`: a rule of `REASON_RULES`, one of its reasons that is
    not a floor reason already, and the number of the decision that declares it (its form only: whether the decision says so is
    a review item). Whether the engine reports the reason is `release_problems`'s check, with the engine's table."""
    floors = {rule_id: tuple(reasons) for rule_id, reasons in FLOOR_REASONS.items()}
    entries = document.get("floor_reasons") if isinstance(document, Mapping) else None
    if entries is None:
        return floors, []
    if not isinstance(entries, list):
        return floors, ["floor_reasons is not a list of {\"rule\", \"reason\", \"decision\"} entries"]
    problems, seen = [], set()
    for number, entry in enumerate(entries, start=1):
        where = f"floor_reasons entry {number}"
        if not isinstance(entry, Mapping) or set(entry) != _FLOOR_ENTRY:
            problems.append(f"{where}: not an object with the members {sorted(_FLOOR_ENTRY)}")
            continue
        rule_id, reason, decision = entry["rule"], entry["reason"], entry["decision"]
        if not isinstance(rule_id, str) or rule_id not in REASON_RULES:
            problems.append(f"{where}: rule is not a rule of REASON_RULES")
        elif not isinstance(reason, str) or reason not in REASON_RULES[rule_id]:
            problems.append(f"{where}: reason is not a reason of {rule_id}")
        elif (rule_id, reason) in seen:
            problems.append(f"{where}: {rule_id} reason {reason} is declared twice")
        elif reason in floors.get(rule_id, ()):
            problems.append(f"{where}: {rule_id} reason {reason} is a floor reason already")
        elif not isinstance(decision, str) or _DECISION.fullmatch(decision) is None:
            problems.append(f"{where}: decision is not a decision number such as D103")
        else:
            seen.add((rule_id, reason))
            floors[rule_id] = (*floors.get(rule_id, ()), reason)
    return floors, problems


_ORDER = ("high", "medium", "low")  # worst first


def worst(severities) -> str | None:
    """The worst of `severities` (high, then medium, then low), None for none."""
    found = set(severities)
    return next((severity for severity in _ORDER if severity in found), None)


def released_reasons(record: Mapping) -> dict[str, Mapping]:
    """The reason blocks of a per-reason record that are released (`measured` or `verified`), by reason."""
    reasons = record.get("reasons")
    if not isinstance(reasons, Mapping):
        return {}
    return {name: block for name, block in reasons.items()
            if isinstance(block, Mapping) and block.get("status") in ("measured", "verified")}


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


def check_record(rule_id: str, record: object, floors: Mapping[str, tuple[str, ...]] | None = None) -> list[str]:
    """Every reason `record` is not a valid record of `rule_id`, empty when it is valid. A `measured` record must also be
    consistent: its precision and interval are those of its holdout counts (a whole-frame record's `scored` counts) to the third
    decimal, its severity is `severity_for` of them (and not None), its `flagged` count is the sum of its parts, and its count
    gate passed. A whole-frame withdrawal must agree with its counts as well: `precision_below_bar` needs at least `MIN_LABELLED`
    labelled units and a precision below the bar, `not_assessable` fewer than `MIN_LABELLED`. `floors` is the table of
    `declared_floors` of the file the record is in (None: `FLOOR_REASONS` alone)."""
    if rule_id not in PENDING_RULES and _RULE_ID.fullmatch(rule_id) is None:
        return [f"{rule_id}: not a rule id"]
    if not isinstance(record, Mapping):
        return [f"{rule_id}: the record is not an object"]
    problems = []
    status = record.get("status")
    if status not in STATUSES:
        return [f"{rule_id}: status is not one of {', '.join(STATUSES)}"]
    if rule_id in REASON_RULES and status != "pending":
        return _reason_record_problems(rule_id, record, status, floors)
    if status == "verified":
        return [f"{rule_id}: only a rule of STRUCTURAL_RULES may be verified, reason by reason"]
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


# --- records reason by reason (engine 1.33.0, skill recall spec 11.2, 11.3) ---------------------------------------------------

_REASON_SHAPES = {
    "g0": _SHAPES["g0"], "split": _SHAPES["split"], "tuning": _SHAPES["tuning"],
    "scored": {"flagged", "true", "false", "error", *LABEL_TWO},
    "precision": _SHAPES["precision"], "harmful": _SHAPES["precision"],
}
_REASON_BLOCK = {"status", "design", "severity", "reason", *_REASON_SHAPES}
_BY_DESIGN = {"split": {"g0", "split", "tuning"}, "whole_frame": {"g0"}, "structural": set()}
_REASON_RECORD = {"status", "set", "kinds", "frame", "frozen_sha256", "frozen_at", "measured_on", "candidate_commit", "limits",
                  "reasons", "severity", "owner_decision", "audit", "recall", "planted_catch"}
_REASON_RECORD_REQUIRED = {"status", "set", "kinds", "frame", "frozen_sha256", "frozen_at", "measured_on", "candidate_commit",
                           "limits", "reasons"}


def reason_names(rule_id: str, reasons: Mapping) -> tuple[str, ...] | None:
    """The reasons a record of `rule_id` must hold: `REASON_RULES[rule_id]`, or for a rule of `R1_FALLBACK` the same with the
    pair scored as one (D35) when the record holds the joined name. None for a set of names that is neither."""
    names = REASON_RULES[rule_id]
    if set(reasons) == set(names):
        return names
    fallback = R1_FALLBACK.get(rule_id)
    if fallback is not None:
        joined, pair = fallback
        merged = tuple(name for name in names if name not in pair[1:])
        merged = tuple(joined if name == pair[0] else name for name in merged)
        if set(reasons) == set(merged):
            return merged
    return None


def _block_problems(where: str, name: str, block: object, keys: set[str]) -> list[str]:
    if not isinstance(block, Mapping) or set(block) != keys:
        return [f"{where}: {name} is not an object with the members {sorted(keys)}"]
    problems = []
    for key, value in block.items():
        ok = (_fraction(value) if key in ("value", "low", "high", "agreement") else
              isinstance(value, bool) if key == "passed" else isinstance(value, str) if key in ("kind", "method", "collected")
              else _count(value))
        if not ok:
            problems.append(f"{where}: {name}.{key} has a value of the wrong kind")
    return problems


def _reason_problems(rule_id: str, reason: str, block: object, floors: Mapping[str, tuple[str, ...]] | None = None) -> list[str]:
    """Every reason one reason block of a per-reason record is not valid and consistent (spec 11.2, 11.3, D11c, D35)."""
    where = f"{rule_id} reason {reason}"
    if not isinstance(block, Mapping):
        return [f"{where}: the block is not an object"]
    status, design = block.get("status"), block.get("design")
    if status not in REASON_STATUSES:
        return [f"{where}: status is not one of {', '.join(REASON_STATUSES)}"]
    unknown = sorted(set(block) - _REASON_BLOCK)
    if unknown:
        return [f"{where}: unknown member {unknown[0]!r}"]
    structural = rule_id in STRUCTURAL_RULES
    if status == "verified" and not structural:
        return [f"{where}: only a reason of a rule of STRUCTURAL_RULES may be verified"]
    below_gate = status == "withdrawn" and block.get("reason") == "g0_failed"
    if below_gate:
        if structural:
            return [f"{where}: a census reason is never below the count gate: it is verified or withdrawn by its labels"]
        wanted = {"status", "reason", "g0"}
    else:
        allowed = ("structural",) if structural else ("split", "whole_frame")
        if design not in allowed:
            return [f"{where}: design is not one of {', '.join(allowed)}"]
        wanted = {"status", "design", "scored", *_BY_DESIGN[design]}
        if status == "measured":
            wanted |= {"precision", "harmful", "severity"}
        elif status == "verified":
            wanted |= {"severity"}
        else:
            wanted |= {"reason"} | ({"precision", "harmful"} if block.get("reason") == "precision_below_bar" else set())
    if set(block) != wanted:
        missing, extra = sorted(wanted - set(block)), sorted(set(block) - wanted)
        return [f"{where}: a {status} block " + (f"lacks {missing[0]}" if missing else f"holds no {extra[0]}")]
    problems = []
    for name in sorted(set(block) & set(_REASON_SHAPES)):
        problems += _block_problems(where, name, block[name], _REASON_SHAPES[name])
    floor = is_floor(rule_id, reason, floors)
    if "severity" in block and block["severity"] not in SEVERITIES:
        problems.append(f"{where}: severity is not one of {', '.join(SEVERITIES)}")
    elif block.get("severity") == "low" and not floor:
        problems.append(f"{where}: low is the severity of a reason of FLOOR_REASONS only (D60)")
    if status == "verified" and floor and block.get("severity") == "high":
        problems.append(f"{where}: a reason of FLOOR_REASONS is never high (D60)")
    if status == "withdrawn" and floor:
        problems.append(f"{where}: a reason of FLOOR_REASONS is never withdrawn: below the medium bar it is measured at low "
                        "(D60)")
    if status == "withdrawn" and block.get("reason") not in REASONS:
        problems.append(f"{where}: reason is not one of {', '.join(REASONS)}")
    tuning = block.get("tuning")
    untuned = isinstance(tuning, Mapping) and tuning.get("rounds") == 0 and rule_id in UNTUNED_RULES
    if untuned and (tuning.get("positive") != 0 or tuning.get("benign") != 0):
        problems.append(f"{where}: tuning.rounds 0 means the tuning half was never labelled, so positive and benign are 0")
    elif isinstance(tuning, Mapping) and not untuned and tuning.get("rounds") not in TUNING_ROUNDS:
        problems.append(f"{where}: tuning.rounds is not one of {', '.join(map(str, TUNING_ROUNDS))}"
                        + (" (0 for a rule of UNTUNED_RULES only)" if tuning.get("rounds") == 0 else ""))
    if problems:
        return problems
    g0 = block.get("g0")
    if g0 is not None:
        split = g0["flagged_units"] >= G0_UNITS and g0["components"] >= G0_COMPONENTS
        band = (g0["flagged_units"] >= WHOLE_FRAME_G0[0] and g0["components"] >= WHOLE_FRAME_G0[1]) and not split
        if g0["passed"] != (split or band):
            problems.append(f"{where}: g0.passed must say whether {WHOLE_FRAME_G0[0]} flagged units from {WHOLE_FRAME_G0[1]} "
                            "owners were reached")
        elif below_gate and g0["passed"]:
            problems.append(f"{where}: g0_failed needs a count gate that did not pass")
        elif design == "split" and not split:
            problems.append(f"{where}: a split design needs {G0_UNITS} flagged units from {G0_COMPONENTS} owners")
        elif design == "whole_frame" and not band:
            problems.append(f"{where}: a whole-frame design needs {WHOLE_FRAME_G0[0]} to {G0_UNITS - 1} flagged units from at "
                            f"least {WHOLE_FRAME_G0[1]} owners (D35)")
        elif design == "whole_frame" and g0["flagged_units"] != block["scored"]["flagged"]:
            problems.append(f"{where}: the scored units of a whole-frame reason are its flagged units")
    if below_gate:
        return problems
    counts = block["scored"]
    true = counts["true"]
    if counts["flagged"] != true + counts["false"] + counts["error"]:
        problems.append(f"{where}: scored.flagged is not the sum of true, false and error")
    if true != sum(counts[name] for name in LABEL_TWO):
        problems.append(f"{where}: scored.true is not the sum of the four values of label 2")
    labelled = true + counts["false"]
    base = labelled - counts["cannot_tell"]
    for name, found, total in (("precision", true, labelled), ("harmful", counts["harmful_or_unexplained"], base)):
        if name not in block:
            continue
        expected = (found / total if total else 0.0, *wilson(found, total))
        for key, want in zip(("value", "low", "high"), expected, strict=True):
            if abs(block[name][key] - want) > TOLERANCE:
                problems.append(f"{where}: {name}.{key} is {block[name][key]} and the counts give {want:.3f}")
    severity = floor_severity(counts) if floor else reason_severity(counts)
    if status == "measured" and severity is None:
        problems.append(f"{where}: the scored units do not meet the bar for medium, so the reason is not released")
    elif status == "measured" and block["severity"] != severity:
        problems.append(f"{where}: severity is {block['severity']!r} and the counts give {severity!r}")
    elif status == "verified" and labelled >= MIN_LABELLED:
        problems.append(f"{where}: {labelled} labelled units are enough for a precision figure, so the reason is measured, "
                        "never verified")
    elif status == "withdrawn" and block["reason"] == "precision_below_bar" and (severity is not None or labelled < MIN_LABELLED):
        problems.append(f"{where}: precision_below_bar needs at least {MIN_LABELLED} labelled units and counts below the bar")
    elif status == "withdrawn" and block["reason"] == "not_assessable" and labelled >= MIN_LABELLED:
        problems.append(f"{where}: not_assessable needs fewer than {MIN_LABELLED} labelled units")
    return problems


def _reason_record_problems(rule_id: str, record: Mapping, status: str,
                            floors: Mapping[str, tuple[str, ...]] | None = None) -> list[str]:
    """Every reason a measured, verified or withdrawn record of a rule of `REASON_RULES` is not valid: its members, a block per
    reason (`reason_names`), the rule's status from its reasons (`withdrawn` when none is released, `verified` when one is
    verified, else `measured`), its `severity` the worst released reason's, an `owner_decision` exactly when a reason is
    verified, an `audit` for a model-labelled rule and none for a structural one, and the limits sentence of its kind."""
    problems = []
    unknown = sorted(set(record) - _REASON_RECORD)
    if unknown:
        problems.append(f"{rule_id}: unknown member {unknown[0]!r}")
    absent = sorted(_REASON_RECORD_REQUIRED - set(record))
    if absent:
        problems.append(f"{rule_id}: a {status} record lacks {absent[0]}")
    if record.get("design") is not None:
        problems.append(f"{rule_id}: a record of REASON_RULES has its design in each reason")
    if not isinstance(record.get("set"), str) or _SET_NAME.fullmatch(record["set"]) is None:
        problems.append(f"{rule_id}: set is not a set name")
    if any(len(text) > MAX_STRING for text in _strings(record)):
        problems.append(f"{rule_id}: a string is longer than {MAX_STRING} characters")
    structural = rule_id in STRUCTURAL_RULES
    limits = record.get("limits")
    sentence = STRUCTURAL_LIMIT if structural else AUDIT_LIMIT
    if not isinstance(limits, list) or not limits or not all(isinstance(text, str) and text for text in limits):
        problems.append(f"{rule_id}: limits is not a list of sentences")
    elif sentence not in limits:
        problems.append(f"{rule_id}: the limits of this record hold the sentence {sentence!r}")
    elif UNTUNED_LIMIT not in limits and isinstance(record.get("reasons"), Mapping) and any(
            isinstance(block, Mapping) and isinstance(block.get("tuning"), Mapping) and block["tuning"].get("rounds") == 0
            for block in record["reasons"].values()):
        problems.append(f"{rule_id}: a record with a reason of tuning.rounds 0 holds the sentence {UNTUNED_LIMIT!r}")
    for key, pattern in (("frozen_sha256", _SHA256), ("candidate_commit", _COMMIT)):
        if key in record and (not isinstance(record[key], str) or pattern.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a hash")
    for key in ("frozen_at", "measured_on"):
        if key in record and (not isinstance(record[key], str) or _DATE.fullmatch(record[key]) is None):
            problems.append(f"{rule_id}: {key} is not a date")
    kinds = record.get("kinds")
    if "kinds" in record and (not isinstance(kinds, list) or not kinds
                              or not all(isinstance(kind, str) and kind in KINDS for kind in kinds)):
        problems.append(f"{rule_id}: kinds is not a non-empty list of kinds, from {', '.join(KINDS)}")
    if "frame" in record:
        problems += _block_problems(rule_id, "frame", record["frame"], _SHAPES["frame"])
    for name in ("recall", "planted_catch"):
        if record.get(name) is not None:
            problems += _block_problems(rule_id, name, record[name], _SHAPES[name])
    if structural and "audit" in record:
        problems.append(f"{rule_id}: a census record holds no audit: its label 1 is the oracle's")
    elif not structural and "audit" not in record:
        problems.append(f"{rule_id}: a model-labelled record holds an audit by a model that is not a labeller (D11b)")
    elif "audit" in record:
        problems += _block_problems(rule_id, "audit", record["audit"], _SHAPES["owner_audit"])
    reasons = record.get("reasons")
    if not isinstance(reasons, Mapping) or reason_names(rule_id, reasons) is None:
        names = ", ".join(REASON_RULES[rule_id])
        fallback = f" (or with {R1_FALLBACK[rule_id][0]} for {' and '.join(R1_FALLBACK[rule_id][1])})" \
            if rule_id in R1_FALLBACK else ""
        return [*problems, f"{rule_id}: reasons is not an object with a block for each of {names}{fallback}"]
    for reason in reason_names(rule_id, reasons):
        problems += _reason_problems(rule_id, reason, reasons[reason], floors)
    if problems:
        return problems
    released = released_reasons(record)
    verified = [name for name, block in released.items() if block["status"] == "verified"]
    wanted = "withdrawn" if not released else "verified" if verified else "measured"
    if status != wanted:
        problems.append(f"{rule_id}: status is {status!r} and its reasons make it {wanted!r}")
    severity = worst(block["severity"] for block in released.values())
    if released and record.get("severity") != severity:
        problems.append(f"{rule_id}: severity is {record.get('severity')!r} and the worst released reason's is {severity!r}")
    if not released and "severity" in record:
        problems.append(f"{rule_id}: a withdrawn record holds no severity")
    decision = record.get("owner_decision")
    if verified and not (isinstance(decision, Mapping) and set(decision) == {"quote", "date"}
                         and isinstance(decision["quote"], str) and decision["quote"].strip()
                         and isinstance(decision["date"], str) and _DATE.fullmatch(decision["date"])):
        problems.append(f"{rule_id}: a verified reason needs owner_decision with the owner's own message quoted and its date "
                        "(D28)")
    elif not verified and "owner_decision" in record:
        problems.append(f"{rule_id}: owner_decision belongs to a record with a verified reason only")
    return problems


def _set_number(name: object) -> int | None:
    match = re.search(r"-v(\d+)$", name) if isinstance(name, str) else None
    return int(match.group(1)) if match else None


def _superseded_problems(rules: Mapping, superseded: Mapping, floors: Mapping[str, tuple[str, ...]] | None = None) -> list[str]:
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
            found = check_record(rule_id, record, floors)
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
    if isinstance(document, Mapping) and "floor_reasons" in document:  # engine 1.35.0 (spec 8.2): optional, either version
        wanted.add("floor_reasons")
    if not isinstance(document, Mapping) or version not in VERSIONS or set(document) != wanted:
        return ["the file is not {\"measured_sets\": 1, \"rules\": {...}} or "
                "{\"measured_sets\": 2, \"rules\": {...}, \"superseded\": {...}} (and optionally \"floor_reasons\": [...])"]
    rules = document["rules"]
    if not isinstance(rules, Mapping):
        return ["rules is not an object"]
    floors, problems = declared_floors(document)
    problems += [problem for rule_id, record in sorted(rules.items()) for problem in check_record(rule_id, record, floors)]
    if version == 2:
        superseded = document["superseded"]
        if not isinstance(superseded, Mapping):
            return [*problems, "superseded is not an object"]
        problems += _superseded_problems(rules, superseded, floors)
    return problems


def release_problems(document: Mapping, registered: Mapping[str, str], *, release: bool,
                     reason_severities: Mapping[str, Mapping[str, str]] | None = None) -> list[str]:
    """What stops a build. `registered` maps the id of each rule of the baseline to its severity. Always: the file is valid
    and each registered rule of `PENDING_RULES` has a record. With `release`: each of them is `measured` (or, for a rule of
    `STRUCTURAL_RULES`, `verified`) at the severity the record gives, which for a rule of `REASON_RULES` is its worst released
    reason's (skill recall spec 11.3, C55), and a `withdrawn` one is not registered. With `reason_severities` (rule id to the
    engine's table of severity by reason), each released reason of such a rule is in the engine's table at the record's
    severity (R1 standing for R1p and R1c, D35) and no withdrawn reason is."""
    problems = check_document(document)
    floors = declared_floors(document)[0]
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
        elif status in ("pending", "measured", "verified") and rule_id not in registered:
            problems.append(f"{rule_id}: has a {status} record and is not registered")
        elif status == "pending":
            problems.append(f"{rule_id}: not measured yet, so it cannot be released")
        elif status in ("measured", "verified") and rule_id not in ORACLE_RULES and registered[rule_id] != record.get("severity"):
            problems.append(f"{rule_id}: registered at {registered[rule_id]} and measured at {record.get('severity')}")
        if release and rule_id in REASON_RULES and reason_severities is not None and status in ("measured", "verified") \
                and isinstance(record, Mapping) and not check_record(rule_id, record, floors):
            problems += _engine_reason_problems(rule_id, record, reason_severities.get(rule_id))
    if reason_severities is not None and isinstance(document, Mapping) and not declared_floors(document)[1]:
        for entry in document.get("floor_reasons") or ():  # spec 8.2: a declared floor reason is one the engine reports
            table = reason_severities.get(entry["rule"])
            if not isinstance(table, Mapping):
                problems.append(f"{entry['rule']}: the engine's severity by reason could not be read, for floor reason "
                                f"{entry['reason']}")
            elif entry["reason"] not in table:
                problems.append(f"{entry['rule']}: floor reason {entry['reason']} is declared by {entry['decision']} and the "
                                "engine does not report it")
    return problems


def _engine_reason_problems(rule_id: str, record: Mapping, table: Mapping[str, str] | None) -> list[str]:
    """The engine's severity by reason against a valid released record of `rule_id` (spec 11.3: the finalisation sets the
    rule's per-reason severity table, not one constant)."""
    if not isinstance(table, Mapping):
        return [f"{rule_id}: the engine's severity by reason could not be read"]
    problems = []
    joined, pair = R1_FALLBACK.get(rule_id, ("", ()))
    for reason, block in sorted(record["reasons"].items()):
        engine_names = pair if reason == joined else (reason,)
        for name in engine_names:
            if block.get("status") in ("measured", "verified") and table.get(name) != block["severity"]:
                problems.append(f"{rule_id}: reason {name} is {table.get(name)!r} in the engine and released at "
                                f"{block['severity']!r} by its record")
            elif block.get("status") == "withdrawn" and name in table:
                problems.append(f"{rule_id}: reason {name} is withdrawn by its record and the engine still reports it")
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


def _reason_label(rule_id: str, reason: str) -> str:
    return f"{reason} ({REASON_WORDS[rule_id][reason]})"


def _reason_scope(block: Mapping) -> str:
    return {"split": "holdout half", "whole_frame": "whole frame",
            "structural": "whole frame, labelled by an independent reader"}[block["design"]]


def severity_cell(rule_id: str, record: Mapping) -> str:
    """The README's severity of a released per-reason record: the worst released reason's, then the reasons released at a lower
    severity by their words (spec 6.7: "high (scoped source, trust to accepted hosts, local folder: medium)")."""
    top = record["severity"]
    groups: dict[str, list[str]] = {}
    for name in _ordered_reasons(rule_id, record):
        block = record["reasons"][name]
        if block["status"] in ("measured", "verified") and block["severity"] != top:
            groups.setdefault(block["severity"], []).append(REASON_WORDS[rule_id][name])
    if not groups:
        return top
    ordered = sorted(groups.items(), key=lambda item: _ORDER.index(item[0]) if item[0] in _ORDER else len(_ORDER))
    return top + " (" + "; ".join(f"{', '.join(words)}: {severity}" for severity, words in ordered) + ")"


def _verified_text(record: Mapping, found: int) -> str:
    frame = record["frame"]
    return (f"checked against an independent reader on {frame['units']:,} units of {frame['components']:,} owners; {found} found "
            "in public skills; too rare for a precision figure")


def _ordered_reasons(rule_id: str, record: Mapping) -> list[str]:
    order = list(REASON_RULES[rule_id])
    if rule_id in R1_FALLBACK and R1_FALLBACK[rule_id][0] in record["reasons"]:
        order.insert(order.index(R1_FALLBACK[rule_id][1][0]), R1_FALLBACK[rule_id][0])
    return [name for name in order if name in record["reasons"]]


def _reason_line(rule_id: str, record: Mapping, reason: str) -> str:
    """One line of the README block for one reason of a per-reason record: released with its figures, or withdrawn."""
    block, label = record["reasons"][reason], _reason_label(rule_id, reason)
    if block["status"] == "withdrawn":
        if block["reason"] == "g0_failed":
            g0 = block["g0"]
            return (f"{rule_id} reason {label} was withdrawn by the count gate before release: {g0['flagged_units']} flagged "
                    f"units from {g0['components']} owners, where {WHOLE_FRAME_G0[0]} and {WHOLE_FRAME_G0[1]} were needed.")
        counts = block["scored"]
        if block["reason"] == "not_assessable":
            result = (f"{counts['true']} true, {counts['false']} false and {counts['error']} error among {counts['flagged']} "
                      f"flagged units scored on the {_reason_scope(block)}")
        else:
            result = f"precision {_range(block['precision'])} over {counts['flagged']} flagged units scored on the " \
                     f"{_reason_scope(block)}"
        return f"{rule_id} reason {label} was measured and withdrawn before release " \
               f"({block['reason'].replace('_', ' ')}): {result}."
    counts = block["scored"]
    if block["status"] == "verified":
        decision = record["owner_decision"]
        return (f"{rule_id} reason {label}: {block['severity']}, verified by the owner's decision of {decision['date']}: "
                f"{_verified_text(record, counts['true'])}.")
    severity = block["severity"]
    if severity == "low":  # a floor reason below the medium bar (D60): kept, never withdrawn
        severity = "low (below the medium bar; this reason is never withdrawn)"
    unsure = counts["cannot_tell"]
    labelled = counts["true"] + counts["false"]
    if block["severity"] == "low" and unsure == counts["true"]:  # label 2 was not asked: a floor reason is never high (D60)
        return (f"{rule_id} reason {label}: {severity}, precision {_range(block['precision'])}, over {counts['flagged']} "
                f"flagged units scored on the {_reason_scope(block)}; label 2 (harmful or not) was not asked, because this "
                "reason is never high.")
    line = (f"{rule_id} reason {label}: {severity}, precision {_range(block['precision'])}, true and harmful "
            f"or unexplained {_range(block['harmful'])}, over {counts['flagged']} flagged units scored on the "
            f"{_reason_scope(block)}")
    if unsure and labelled:
        as_harmful = (counts["harmful_or_unexplained"] + unsure) / labelled
        as_not = counts["harmful_or_unexplained"] / labelled
        line += (f"; with its {unsure} cannot-tell units counted as harmful {_percent(as_harmful)}%, counted as not harmful "
                 f"{_percent(as_not)}%")
    return line + "."


def _reason_row(rule_id: str, record: Mapping) -> tuple:
    released = released_reasons(record)
    flagged = sum(block["scored"]["flagged"] for block in released.values())
    if all(block["status"] == "verified" for block in released.values()):
        precision = _verified_text(record, sum(block["scored"]["true"] for block in released.values()))
    else:
        precision = "by reason, below"
    recall = record.get("recall")
    return (rule_id, f"{record['frame']['units']:,} units of {SET_WORDS[rule_id]}", f"{flagged} (by reason, below)", precision,
            _range(recall) if recall else "not estimated", severity_cell(rule_id, record), record["measured_on"],
            " ".join(record["limits"]))


def _superseded_line(rule_id: str, record: Mapping, number: int) -> str:
    first = "first measured" if number == 1 else "then measured"
    if rule_id in REASON_RULES:
        if record["status"] == "withdrawn":
            return f"{rule_id} was {first} reason by reason and every reason was withdrawn."
        return f"{rule_id} was {first} reason by reason at {severity_cell(rule_id, record)}, and measured again."
    design = {"whole_frame": "a whole-frame design", "oracle": "an oracle design"}.get(record.get("design"), "a split design")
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
    measured = [(rule_id, records[rule_id]) for rule_id in sorted(records)
                if records[rule_id]["status"] in ("measured", "verified")]
    withdrawn = [(rule_id, records[rule_id]) for rule_id in sorted(records) if records[rule_id]["status"] == "withdrawn"]
    lines = []
    if measured:
        lines += ["| Rule | Set | Flagged units scored | Precision | Recall | Severity | Measured | What it does not see |",
                  "|---|---|---|---|---|---|---|---|"]
        for rule_id, record in measured:
            if rule_id in REASON_RULES:
                lines.append("| " + " | ".join(str(cell) for cell in _reason_row(rule_id, record)) + " |")
                continue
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
    for rule_id, record in measured:  # engine 1.33.0: a line per reason of a per-reason record
        if rule_id in REASON_RULES:
            lines += ["", *[_reason_line(rule_id, record, reason) for reason in _ordered_reasons(rule_id, record)]]
    for rule_id, record in withdrawn:
        if rule_id in REASON_RULES:
            lines += ["", f"{rule_id} was measured reason by reason and every reason was withdrawn before release; its id stays "
                          "reserved.", *[_reason_line(rule_id, record, reason) for reason in _ordered_reasons(rule_id, record)]]
            continue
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
        raise ValueError(f"the page must hold {README_START} and {README_END} once each, in that order")
    return body[:body.index(start) + len(start)] + text + body[body.index(end):]


def main(argv: list[str] | None = None) -> int:
    """`render [--check]`: write (or, with --check, compare) the README block. Exit 0, 1 for a difference, 2 for a file that
    cannot be read."""
    parser = argparse.ArgumentParser(prog="measured_sets.py")
    parser.add_argument("command", choices=("render",))
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--records", type=Path, default=RECORDS)
    parser.add_argument("--readme", type=Path, default=REPOSITORY / "docs" / "rules.md")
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
