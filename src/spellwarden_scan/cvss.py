"""CVSS v3.0 and v3.1 base scores (engine 1.31.0 spec 5.7), computed from the public formula of the CVSS v3.1 specification,
section 7.1, so the scanner needs no CVSS library (the one on PyPI is LGPL). Pure.

A vector is `CVSS:3.0/...` or `CVSS:3.1/...` followed by `/`-separated `METRIC:VALUE` pairs. The eight base metrics (AV, AC,
PR, UI, S, C, I, A) must each appear exactly once with a value of the specification; temporal and environmental metrics are
allowed and ignored. Anything else is malformed and has no score. `CVSS:3.0` vectors use the 3.0 Roundup (the smallest number
of one decimal at least the input), `CVSS:3.1` the 3.1 Roundup, which works on integers so that floating-point error cannot add
0.1."""
from __future__ import annotations

import math

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},  # L and H change when the scope changes, below
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_MAX_VECTOR = 200


def roundup_30(value: float) -> float:
    """CVSS v3.0 Roundup: the smallest number, specified to one decimal place, that is equal to or higher than `value`."""
    return math.ceil(value * 10) / 10


def roundup_31(value: float) -> float:
    """CVSS v3.1 Roundup (specification appendix A): the same on integers, so that `4.000000001`-style float error rounds
    down to 4.0 instead of up to 4.1."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def parse_vector(vector: str) -> tuple[str, dict[str, str]] | None:
    """`(version, base metrics)` of a CVSS v3.0 or v3.1 vector, or None when it is malformed."""
    if not isinstance(vector, str) or len(vector) > _MAX_VECTOR:
        return None
    head, _, rest = vector.partition("/")
    if head not in ("CVSS:3.0", "CVSS:3.1") or not rest:
        return None
    metrics: dict[str, str] = {}
    for part in rest.split("/"):
        name, colon, value = part.partition(":")
        if not colon or not name or not value:
            return None
        if name in _WEIGHTS:
            if name in metrics or value not in _WEIGHTS[name]:
                return None
            metrics[name] = value
    if set(metrics) != set(_WEIGHTS):
        return None
    return head[5:], metrics


def cvss3_base_score(vector: str) -> float | None:
    """The base score (0.0 to 10.0) of a CVSS v3.0 or v3.1 vector, or None when the vector is malformed."""
    parsed = parse_vector(vector)
    if parsed is None:
        return None
    version, m = parsed
    changed = m["S"] == "C"
    privileges = (_PR_CHANGED if changed else _WEIGHTS["PR"])[m["PR"]]
    iss = 1 - (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * privileges * _WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    roundup = roundup_31 if version == "3.1" else roundup_30
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(total, 10.0))


def band(score: float) -> str:
    """The qualitative rating of a base score as the scanner's severity: 9.0 to 10.0 critical, 7.0 to 8.9 high, 4.0 to 6.9
    medium, 0.1 to 3.9 low, and 0.0 low (the scanner has no "none")."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


__all__ = ["band", "cvss3_base_score", "parse_vector", "roundup_30", "roundup_31"]
