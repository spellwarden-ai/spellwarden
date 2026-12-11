"""A 3.15 source with 3.15 syntax (`lazy import`) and a folded constant: an older Python cannot parse it, so it gives no
names answer (R-SAME) and never reason B."""
lazy import json

DIVIDER = "*" * 70


def dump(row):
    return DIVIDER + "\n" + json.dumps(row)
