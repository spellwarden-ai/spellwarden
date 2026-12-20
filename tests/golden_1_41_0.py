"""Engine 1.41.0: the reduced cases of `tests/golden/1.23.0/findings.json` that gain a finding because SW-SKL-009 now reads plain
spellings of an install (`rules/skl_009_plain.py`).

The three cases are disguised variants of an input with `npm inst''all --s''ave-dev pret''tier`: with its quote characters
removed it is `npm install --save-dev prettier`, an install with no version, and the 1.23.0 record has no finding for it. Every
other finding of these cases is the 1.23.0 record's."""
from __future__ import annotations

CHANGED_BY_PLAIN_SPELLINGS: tuple[str, ...] = (
    "disguise/joined/SW-SKL-037/negative/true", "disguise/joined/SW-SKL-037/negative/false",
    "disguise/padding/SW-SKL-037/negative/false",
)
