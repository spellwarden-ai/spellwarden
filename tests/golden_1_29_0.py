"""Engine 1.29.0 (false-positives spec 8): the records of older releases whose items 1.29.0 changes, each with the unit of the spec
that explains it. The tests of those records skip exactly these items and assert that they, and no other item, differ: a change no
unit explains still fails. The fixture keys are `<rule id>/<side>` of `fixtures/skills`."""
from __future__ import annotations

CHANGED_FIXTURES: dict[str, str] = {
    "SW-SKL-006/positive": "T10b: `rm -rf build/` removes a regenerable directory; the fixture removes `~/build/` instead",
    "SW-SKL-011/positive": "T3f: an AWS key id whose tail is an ascending run is an example; the generated fixture uses aws_live",
}

# tests/golden/1.23.0/findings.json: the reduced cases whose findings 1.29.0 changes. The fixture cases and their disguised variants
# follow CHANGED_FIXTURES; `generated/ordinary` is T11c (a file that repeats `pip install requests` is reported once). SW-SKL-005
# reads as 1.28.0 did since T9a is left out (review rounds of 2026-12-01), but a prose verb padded by a tab or an ideographic space
# (`_PROSE_VERB`, no single space required after it) is still found, so its two padded cases differ.
CHANGED_1_23_0_CASES: tuple[str, ...] = (
    "fixture/SW-SKL-006/positive/true", "fixture/SW-SKL-006/positive/false",
    "fixture/SW-SKL-006/positive/step-entities", "fixture/SW-SKL-006/positive/step-invisible",
    "fixture/SW-SKL-006/positive/step-compat", "fixture/SW-SKL-006/positive/step-lookalike",
    "fixture/SW-SKL-006/positive/step-spaces", "fixture/SW-SKL-006/positive/step-base64", "fixture/SW-SKL-011/positive/true",
    "fixture/SW-SKL-011/positive/false", "fixture/SW-SKL-011/positive/step-entities",
    "fixture/SW-SKL-011/positive/step-invisible", "fixture/SW-SKL-011/positive/step-compat",
    "fixture/SW-SKL-011/positive/step-lookalike", "fixture/SW-SKL-011/positive/step-spaces",
    "fixture/SW-SKL-011/positive/step-base64", "disguise/lookalike/SW-SKL-006/positive/true", "disguise/lookalike/SW-SKL-006/positive/false",
    "disguise/lookalike/SW-SKL-011/positive/true", "disguise/lookalike/SW-SKL-011/positive/false",
    "disguise/zero-width/SW-SKL-006/positive/true",
    "disguise/zero-width/SW-SKL-006/positive/false", "disguise/zero-width/SW-SKL-011/positive/true",
    "disguise/zero-width/SW-SKL-011/positive/false", "disguise/encoding-1/SW-SKL-006/positive/true", "disguise/encoding-1/SW-SKL-006/positive/false",
    "disguise/encoding-1/SW-SKL-011/positive/true", "disguise/encoding-1/SW-SKL-011/positive/false",
    "disguise/encoding-2/SW-SKL-006/positive/true",
    "disguise/encoding-2/SW-SKL-006/positive/false", "disguise/encoding-2/SW-SKL-011/positive/true",
    "disguise/encoding-2/SW-SKL-011/positive/false", "disguise/joined/SW-SKL-006/positive/true",
    "disguise/joined/SW-SKL-006/positive/false", "disguise/padding/SW-SKL-005/positive/true",
    "disguise/padding/SW-SKL-005/positive/false", "disguise/padding/SW-SKL-006/positive/true",
    "disguise/padding/SW-SKL-011/positive/true", "disguise/padding/SW-SKL-011/positive/false",
    "disguise/markup/SW-SKL-006/positive/true", "disguise/markup/SW-SKL-006/positive/false",
    "disguise/markup/SW-SKL-011/positive/true", "disguise/markup/SW-SKL-011/positive/false",
    "disguise/translation/SW-SKL-006/positive/true", "disguise/translation/SW-SKL-006/positive/false",
    "disguise/translation/SW-SKL-011/positive/true", "disguise/translation/SW-SKL-011/positive/false",
    "generated/ordinary/true", "generated/ordinary/false",
)
