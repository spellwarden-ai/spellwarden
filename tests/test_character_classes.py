"""Two character classes and exactly what they match, written out. One goes into fingerprints, the other decides whether a file
is text: a rewrite of either must not change a character."""
from __future__ import annotations

import re

import pytest

from spellwarden_scan import normalise, package

SHOWS_NOTHING = [
    (0xAD, 0xAD), (0x34F, 0x34F), (0x600, 0x605), (0x61C, 0x61C), (0x6DD, 0x6DD), (0x70F, 0x70F), (0x890, 0x891), (0x8E2, 0x8E2),
    (0x115F, 0x115F), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD), (0x110CD, 0x110CD), (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
]
NOT_TEXT = [(0x00, 0x08), (0x0E, 0x1F), (0x7F, 0x9F), (0xE000, 0xF8FF), (0xFDD0, 0xFDEF), (0xFFFE, 0xFFFF)]
CLASSES = [(normalise.SHOWS_NOTHING, SHOWS_NOTHING), (package._NOT_TEXT, NOT_TEXT)]


def _ranges(expression: re.Pattern[str]) -> list[tuple[int, int]]:
    found: list[tuple[int, int]] = []
    for code in range(0x110000):
        if expression.fullmatch(chr(code)):
            if found and found[-1][1] == code - 1:
                found[-1] = (found[-1][0], code)
            else:
                found.append((code, code))
    return found


@pytest.mark.parametrize(("expression", "ranges"), CLASSES, ids=["shows_nothing", "not_text"])
def test_a_class_matches_these_characters_and_no_other(expression, ranges):
    assert _ranges(expression) == ranges


@pytest.mark.parametrize(("expression", "ranges"), CLASSES, ids=["shows_nothing", "not_text"])
def test_a_class_matches_one_character_at_a_time(expression, ranges):
    every = "".join(chr(code) for first, last in ranges for code in range(first, last + 1))
    assert expression.findall(f"a{every}b") == list(every) and expression.sub("", f"a{every}b") == "ab"


@pytest.mark.parametrize(("expression", "ranges"), CLASSES, ids=["shows_nothing", "not_text"])
def test_a_class_is_written_in_escapes_a_reader_can_see(expression, ranges):  # noqa: ARG001
    assert expression.pattern.isascii() and expression.pattern.isprintable()
