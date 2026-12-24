"""`normal_form("NFD", text)` is `unicodedata.normalize("NFD", text)`, character for character, as the other three forms are."""
from __future__ import annotations

import random
import sys
import unicodedata

import pytest

from spellwarden_scan._unicode import normal_form

BLOCK = 0x1000


@pytest.mark.parametrize("around", ["{}", "a{}\u0316", "\u0301{}\u0316", "\u0f73{}\u0f71"],
                         ids=["alone", "after a letter", "between marks", "between marks that decompose"])
def test_every_code_point(around):
    for first in range(0, sys.maxunicode + 1, BLOCK):
        text = " ".join(around.format(chr(point)) for point in range(first, first + BLOCK))
        assert normal_form("NFD", text) == unicodedata.normalize("NFD", text), f"U+{first:04X} to U+{first + BLOCK - 1:04X}"


def test_mixed_texts():
    pick = random.Random(20261224)
    marks = [char for char in map(chr, range(0x300, 0x1000)) if unicodedata.combining(char)] + ["\u0f73", "\u0f75", "\u0f81"]
    others = list("ae \u00e9\u01d6\u1f82\u0390\u0915\u0958\u0f40\u1100\u1161\u11a8\uac00\u212b\ufb1d\ufc5e\ufdfa\uff21\u3000\U0001d15e")
    for _ in range(3_000):
        share = pick.random()
        text = "".join(pick.choice(marks if pick.random() < share else others) for _ in range(pick.randint(1, 60)))
        assert normal_form("NFD", text) == unicodedata.normalize("NFD", text), ascii(text)
