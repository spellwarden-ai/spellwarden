"""`normal_form` is `unicodedata.normalize`, character for character, on every supported Python in time that follows the length of the
text; so is the copy of it in the guard of the Docker MCP Gateway export, which runs by itself."""
from __future__ import annotations

import json
import os
import random
import re
import sys
import time
import unicodedata
from pathlib import Path

import pytest

from spellwarden_scan._unicode import normal_form
from spellwarden_scan.exports.docker_gateway_guard import TEMPLATE

ROOT = Path(__file__).resolve().parents[1]
BUDGET_S = 2.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
FORMS = ("NFC", "NFKC", "NFKD")


def guard_nfkc(text: str) -> str:
    """The function as the exported guard has it."""
    source = re.search(r"^def nfkc\(text\):\n(?:    .*\n)+", TEMPLATE, re.M)
    assert source is not None
    names: dict = {}
    exec("import itertools\nimport unicodedata\n" + source[0], names)  # noqa: S102 -- our own source
    return names["nfkc"](text)


@pytest.mark.parametrize("form", FORMS)
def test_every_character_with_a_class_or_a_decomposition(form):
    chars = [char for char in map(chr, range(0xA0, sys.maxunicode + 1))
             if unicodedata.combining(char) or unicodedata.decomposition(char)]
    assert {"\u00e9", "\u0301", "\u0344", "\u0f73", "\u0958", "\ufc5e", "\uff21", "\U0001d160"} <= set(chars)
    for around in ("{}", "a{}", "{}\u0301\u0316", "a\u0301{}\u0316", "\u0f73{}\u0f71"):
        text = " ".join(around.format(char) for char in chars)
        assert normal_form(form, text) == unicodedata.normalize(form, text), around
        if form == "NFKC":
            assert guard_nfkc(text) == unicodedata.normalize(form, text), around


@pytest.mark.parametrize("form", FORMS)
def test_mixed_texts(form):
    pick = random.Random(20261224)
    marks = [char for char in map(chr, range(0x300, 0x1000)) if unicodedata.combining(char)] + ["\u0f73", "\u0f75", "\u0f81"]
    others = list("ae \u00e9\u01d6\u1f82\u0390\u0915\u0958\u0f40\u1100\u1161\u11a8\uac00\u212b\ufb1d\ufc5e\ufdfa\uff21\u3000\U0001d15e")
    for _ in range(3_000):
        share = pick.random()
        text = "".join(pick.choice(marks if pick.random() < share else others) for _ in range(pick.randint(1, 60)))
        assert normal_form(form, text) == unicodedata.normalize(form, text), ascii(text)
        if form == "NFKC":
            assert guard_nfkc(text) == unicodedata.normalize(form, text), ascii(text)


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("pair", ["\u0301\u0316", "\u0344\u0316", "\u0f73\u0f73"])
def test_a_long_text_takes_no_longer_than_its_length_says(form, pair):
    text = "a" + pair * 100_000
    started = time.perf_counter()
    shaped = normal_form(form, text)
    if form == "NFKC":
        assert guard_nfkc(text) == shaped
    elapsed = time.perf_counter() - started
    assert elapsed < BUDGET_S, f"{elapsed:.2f} s (budget {BUDGET_S:.1f} s)"
    assert unicodedata.is_normalized(form, shaped)


def test_no_other_module_normalises_a_text_from_outside():
    """`unicodedata.normalize` stays for one character at a time; a whole text goes through `normal_form`."""
    allowed = {"spellwarden_scan/_unicode.py": 3, "spellwarden_scan/normalise.py": 3, "spellwarden_scan/exports/docker_gateway_guard.py": 2}
    found = {}
    for path in sorted((ROOT / "src").rglob("*.py")):
        if count := path.read_text(encoding="utf-8").count("unicodedata.normalize("):
            found[path.relative_to(ROOT / "src").as_posix()] = count
    assert found == allowed, json.dumps(found, indent=2)
