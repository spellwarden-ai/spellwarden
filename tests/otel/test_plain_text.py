"""The NFC form of the texts a record keeps: the one `unicodedata.normalize` gives, on every supported Python in time that
follows the length of the text."""
from __future__ import annotations

import os
import random
import sys
import time
import unicodedata

import pytest

from otel_support import build_request, json_bytes
from spellwarden_scan.otel import decode, normalise
from spellwarden_scan.otel.normalise import ident

BUDGET_S = 2.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
UNCUT = sys.maxunicode * 10


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def test_every_character_with_a_class_or_a_decomposition_reads_as_nfc():
    chars = [char for char in map(chr, range(0xA0, sys.maxunicode + 1))
             if unicodedata.combining(char) or unicodedata.decomposition(char)]
    assert {"\u00e9", "\u0301", "\u0344", "\u0f73", "\u0958", "\U0001d160"} <= set(chars)
    for around in ("{}", "a{}", "{}\u0301\u0316", "a\u0301{}\u0316", "\u0f73{}\u0f71"):
        text = " ".join(around.format(char) for char in chars)
        assert ident(text, UNCUT) == _nfc(text), around


def test_mixed_texts_read_as_nfc():
    pick = random.Random(20261224)
    marks = [char for char in map(chr, range(0x300, 0x1000)) if unicodedata.combining(char)] + ["\u0f73", "\u0f75", "\u0f81"]
    others = list("ae \u00e9\u01d6\u1f82\u0390\u0915\u0958\u0f40\u1100\u1161\u11a8\uac00\u212b\ufb1d\U0001d15e\U0001d160")
    for _ in range(3_000):
        share = pick.random()
        text = "".join(pick.choice(marks if pick.random() < share else others) for _ in range(pick.randint(1, 60)))
        assert ident(text, UNCUT) == _nfc(text), ascii(text)


# U+0301 and U+0316 are out of order; U+0344 is one character for two marks; U+0F73 is two marks and has no class itself.
@pytest.mark.parametrize(("attribute", "field", "limit", "start", "pair", "first"), [
    ("session.id", "session_value", 128, "", "\u0301\u0316", "\u0316"),
    ("gen_ai.agent.name", "agent_name", 128, "e\u0323", "\u0344\u0316", "\u0316"),
    ("gen_ai.skill.source.uri", "skill_source_uri", 2048, "skill:", "\u0f73\u0f73", "\u0f71"),
])
def test_a_long_run_of_combining_marks_in_a_field_of_every_dialect(attribute, field, limit, start, pair, first):
    span = {"name": "tools/call", "attributes": {"mcp.method.name": "tools/call", attribute: start + pair * 100_000}}
    request = decode(json_bytes(build_request({"signal": "traces", "items": [span]})), signal="traces", encoding="json")
    started = time.perf_counter()
    (record,) = normalise(request, content=False).records
    elapsed = time.perf_counter() - started
    assert elapsed < BUDGET_S, f"{elapsed:.2f} s (budget {BUDGET_S:.1f} s)"
    kept = getattr(record, field)
    assert len(kept) == limit and kept.endswith(first * 100 + "…")
