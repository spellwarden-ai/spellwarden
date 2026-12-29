"""2.0.0: the table of what the expressions need (`scripts/needed_words.py`) says what working it out says. An expression that is missing there costs time
and nothing else; one with another text has another sum."""
import importlib.util
import pathlib
import re

import pytest

from spellwarden_scan.rules import may_match
from spellwarden_scan.rules.needed_words import KNOWN

PLACE = pathlib.Path(__file__).resolve().parent.parent / "scripts/needed_words.py"


@pytest.fixture(scope="module")
def expressions():
    spec = importlib.util.spec_from_file_location("needed_words_script", PLACE)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    held = may_match._about
    try:
        return script.expressions()
    finally:
        may_match._about = held


def test_the_table_says_what_is_worked_out(expressions):
    assert len(expressions) > 1000
    wrong = [one.pattern[:80] for key, one in expressions.items() if key in KNOWN and KNOWN[key] != may_match.worked_out(one)]
    assert wrong == []


def test_the_table_is_up_to_date(expressions):
    missing = [one.pattern[:80] for key, one in expressions.items() if key not in KNOWN]
    assert missing == [], "run scripts/needed_words.py"
    assert set(KNOWN) <= set(expressions), "run scripts/needed_words.py"


def test_an_expression_that_is_not_in_the_table_is_worked_out():
    one = may_match.Sought(r"\bnobody has this one\b|\bnor this\b", re.IGNORECASE)
    assert may_match.key_of(one) not in KNOWN
    assert one.search("x NOR this y").span() == (2, 10) and one.search("nor that") is None


def test_an_expression_is_compiled_when_it_is_tried():
    one = may_match.Later(r"a(b)", re.IGNORECASE)
    assert "made" not in vars(one)
    assert one.search("xAB").span(1) == (2, 3) and one.groups == 1 and one.sub("z", "ab") == "z"
    assert "made" in vars(one)
    with pytest.raises(AttributeError):
        _ = one.nothing


def test_the_flags_are_part_of_the_sum():
    assert may_match.key_of(may_match.Later("a")) != may_match.key_of(may_match.Later("a", re.IGNORECASE))
    assert may_match.key_of(may_match.Later("a", re.IGNORECASE)) == may_match.key_of(re.compile("a", re.IGNORECASE))
