"""2.0.0: the table of what the expressions need (`scripts/needed_words.py`) says what working it out says. An expression that is missing there costs time
and nothing else; one with another text has another sum."""
import pathlib
import re
import subprocess
import sys

import pytest

from spellwarden_scan.rules import may_match
from spellwarden_scan.rules.needed_words import KNOWN

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts/needed_words.py"


def test_the_table_says_what_is_worked_out():
    """In a process of its own: what another test asked for before is not asked for again."""
    done = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, check=False, timeout=300)
    assert done.returncode == 0, done.stdout + done.stderr[-2000:]
    assert len(KNOWN) > 1000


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
