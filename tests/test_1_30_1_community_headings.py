"""Engine 1.30.1 (spec 5.5, Part E; claim E1): `scripts/community_corpus.py` reads `### ` heading lines with `startswith` and
`rstrip`, not with the regex `^### (.+?)\\s*$`, which backtracked over a long run of spaces; every result is the old one, a heading
of white space only included, and a heading line with a 65 KB run of spaces is read in well under a second."""
from __future__ import annotations

import os
import re
import time

import pytest
from community_cases import SCRIPTS, load_script

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))  # CI sets 3: its machines are slower

if not SCRIPTS.is_dir():
    pytest.skip("scripts/ is not in an sdist", allow_module_level=True)

corpus = load_script("community_corpus.py", "spellwarden_community_corpus_1_30_1_test")
OLD = re.compile(r"^### (.+?)\s*$")
LINES = ["### Sample", "### Sample  ", "### Sample\t\t", "### Sample   ", "### a b c ", "###    ", "### \t", "### ",
         "###x", "#### Sample", "## Sample", "", "Sample", " ### Sample", "### Sample\x85", "###  two leading", "### 　x　"]


def old(line: str) -> str | None:
    match = OLD.match(line)
    return match.group(1) if match else None


@pytest.mark.parametrize("line", LINES)
def test_e1_the_heading_reader_gives_what_the_regex_gave(line):
    assert corpus._heading(line) == old(line)


def test_e1_form_headings_and_parse_form_body_give_the_old_results():
    body = "\n".join(LINES + ["### Rule id", "SW-SKL-001", "### Sample", "```", "### inside", "```"])
    assert corpus.form_headings(body) == [old(line) for line in body.split("\n") if old(line) is not None]
    parsed = corpus.parse_form_body("### Rule id   \n\nSW-SKL-007\n\n### Sample\t\n\nx\n", ["Rule id", "Sample"])
    assert parsed == {"Rule id": "SW-SKL-007", "Sample": "x"}
    assert corpus.parse_issue_body("### Rule id  \n\nSW-SKL-007\n")["Rule id"] == "SW-SKL-007"


def test_e1_a_long_run_of_spaces_is_read_fast():
    started = time.perf_counter()
    assert corpus.form_headings("### " + " " * 65_000 + "x" + " " * 65_000) == [" " * 65_000 + "x"]
    assert corpus._heading("### " + " " * 65_000) == " "
    assert corpus.parse_form_body("### x" + " " * 65_000 + "\n\nbody\n", ["x"]) == {"x": "body"}
    assert time.perf_counter() - started < 1.0 * SPEED_FACTOR
