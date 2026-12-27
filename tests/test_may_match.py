"""`may_match` says no only where the expression has no match: tried with texts made out of every expression of the scanner."""
from __future__ import annotations

import random
import re

import pytest

from spellwarden_scan.rules import acts, attack_text, drop_hosts, from_address, mining_settings, orders, root_rights, turned_text
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought, _ways_of, may_match, words_of
from spellwarden_scan.rules.rows import Rows, words
from test_expressions_do_not_explode import _expressions, _parser, _text

FAR = " \n" + "x y " * 80 + "\n"  # a text long enough to be asked


def test_no_match_is_lost():
    rng = random.Random(7)
    asked = 0
    for source, flags in _expressions():
        pattern = re.compile(source, flags)
        if not words_of(pattern):
            continue
        may, steps = may_match(pattern), _parser.parse(pattern.pattern, pattern.flags)
        for _ in range(25):
            made = _text(steps, rng, {})
            for text in (made, made.upper() if pattern.flags & re.IGNORECASE else made):
                whole = FAR + text + FAR
                if pattern.search(whole) is not None:
                    asked += 1
                    assert may(whole), (pattern.pattern[:200], text)
    assert asked > 10_000


@pytest.mark.parametrize("may", [
    orders._MAY_BE_SILENT, *turned_text._MAY.values(), drop_hosts._MAY_NAME_ONE, *from_address._MAY.values(), *(may for _, may in mining_settings._OWN_MAY),
    root_rights._MAY_HOLD_A_KEY, may_match(P.SECRET_PATHS), may_match(P.MORE_SECRET_PATHS)])
def test_the_places_that_ask_have_words_to_ask_for(may):
    assert not may("\x01" * 5000), "nothing is known of this expression, so the question saves no time"


@pytest.mark.parametrize(("pattern", "text", "want"), [
    (r"\bnc\b", "x" * 300 + "nc" + "x" * 9, False), (r"\bnc\b", "x" * 300 + " NC " + "x" * 9, True), (r"\bnc", "x" * 300 + " ncat", True), (r"disk", "x" * 300 + "D\u0130SK", True),
    (r"disk", "x" * 300 + "di\u017f\u212a", True), (r"disk", "x" * 300, False), (r"\d+", "x" * 300, True), (r"disk|\d+", "x" * 300, True), (r"(?:ab|cd)?ef|g[hi]j", "x" * 300 + "gij", True)])
def test_what_is_asked(pattern, text, want):
    assert may_match(re.compile(pattern, re.IGNORECASE))(text) is want


def test_the_rest_has_to_be_a_part_of_the_expression():
    pattern = re.compile(r"disk|\d\d", re.IGNORECASE)
    assert words_of(pattern, re.compile(r"\d\d", re.IGNORECASE)) == ("disk",)
    assert words_of(pattern, re.compile(r"\d", re.IGNORECASE)) == () == words_of(pattern, re.compile(r"\d\d"))
    assert may_match(pattern, re.compile(r"\d\d", re.IGNORECASE))("x" * 300 + "12")


def test_no_act_is_lost():
    rng = random.Random(3)
    words = sorted(acts._WORDS)
    found = 0
    for act in acts._ACTS:
        for _ in range(40):
            text = " ".join(rng.choice([word for word in words if step & acts._parts_of(word)] or ["Kettle"]) for step, _gap in act.steps)
            cut = acts._words(text, 0, len(text))
            held = frozenset().union(*(word.parts for word in cut))
            if any(all(parts & held for parts, _ in each.steps) for each in acts._ACTS):
                found += 1
                assert acts._possible(text.lower()), text
    assert found > 1000


ODD = {"i": "\u0130", "I": "\u0131", "s": "\u017f", "k": "\u212a"}  # letters outside ASCII that are these where the case does not count


def _spelled(made: str, rng: random.Random) -> list[str]:
    """A text in capitals, in mixed letters, with letters that count as others, with a sign that shows nothing in a word, and joined to the word before it."""
    at = rng.randrange(len(made) + 1)
    return [made, made.upper(), made.swapcase(), "".join(ODD.get(char, char) if rng.random() < 0.5 else char for char in made), made[:at] + "\u200b" + made[at:], "x" + made, made + "x"]


def test_a_list_read_way_by_way_matches_as_the_whole():
    rng = random.Random(11)
    asked = lists = 0
    for source, flags in _expressions():
        pattern = re.compile(source, flags)
        sought = Sought(pattern)
        lists += len(_ways_of(pattern)) > 1
        steps = _parser.parse(pattern.pattern, pattern.flags)
        for _ in range(6):
            for text in _spelled(_text(steps, rng, {}), rng):
                whole = rng.choice(("", "a b\n", "\u4f60 ")) + text + rng.choice(("", " ", "\n", " " + text))
                found = [match.span() for match in pattern.finditer(whole)]
                asked += bool(found)
                assert sought.matches(whole) is bool(found), (source[:200], whole)
                assert [match.span() for match in sought.finditer(whole)] == found, (source[:200], whole)
    assert asked > 10_000 and lists > 200


def test_no_row_with_a_match_is_left_out():
    rng = random.Random(5)
    asked = 0
    for source, flags in _expressions():
        pattern = re.compile(source, flags)
        steps = _parser.parse(pattern.pattern, pattern.flags)
        rows = [row for _ in range(5) for row in (*_spelled(_text(steps, rng, {}), rng), "", "def x(y): return z")]
        held = set(Rows(rows).holding(pattern))
        for at, row in enumerate(rows):
            if pattern.search(row) is not None:
                asked += 1
                assert at in held, (source[:200], row)
    assert asked > 10_000


@pytest.mark.parametrize("matcher", [
    P.Then("curl", r"\bnc\b"), P.Within("allow", r"\*", "}"), P.Piped("curl|wget", "sh"), P.Flagged(r"\bcodex\b", "--yolo"), P.AnyOf(re.compile("disk"), P.Then("fork", "bomb")),
    P.AnyOf(re.compile("disk"), re.compile(r"\d"))])
def test_the_rows_of_a_matcher(matcher):
    rng = random.Random(2)
    pieces = ["curl", "CURL", " nc ", "allow", "*", "}", "|", "sh", "wget", "codex", " --yolo", "disk", "di\u017fk", "fork", "bomb", "7", " ", "x", ";"]
    rows = ["".join(rng.choice(pieces) for _ in range(rng.randrange(7))) for _ in range(4000)]
    held = set(Rows(rows).holding(matcher))
    assert all(at in held for at, row in enumerate(rows) if matcher.search(row))
    assert bool(words(matcher)) is (len(held) < len(rows))


def test_rows_of_nothing():
    assert list(Rows([]).holding(re.compile("disk"))) == [] == list(Rows(["", ""]).holding(re.compile("disk")))
    assert list(Rows(["", ""]).holding(re.compile(r"\d"))) == [0, 1]
