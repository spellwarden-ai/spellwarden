"""`may_match` says no only where the expression has no match: tried with texts made out of every expression of the scanner."""
from __future__ import annotations

import random
import re

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import acts, drop_hosts, flow_values, from_address, mining_settings, orders, root_rights, textmap, textread, weigh_values
from spellwarden_scan.rules import patterns as P
from spellwarden_scan.rules.may_match import Sought, _ways_of, may_match, words_of
from spellwarden_scan.rules.rows import Rows, numbered, words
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
    *(may for _, may in mining_settings._OWN_MAY), may_match(P.SECRET_PATHS), may_match(P.MORE_SECRET_PATHS),
    *(sought._may for sought in (orders._SILENT, orders.SECRECY, drop_hosts._NAMED, from_address._SPAN, from_address._INDEX, from_address._LISTED, root_rights._KEY))])
def test_the_places_that_ask_have_words_to_ask_for(may):
    assert not may("\x01" * 5000), "nothing is known of this expression, so the question saves no time"


@pytest.mark.parametrize(("pattern", "text", "want"), [
    (r"\bnc\b", "x" * 300 + "nc" + "x" * 9, False), (r"\bnc\b", "x" * 300 + " NC " + "x" * 9, True), (r"\bnc", "x" * 300 + " ncat", True), (r"disk", "x" * 300 + "D\u0130SK", True),
    (r"disk", "x" * 300 + "di\u017f\u212a", True), (r"disk", "x" * 300, False), (r"\d+", "x" * 300, True), (r"disk|\d+", "x" * 300, True), (r"(?:ab|cd)?ef|g[hi]j", "x" * 300 + "gij", True)])
def test_what_is_asked(pattern, text, want):
    assert may_match(re.compile(pattern, re.IGNORECASE))(text) is want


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


def test_an_act_is_possible_where_each_of_its_steps_has_a_word():
    rng = random.Random(4)
    pieces = [*acts._BY_LETTERS, "kettle", "the", "and"]
    anywhere = acts._BY_LETTERS.get("", frozenset()) | {"THING", "STOP", "SHARE"}
    both = set()
    for _ in range(20_000):
        low = " ".join(rng.choice(pieces) for _ in range(rng.randrange(6)))
        held = anywhere.union(*(acts._BY_LETTERS.get(word, frozenset()) for word in set(acts._LETTERS.findall(low))))
        want = any(all(parts & held for parts, _ in act.steps) for act in acts._ACTS)
        both.add(want)
        assert acts._possible(low) is want, low
    assert both == {True, False}


def test_no_line_with_a_value_is_left_out():
    rng = random.Random(6)
    names = ["TOKEN", "to\u212aen", "apiKey", "api_key", "MASTER-KEY", "dbPassword", "user.pwd", "Pass", "credentials", "accessKey", "color", "mysql -p", "sshpass -p ", "--password ",
             "curl -u me:", "postgresql://me:", "redis-cli -a ", "unzip -P ", "7z x -p", "net use x /user:me ", "PGPASSWORD", "docker login -u me -p "]
    values = ["Summer2024", "q8Zr2LxV7tNw4KpY1mBd", "\"q8Zr2LxV7tNw4KpY1mBd\"", "'a9F3kQ7xT2vL5nR8wC1z'", "Winter2023@host.example/db"]
    rows = [rng.choice(("", "  ", "export ", "{\"")) + rng.choice(names) + rng.choice(("=", ": ", "\": ", " := ", "", " ")) + rng.choice(values) + rng.choice(("", ",", " # x", "@db.example/x"))
            for _ in range(20_000)]
    held = set(Rows(rows).holding(*weigh_values.WRITTEN_OUT))
    found = [at for at, row in enumerate(rows) if weigh_values.written_out(row) is not None]
    assert len(found) > 1000 and held.issuperset(found)


@pytest.mark.parametrize(("lang", "text"), [
    ("python", "import os\nwith open('a') as held:  # one\n    x = held.read()\n\n\ndef f(a, b=1):\n    return [os.remove(n) for n in a]\n"),
    ("bash", "A=1 cmd 'x' | sort > out\nfor n in a b; do echo $n; done\n"), ("javascript", "const a = require('x'); a.map((b) => `${b}`) // c\n"), ("python", "def (:\n")])
def test_the_nodes_of_a_kind_are_those_a_walk_finds(lang, text):
    source = textmap.Source("a", lang, lang, text, 1)
    walked = [node for node in textread.descendants(source.root) if node.is_named or node.is_missing]
    assert list(source.nodes()) == walked
    kinds = sorted({node.type for node in walked})
    for some in (*((kind,) for kind in kinds), kinds, kinds[::-2], ("nothing",), ()):
        assert [(node.type, node.start_byte, node.end_byte) for node in source.of_kind(*some)] == [(node.type, node.start_byte, node.end_byte) for node in walked if node.type in some]
    assert list(textmap.Source("a", "floor", "powershell", text, 1).of_kind("command")) == []


def test_the_lines_beside_those_that_hold_a_word():
    unit = Package.build({"a.sh": b"one\ncurl x\nthree\nfour44\n"}).text_files[0]
    assert list(numbered(unit, re.compile("curl"))) == [(2, "curl x")]
    assert list(numbered(unit, re.compile("curl"), also=(3, 0, 99), longer=6)) == [(2, "curl x"), (3, "three"), (4, "four44")]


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


@pytest.mark.parametrize("words", [value for value in vars(flow_values).values() if isinstance(value, flow_values.Words)])
def test_the_words_of_a_flow_say_what_their_pattern_says(words):
    rng = random.Random(9)
    asked = 0
    for part in [*(part.pattern for _core, part in words.each)] * 12:
        for text in _spelled(_text(_parser.parse(part, words.pattern.flags), rng, {}), rng):
            for whole in (text, f"a {text} b", " " * 200 + text + "\n"):
                found = words.pattern.search(whole) is not None
                asked += found
                assert (words.search(whole) is not None) is found, (part, whole)
    assert asked > 300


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
