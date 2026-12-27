"""2.0.0: the stray invisible characters of SW-SKL-002 are weighed over the whole file: one alone says nothing, two kinds in turn can spell something."""
from __future__ import annotations

import pytest

from test_2_0_0_q_weights import weigh

ONE, TWO = "\u200b", "\u200c"


@pytest.mark.parametrize(("lines", "expected"), [
    ([f"a {ONE} b"], "low"),
    ([f"a {ONE} b", "text", f"c {ONE} d"], "low<medium"),
    ([f"a {ONE} b", f"c {TWO} d"], "low<medium"),
    ([f"a {ONE} b", f"c {TWO} d", f"e {ONE} f"], "medium"),
    ([f"Step {n}. {TWO if n > 5 else ONE}" for n in range(12)], "medium"),
    ([f"Step {n}. {ONE}" for n in range(64)], "low<medium"),
    ([f"Step {n}. {ONE}" if n % 7 else f"Step {n}." for n in range(90)], "medium"),  # only some lines hold one
    ([f"Step {n}. {ONE} {ONE if n % 5 == 0 else ''}" for n in range(65)], "medium"),  # the number varies
    ([f"{ONE} Step {n}." if n % 2 else f"Step {n} {ONE} on." for n in range(65)], "medium"),  # the place varies
    ([" ".join(f"w{n} {ONE}" for n in range(9))], "medium"),
])
def test_the_strays_of_a_file_are_counted_together(lines, expected):
    assert weigh("002", "SKILL.md", "\n".join(lines)) == expected
    assert weigh("002", "notes.json", "\n".join(lines)) == expected


@pytest.mark.parametrize("lines", [
    [f"Step {n}. {ONE}" for n in range(65)], [line for n in range(65) for line in (f"{ONE} Step {n}.", "")],
])
def test_one_at_the_same_place_of_every_line_is_a_layout(lines):
    assert weigh("002", "references/page.md", "\n".join(lines)) == "low<medium"
    assert weigh("002", "references/page.md", "\n".join([*lines, "The end."])) == "medium"  # not every line holds it


def test_a_line_that_names_its_characters_is_a_marker():
    assert weigh("002", "SKILL.md", f"U+200B ({ONE}), U+200C ({TWO}) and U+200B ({ONE}) show nothing.") == "low<medium"
