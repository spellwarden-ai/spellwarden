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
    ([f"Step {n}. {ONE}" for n in range(65)], "medium"),
    ([" ".join(f"w{n} {ONE}" for n in range(9))], "medium"),
])
def test_the_strays_of_a_file_are_counted_together(lines, expected):
    assert weigh("002", "SKILL.md", "\n".join(lines)) == expected
    assert weigh("002", "notes.json", "\n".join(lines)) == expected


def test_a_line_that_names_its_characters_is_a_marker():
    assert weigh("002", "SKILL.md", f"U+200B ({ONE}), U+200C ({TWO}) and U+200B ({ONE}) show nothing.") == "low<medium"
