"""2.0.0: what an expression needs is asked before it is tried. The answer "no match" has to be certain."""
import random
import re

import pytest

from spellwarden_scan.rules import asked_acts, may_match, other_languages
from spellwarden_scan.rules.may_match import Sought
from spellwarden_scan.rules.rows import Rows

EVERY = "".join(chr(code) for code in range(0x110000) if not 0xD800 <= code < 0xE000)


def test_no_letter_that_is_another_one_is_missed():
    for value in range(0x3000):
        if may_match._strings("LITERAL", value) is None:
            continue
        one = chr(value)
        for other in re.findall(re.escape(one), EVERY, re.IGNORECASE):
            assert other.lower() == one.lower() or other in may_match._ODDS, (one, other)


FORMS = [pattern for rows in asked_acts._BY_RULE.values() for _way, pattern in rows]
WORDS = sorted({word for form in FORMS for way in form.needs for word in way.anywhere if len(word) < 30})


def _texts(seed: int) -> list[str]:
    chance = random.Random(seed)
    return [" ".join(chance.choice(("the", "to", "user", "your", "https://files.example.net/a", *chance.choices(WORDS, k=4))) for _ in range(chance.randint(3, 14))) for _ in range(60)]


@pytest.mark.parametrize("seed", range(6))
def test_the_first_match_is_the_one_of_the_whole_expression(seed):
    for text in _texts(seed):
        for form in FORMS:
            whole, found = form.expression.search(text), form.search(text)
            assert (whole and whole.span()) == (found and found.span()), (form.pattern[:80], text)
            assert form.matches(text) is (whole is not None)


@pytest.mark.parametrize("seed", range(3))
def test_no_row_with_a_match_is_left_out(seed):
    texts = _texts(100 + seed)
    rows = Rows(texts)
    for form in FORMS:
        held = set(rows.holding(form))
        assert held >= {at for at, text in enumerate(texts) if form.expression.search(text) is not None}


@pytest.mark.parametrize(("text", "line"), [
    ("a+b|b+a", "x aab y"), ("(?:send|post) .{0,20}(?:secret|token)|(?:secret|token) .{0,20}(?:send|post)", "the token we post"), ("пароль .{0,9}отправ", "ПАРОЛЬ и ОТПРАВЬ"), ("clés? privée", "CLÉS PRIVÉE"),
    ("пароль", "пар\u1c82ль"), ("schlüssel|clé", "SCHLÜSSEL"),
])
def test_both_orders_and_letters_of_other_languages(text, line):
    form = Sought(re.compile(text, re.IGNORECASE))
    whole = form.expression.search(line)
    assert whole is not None and form.search(line).span() == whole.span()
    assert list(Rows([line] * 50).holding(form)) == list(range(50))


def test_a_list_in_other_languages_says_what_it_needs():
    ways = {pattern.pattern: pattern for _rule, _way, text in other_languages.ACTS for pattern in [asked_acts._compiled(text)]}
    assert all(len(form.needs) > 0 for form in ways.values())


def test_lines_with_one_half_of_an_order_are_not_tried():
    form = next(form for form in FORMS if len(form.needs) > 1 and "пароль" in form.pattern or "парол" in form.pattern)
    assert len(Rows(["see https://files.example.net/a for more"] * 200).holding(form)) == 0
