"""Engine 2.0.0 made thirteen skill rules weigh what they find (the modules `rules.weigh_*`):
the same lines are reported, some of them at a lower severity. `weights_of_1_49_0` sets the severities back to those of 1.49.0 and
changes nothing else, so the tests that compare a whole report or a list of findings with an older release go on proving
that every finding, its place, its evidence and its fingerprint are that release's. What each finding weighs since 2.0.0 is held by
tests/test_2_0_0_q_weights.py."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

FIXED = {"SW-SKL-009": "medium"}  # the one severity this rule had


def gives(value: object):
    return lambda *_asked: value


@contextmanager
def weights_of_1_49_0() -> Iterator[None]:
    from spellwarden_cli import presets
    from spellwarden_scan.rules import (
        described, far_reaching, growth_skl_037, lone_characters, nearby, piped_run, read_as, skill, skl_009_plain, skl_009_quoted, spoken, weigh_code, weigh_commands, weigh_shell, weigh_text,
        weigh_values,
    )

    plain = skill._finding

    def finding(rule_id, severity, *args, **more):
        return plain(rule_id, FIXED.get(rule_id, severity), *args, **more)

    before = (
        (skill, "_finding", finding), (skl_009_plain, "_finding", finding), (skl_009_quoted, "_finding", finding),
        (weigh_text, "against_instructions", gives(("high", False))), (weigh_text, "beside_a_letter", gives(True)),
        (weigh_text, "turns_guard_off", gives(True)), (weigh_text, "describes_an_option", gives(False)),
        (weigh_text, "config_files", gives(())), (weigh_text, "changes_the_agent", gives(True)), (weigh_text, "hands_the_agent_over", gives(True)),
        (weigh_text, "orders_unasked", gives(False)), (skill, "_script_writes_config", gives(True)),
        (weigh_shell, "destroys", gives("medium")), (weigh_shell, "of_a_name", gives(False)), (weigh_commands, "only_named", gives(False)), (weigh_commands, "made_by", gives(frozenset())), (far_reaching, "reaches_far", gives(True)), (growth_skl_037, "_names_its_source", gives(False)), (nearby, "rows", gives(None)), (lone_characters, "only_named", gives(False)),
        (weigh_shell, "feeds", gives("high")), (weigh_commands, "without_named_pipes", lambda line: line), (weigh_shell, "opens", gives("medium")),
        (weigh_code, "names_no_runner", gives(False)), (skill, "_A_LINE_IS_A_MARK", False), (piped_run, "only_taken_apart", gives(False)),
        (growth_skl_037, "_a_persons", gives(False)),
        *((read_as, name, gives(False)) for name in ("a_makers_line", "a_mild_deletion", "an_entry_of_what_is_refused", "asks_this_machine")),
        (weigh_commands, "fetches", gives("medium")), (weigh_values, "secret", gives(("critical", False))),
        (weigh_values, "private", gives(False)), (spoken, "of", gives(False)),
        (weigh_values, "whole_key", gives(True)), (described, "not_these_words", gives(False)), (described, "rules_first", gives(False)),
        (weigh_text, "once", lambda text: text), (weigh_text, "without_the_named", lambda text, _document: text), (skill, "_put_elsewhere", lambda _package, finding, _of_a_line: finding),
        (skill, "_of_a_secrets_test", gives(False)), (weigh_values, "of_an_example", gives(False)))
    unpinned = next(rule for rule in skill.RULES if rule.id == "SW-SKL-009")
    with pytest.MonkeyPatch.context() as patch:
        for module, name, value in before:
            patch.setattr(module, name, value)
        object.__setattr__(unpinned, "severity_default", "medium")
        presets.changes.cache_clear()
        try:
            yield
        finally:
            object.__setattr__(unpinned, "severity_default", "low")
            presets.changes.cache_clear()


@pytest.fixture(scope="module")
def as_1_49_0_weighed() -> Iterator[None]:
    """For a whole module: `pytestmark = pytest.mark.usefixtures("as_1_49_0_weighed")`."""
    with weights_of_1_49_0():
        yield


@pytest.fixture
def weighed_as_1_49_0() -> Iterator[None]:
    """For one test: `@pytest.mark.usefixtures("weighed_as_1_49_0")`."""
    with weights_of_1_49_0():
        yield
