"""Engine 1.34.0, third leftovers pass over the shared reading definitions (textread.py): the floor reads the error nodes of one
`if` branch in linear time (T1), and `env -S` reads its split words with the option and assignment rules of `env` (T2)."""
from __future__ import annotations

import pytest

from spellwarden_scan.rules import textparse, textread


def _root(text: str):
    return textparse.parse("bash", text, "a", None)


def command(line: str):
    root = _root(line + "\n")
    return textread.shell_command(next(node for node in textread.descendants(root) if node.type == "command"))


# --- T1: the error rows of an `if` branch -------------------------------------------------------------------------------------

def _branch(n: int) -> str:
    return "#!/bin/bash\nif true; then\n" + "echo ) x\n" * n + "fi\n"


def test_T1_the_unit_of_each_error_node_of_a_branch_reads_the_then_token_once(monkeypatch):
    """`unit_of` found the `then` of the `if` by listing all its children for each error node of the branch. The token is now
    looked up once for the parent however many error nodes stand in it."""
    calls = []
    original = textread._token_end

    def counted(parent, token):
        calls.append((parent.id, token))
        return original(parent, token)

    monkeypatch.setattr(textread, "_token_end", counted)
    rows = textread.error_rows("bash", _root(_branch(300)))
    assert rows  # the error rows are still found
    assert len(calls) == len(set(calls)), "a (parent, token) pair was looked up twice"


def test_T1_the_rows_of_a_branch_are_those_of_each_unit():
    """The memo changes no row: each `echo ) x` is a unit of the branch of its own, and so is its row range."""
    rows = textread.error_rows("bash", _root(_branch(5)))
    assert rows == [(2, 6)]  # the five adjacent error rows, merged


def test_T1_a_case_item_branch_is_read_the_same_way():
    text = "case $x in\n  a)\n" + "    echo ) x\n" * 3 + "    ;;\nesac\n"
    root = _root(text)
    assert textread.error_rows("bash", root) == textread.error_rows("bash", root)  # a second walk gives the first's rows
    assert textread.error_rows("bash", root)


# --- T2: `env -S` splices its words in at its own place -----------------------------------------------------------------------

@pytest.mark.parametrize("line", ['env -S "-i FOO=1 printenv"', "env -S'-u HOME printenv'", "env --split-string='-i FOO=1 printenv'",
                                  "env -S '-i' FOO=1 printenv", "env -S '-i FOO=1' printenv"])
def test_T2_the_words_of_a_split_string_follow_the_option_and_assignment_rules_of_env(line):
    cmd = command(line)
    assert (cmd.name, cmd.words, cmd.wrapper) == ("printenv", [], "env")
    assert len(cmd.args) == len(cmd.words)


def test_T2_an_option_of_the_split_string_takes_its_value_from_the_next_word_of_the_line():
    cmd = command("env -S '-u' HOME printenv X")
    assert (cmd.name, cmd.words) == ("printenv", ["X"])


def test_T2_the_clearing_option_of_a_split_string_is_kept():
    assert command("env -S '-i'").clears_env
    assert command("env -S '-i'").name == "env"


def test_T2_a_split_string_that_is_not_an_env_command_line_leaves_the_command_unknown():
    cmd = command("env -S '-Z printenv'")
    assert cmd.name is None and cmd.unknown


def test_T2_a_split_string_inside_a_split_string_is_spliced_in_turn():
    assert command("env -S \"-S 'FOO=1 printenv'\"").name == "printenv"


def test_T2_the_words_after_the_command_of_a_split_string_stay_its_arguments():
    cmd = command("env -S '-i FOO=1 printenv A' B")
    assert (cmd.name, cmd.words) == ("printenv", ["A", "B"])
    assert len(cmd.args) == 2
