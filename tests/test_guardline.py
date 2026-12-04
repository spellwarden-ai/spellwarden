"""Engine 1.31.0 spec 4.3 and claim S4: the one grammar of `spellwarden guard`, read by the guard, by `lock --approve`, by the
configuration rules and by the registry gate's identity; a guard behind another program is told apart (D34)."""
from __future__ import annotations

import pytest

from spellwarden_scan.guardline import GuardArgs, GuardUsage, guard_line, guard_words, hidden_guard, parse_guard_args


@pytest.mark.parametrize("words, expected", [
    (["--item", ".mcp.json#a", "--", "npx", "-y", "pkg"], GuardArgs(".mcp.json#a", None, ("npx", "-y", "pkg"), 3)),
    (["--item=.mcp.json#a", "--lock=/x/lock.json", "--", "cmd"], GuardArgs(".mcp.json#a", "/x/lock.json", ("cmd",), 3)),
    (["--lock", "l=1", "--item", "i", "--", "cmd", "--item", "x", "--"], GuardArgs("i", "l=1", ("cmd", "--item", "x", "--"), 5)),
])
def test_accepted_words(words, expected):
    assert parse_guard_args(words) == expected


@pytest.mark.parametrize("words, message", [
    ([], "-- and the command to start are required"),
    (["--item", "i"], "-- and the command to start are required"),
    (["--item", "i", "--"], "a command to start is required after --"),
    (["--", "cmd"], "--item ITEM is required"),
    (["--item"], "--item needs a value"),
    (["--item=", "--", "c"], "--item needs a value"),
    (["--item", "--", "c"], "--item needs a value"),
    (["--item", "a", "--item", "b", "--", "c"], "--item is given twice"),
    (["--lock", "a", "--lock=b", "--item", "i", "--", "c"], "--lock is given twice"),
    (["--verbose", "--", "c"], "unknown argument: --verbose"),
    (["--item", "i", "npx", "--", "c"], "unknown argument: npx"),
])
def test_refused_words_name_the_problem(words, message):
    assert parse_guard_args(words) == GuardUsage(message)


def test_help_is_its_own_answer():
    assert parse_guard_args(["--help"]) == GuardUsage("", help=True)
    assert parse_guard_args(["--item", "i", "--help"]) == GuardUsage("", help=True)
    assert parse_guard_args(["--item", "i", "--", "server", "--help"]).command == ("server", "--help")


@pytest.mark.parametrize("command", ["spellwarden", "/usr/local/bin/spellwarden", "C:\\Tools\\Spellwarden.EXE", "SPELLWARDEN"])
def test_a_guard_line_in_any_spelling_of_the_program(command):
    found = guard_line(command, ["guard", "--item", "i", "--", "npx", "-y", "pkg"])
    assert found == GuardArgs("i", None, ("npx", "-y", "pkg"), 5)
    assert guard_words([command, "guard", "--item", "i", "--", "npx"]).offset == 5


@pytest.mark.parametrize("command, args", [
    ("spellwarden", ["scan"]), ("spellwarden", ["guard", "--", "npx"]), ("npx", ["spellwarden", "guard", "--item", "i", "--", "x"]),
    ("spellwarden-guard", ["--item", "i", "--", "x"]), ("spellwarden.cmd", ["guard", "--item", "i", "--", "x"]),
    ("spellwarden", []),
])
def test_no_guard_line(command, args):
    assert guard_line(command, args) is None


@pytest.mark.parametrize("command, args", [
    ("python", ["-m", "spellwarden_cli", "guard", "--item", "i", "--", "npx"]),
    ("uvx", ["spellwarden", "guard", "--item", "i", "--", "npx"]),
    ("pipx", ["run", "spellwarden", "guard", "--item", "i", "--", "npx"]),
    ("sh", ["-c", "spellwarden guard --item i -- npx -y pkg"]),
    ("cmd", ["/c", "C:\\Tools\\spellwarden.exe guard --item i -- npx"]),
    ("spellwarden", ["guard", "--item", "i"]),
])
def test_a_guard_behind_another_program_is_hidden(command, args):
    assert hidden_guard(command, args) is True


@pytest.mark.parametrize("command, args", [
    ("spellwarden", ["guard", "--item", "i", "--", "npx"]),
    ("npx", ["-y", "guard-mcp", "--mode", "guard"]),
    ("node", ["server.js", "guard"]),
    ("sh", ["-c", "npx -y lifeguard"]),
])
def test_no_hidden_guard(command, args):
    assert hidden_guard(command, args) is False
