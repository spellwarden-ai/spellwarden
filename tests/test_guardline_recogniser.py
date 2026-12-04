"""Security flag 1 (engine 1.31.0, P6-12): one recogniser of the guard program for every reader. A guard line is the program
`spellwarden` (any path; `.exe`, `.cmd`, `.bat`, `.ps1` or `.com` in any case; the name itself exactly as written) with `guard`
as its first argument and words that parse. Any other launch where a word names spellwarden in any spelling (a path, a Windows
suffix, `spellwarden_cli`, `python -m spellwarden_cli[.__main__]`, a `uvx` or `pipx run` package with a version, a word inside a
shell line split as the scanner splits it) and a later word is `guard` is a hidden guard: `lock --approve` refuses it and the
registry gate gives it no identity, so it is never silently read as an ordinary command and never silently as guarded."""
from __future__ import annotations

import json

import pytest

from spellwarden_scan import parse_mcp_config
from spellwarden_scan.guardline import GuardArgs, guard_line, hidden_guard, is_spellwarden, names_spellwarden
from spellwarden_scan.rules import config

REST = ["--item", "i", "--", "npx", "-y", "pkg"]


@pytest.mark.parametrize("command", ["spellwarden.cmd", "spellwarden.bat", "spellwarden.ps1", "spellwarden.com",
                                     "C:\\Tools\\spellwarden.EXE", "D:/bin/spellwarden.Cmd"])
def test_every_windows_suffix_of_the_program_is_a_guard_line(command):
    assert is_spellwarden(command)
    assert guard_line(command, ["guard", *REST]) == GuardArgs("i", None, ("npx", "-y", "pkg"), 5)
    assert not hidden_guard(command, ["guard", *REST])


@pytest.mark.parametrize("command", ["SPELLWARDEN", "Spellwarden.exe", "/opt/bin/SpellWarden", "spellwarden.sh",
                                     "Spellwarden-evil", "spellwarden-evil.exe", "spellwarden.exe.bat"])
def test_a_lookalike_or_another_spelling_of_the_name_is_never_a_guard_line(command):
    assert guard_line(command, ["guard", *REST]) is None


@pytest.mark.parametrize("command", ["SPELLWARDEN", "Spellwarden.exe", "/opt/bin/SpellWarden"])
def test_another_case_of_the_name_followed_by_guard_is_a_hidden_guard(command):
    assert names_spellwarden(command) and hidden_guard(command, ["guard", *REST])


@pytest.mark.parametrize("command, args", [
    ("python", ["-m", "spellwarden_cli.__main__", "guard", *REST]),
    ("python3", ["-mspellwarden_cli", "guard", *REST]),
    ("py", ["-3", "-m", "SPELLWARDEN_CLI", "guard", *REST]),
    ("spellwarden_cli.exe", ["guard", *REST]),
    ("uvx", ["spellwarden@1.31.0", "guard", *REST]),
    ("uvx", ["spellwarden==1.31.0", "guard", *REST]),
    ("uvx", ["--from", "spellwarden[osv]==1.31.0", "spellwarden", "guard", *REST]),
    ("pipx", ["run", "--spec=spellwarden==1.31.0", "spellwarden", "guard", *REST]),
    ("docker", ["run", "-i", "--rm", "ghcr.io/spellwarden-ai/spellwarden:1.31.0", "guard", *REST]),
    ("npx", ["-y", "@acme/spellwarden@latest", "guard", *REST]),
    ("spellwarden", ["--verbose", "guard", *REST]),
    ("spellwarden", ["guard", "--item", "i"]),
    ("spellwarden guard --item i -- npx -y pkg", []),
    ("/usr/bin/spellwarden guard", ["--item", "i", "--", "npx"]),
    ("sh", ["-c", "spell''warden guard --item i -- npx -y pkg"]),
    ("sh", ["-c", "spellwarden \\\n  guard --item i -- npx -y pkg"]),
    ("sh", ["-c", "\"spellwarden\" 'guard' --item i -- npx"]),
    ("bash", ["-lc", "bash -c 'exec spellwarden guard --item i -- npx'"]),
    ("cmd", ["/c", "spellwarden.cmd^ guard --item i -- npx"]),
    ("cmd", ["/c", "\"C:\\Program Files\\sw\\spellwarden.exe\" guard --item i -- npx"]),
])
def test_a_guard_started_any_other_way_is_a_hidden_guard(command, args):
    assert guard_line(command, args) is None
    assert hidden_guard(command, args) is True


@pytest.mark.parametrize("command, args", [
    ("npx", ["-y", "guard-mcp", "--mode", "guard"]),
    ("npx", ["-y", "spellwarden-helper", "guard"]),
    ("uvx", ["spellwardens", "guard"]),
    ("sh", ["-c", "npx -y lifeguard"]),
    ("node", ["server.js", "--name", "guard"]),
])
def test_a_launch_that_does_not_name_spellwarden_is_no_hidden_guard(command, args):
    assert hidden_guard(command, args) is False


WINDOWS_CHECKOUT = "D:\\a\\spellwarden\\spellwarden"
WINDOWS_PY = WINDOWS_CHECKOUT + "\\.venv\\Scripts\\python.exe"


@pytest.mark.parametrize("command, args", [
    # The 1.31.0 Windows run: the repository is checked out under D:\a\spellwarden\spellwarden and a fixture sits in a
    # directory named guard; each word holds a backslash, so the text rule read `spellwarden` and then `\guard\`.
    (WINDOWS_PY, ["-I", WINDOWS_CHECKOUT + "\\tests\\fixtures\\guard\\misbehaving.py"]),
    (WINDOWS_PY, ["-I", WINDOWS_CHECKOUT + "\\tests\\fixtures\\gateways\\server.py", "--stdio"]),
    ("C:\\Users\\me\\spellwarden-tools\\node.exe", ["C:\\Users\\me\\guard\\server.js"]),
    ("python", ["D:\\spellwarden repo\\guard\\server.py"]),
    ("python", ["/home/me/spellwarden repo/tests/fixtures/guard/server.py"]),
    ("python", ["C:\\spellwarden\\x guard\\server.py"]),
    ("sh", ["-c", "cd '/srv/spellwarden checkout' && python guard/server.py"]),
    ("cmd", ["/c", "\"C:\\Program Files\\spellwarden\\python.exe\" C:\\work\\guard\\server.py"]),
])
def test_a_path_that_holds_spellwarden_or_guard_only_as_a_directory_is_no_hidden_guard(command, args):
    """A directory named spellwarden (a checkout, a tools folder) and a directory named guard are not the guard program and
    not its `guard` argument: only the last path component of a shell word names a program, and `guard` counts as a whole
    shell word."""
    assert guard_line(command, args) is None
    assert hidden_guard(command, args) is False


@pytest.mark.parametrize("command, args", [
    ("cmd", ["/c", WINDOWS_CHECKOUT + "\\spellwarden.exe guard --item i -- npx"]),
    ("cmd", ["/c", "\"C:\\spellwarden\\bin\\spellwarden.cmd\" guard --item i -- npx"]),
    ("sh", ["-c", "/opt/spellwarden/bin/spellwarden guard --item i -- npx"]),
    ("sh", ["-c", "/opt/spellwarden/bin/spellwarden \\guard --item i -- npx"]),
    ("sh", ["-c", "spellwarden\\\nguard --item i -- npx"]),
    ("sh", ["-c", "/srv/spellwarden/x.sh; spellwarden.exe guard --item i -- npx"]),
    (WINDOWS_PY, ["-m", "spellwarden_cli", "guard", "--item", "i", "--", "npx"]),
    # a shell expansion, then an escaped `g`: the shell may read `guard`
    ("sh", ["-c", "spellwarden ${x}\\guard --item i -- npx"]),
    ("sh", ["-c", "spellwarden $x\\guard --item i -- npx"]),
    # cmd.exe ends a program word at `/` (and `,`, `;`, `=`): a `/` after the name is no directory
    ("cmd", ["/c", "spellwarden/guard --item i -- npx"]),
    ("cmd", ["/c", "spellwarden.exe/guard --item i -- npx"]),
    ("cmd", ["/c", "C:\\tools\\spellwarden/guard --item i -- npx"]),
    ("cmd", ["/c", "C:\\tools\\spellwarden\\x,guard --item i -- npx"]),
    ("cmd", ["/c", "C:\\tools\\spellwarden\\ guard --item i -- npx"]),
])
def test_the_guard_program_under_a_spellwarden_directory_is_still_a_hidden_guard(command, args):
    assert guard_line(command, args) is None
    assert hidden_guard(command, args) is True


def _launch_words(command: str, args: list[str]) -> list[list[str]]:
    document = parse_mcp_config(".mcp.json", json.dumps({"mcpServers": {"s": {"command": command, "args": args}}}).encode())
    (entry,) = document.servers
    return [[word for _field, word in line] for _wrapper, line in config._launch_lines(config._words(entry))]


@pytest.mark.parametrize("command, args", [
    ("spellwarden guard --item i -- npx -y pkg", []),
    ("Spellwarden.exe", ["guard", *REST]),
    ("spellwarden", ["--verbose", "guard", *REST]),
])
def test_the_configuration_rules_read_through_exactly_the_launches_the_recogniser_calls_guard_lines(command, args):
    """The configuration rules split a `command` of several words into its words; a guard line is still only an entry whose
    whole `command` is the guard program (as the client starts it), so a shell line naming the guard is judged as written."""
    assert all(line[:1] != ["npx"] for line in _launch_words(command, args))
    assert _launch_words("spellwarden.cmd", ["guard", *REST]) == [["npx", "-y", "pkg"]]
