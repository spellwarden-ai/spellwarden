"""Engine 1.31.0 spec 4.6 and claim S6: the console entry point starts the guard without importing the command's main module,
its run module, the lock command or any network module; every other command behaves as through `spellwarden_cli.main`;
`spellwarden_cli.main.main` hands `guard` to the guard before argparse, and `spellwarden --help` lists it."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from spellwarden_scan import __version__

from spellwarden_cli import entry
from spellwarden_cli import main as command

NOT_LOADED = ("spellwarden_cli.main", "spellwarden_cli.run", "spellwarden_cli.api", "spellwarden_cli.net",
              "spellwarden_cli.lockfile", "socket", "ssl", "http.client", "urllib.request")
PROGRAM = ("import sys\n"
           "from spellwarden_cli import entry\n"
           "code = entry.main(sys.argv[1:])\n"
           f"loaded = sorted(name for name in {NOT_LOADED!r} if name in sys.modules)\n"
           "print('loaded=' + ','.join(loaded), file=sys.stderr)\n"
           "sys.exit(code)\n")


def python(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=120)


def test_the_guard_path_loads_neither_the_command_nor_a_network_module():
    done = python("-c", PROGRAM, "guard", "--help")
    assert done.returncode == 0 and done.stdout.startswith("usage: spellwarden guard --item ITEM")
    assert done.stderr.strip().splitlines()[-1] == "loaded="


def test_another_command_goes_through_main(capsys):
    assert entry.main(["version"]) == 0
    through_entry = capsys.readouterr().out
    assert command.main(["version"]) == 0
    assert capsys.readouterr().out == through_entry and through_entry.startswith(f"spellwarden {__version__} (rules ")


def test_main_hands_guard_to_the_guard_before_argparse(tmp_path, capsys):
    lock = tmp_path / "lock.json"
    lock.write_text("{", encoding="utf-8")
    words = ["guard", "--item", "x", "--lock", str(lock), "--", sys.executable, "-c", "pass"]
    assert command.main(list(words)) == 2
    through_main = capsys.readouterr()
    assert entry.main(list(words)) == 2
    assert capsys.readouterr() == through_main
    assert "unrecognized arguments" not in through_main.err and "cannot be used" in through_main.err


def test_help_lists_guard_and_python_m_takes_the_same_paths():
    shown = python("-m", "spellwarden_cli", "--help")
    assert shown.returncode == 0 and "guard" in shown.stdout
    version = python("-m", "spellwarden_cli", "version")
    assert version.returncode == 0 and version.stdout.startswith(f"spellwarden {__version__} ")
    guard = python("-m", "spellwarden_cli", "guard", "--help")
    assert guard.returncode == 0 and guard.stdout.startswith("usage: spellwarden guard")


def test_the_console_script_is_the_entry_point():
    pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert 'spellwarden = "spellwarden_cli.entry:main"' in pyproject
    script = shutil.which("spellwarden", path=str(Path(sys.executable).parent))
    if script is None:
        pytest.skip("no spellwarden console script beside this interpreter")
    done = subprocess.run([script, "guard", "--help"], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0 and done.stdout.startswith("usage: spellwarden guard")
