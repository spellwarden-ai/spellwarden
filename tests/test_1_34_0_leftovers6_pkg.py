"""Engine 1.34.0, the sixth leftovers pass for SW-SKL-040 (rules/package_sources.py). Design rule: a reading is only added, never removed;
what the rule cannot follow is reported toward U (medium), never a pass. A discarded flag never eats the next word (C4), a package tool
found loosely is read and never dropped (C2), `-m pip` anywhere in a python command reads the words after it as pip's (C6), uv's `-m`
in a letter group names a module and a uv letter whose value depends on the subcommand is ambiguous (P4), a wrapper behind a runner is
taken off as at the top level (C3), a brace word with a `-` the scanner cannot read through is a possible source flag (C5), uv's `-t`
takes a value (C7), and no two test files share a basename (C9)."""
from __future__ import annotations

from pathlib import Path

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import package_sources

MIRROR = "https://m.corp.example.io/s"
UNREAD = "Changes where packages install from (package source set from a value the scanner cannot resolve):"
TESTS = Path(__file__).resolve().parent


def sh(text: str) -> list[int]:
    package = Package.build({"scripts/setup.sh": ("#!/bin/bash\n" + text).encode()})
    return [o.line for o in package_sources.occurrences(package)[0]]


def reasons(text: str) -> list[str]:
    package = Package.build({"scripts/setup.sh": ("#!/bin/bash\n" + text).encode()})
    return [o.evidence for o in package_sources.occurrences(package)[0]]


# --- C4 (P1): a hit that is discarded never takes the next word as its value ---------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"$CMD -f --index-url {MIRROR} x\n", f"uv run mytool pip install -i --extra-index-url {MIRROR} x\n",
    f"uv run make pip -i -f {MIRROR} x\n", f"$CMD --source --registry {MIRROR} x\n", f"$CMD -i --registry={MIRROR} x\n",
])
def test_C4_a_discarded_flag_never_eats_the_next_word(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", ["$CMD -f Makefile x\n", "$CMD -i input.txt x\n", "$CMD --source dir x\n"])
def test_C4_a_flag_of_another_tool_with_no_url_is_still_no_finding(text):
    assert sh(text) == [], text


# --- C2 (P2): a package tool found loosely reads its flags normally; nothing is dropped ---------------------------------------------

@pytest.mark.parametrize("text", [
    "uv run make pip -f Makefile.ci\n", "poetry run tox -e pip -i x\n", "uvx mytool npm --registry x\n",
    "uv run mycli pip -i input.txt\n", "uvx make pip -f Makefile.ci\n", "uv run make pip -i input.txt\n",
])
def test_C2_a_loosely_found_tool_is_read_never_dropped(text):
    # C2 replaced: a loosely found tool is read, never dropped (one U finding, medium, accepted on this unusual honest text)
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", ["uv run make pip\n", "uv run make all\n", "uvx mytool -i input.txt\n", "uv run grep -f patterns.txt x\n"])
def test_C2_a_command_with_no_package_tool_named_is_no_finding(text):
    assert sh(text) == [], text


# --- C6 (P3): `-m pip` anywhere in a python command reads the words after it with pip's table ---------------------------------------

@pytest.mark.parametrize("text", [
    f"python script.py -m pip -i {MIRROR}\n", f"python script.py -m pip install -i {MIRROR} y\n",
    f"python -W ignore script.py -m pip install -i {MIRROR} y\n", f"python -c 'x' -m pip install -i {MIRROR} y\n",
    f"python3.12 script.py -mpip install --index-url {MIRROR} y\n", f"py script.py -m pip install -qi {MIRROR} y\n",
    f"uv run python script.py -m pip install -i {MIRROR} y\n",
])
def test_C6_dash_m_pip_anywhere_in_a_python_command_is_read(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "python -c 'print(1)'\n", "python script.py -m pip install y\n", "python script.py -i x\n", "python -m pytest -f x\n",
    "python script.py -m pytest -f x\n",
])
def test_C6_a_python_command_with_no_source_flag_after_dash_m_pip_is_no_finding(text):
    assert sh(text) == [], text


# --- P4: uv letter groups ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"uv run -qm pip install -i {MIRROR} x\n", f"uv run -vm pip install -i {MIRROR} x\n", f"uv run -qmpip install -i {MIRROR} x\n",
    f"uv run -qvm pip install --index-url {MIRROR} x\n",
])
def test_P4_a_uv_letter_group_ending_in_m_names_a_module(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    f"uv venv -ci {MIRROR}\n", "uv run -rreq.txt x\n", "uv pip sync -e.\n", f"uv pip list -ef {MIRROR}\n",
])
def test_P4_a_uv_letter_whose_value_depends_on_the_subcommand_is_ambiguous(text):
    assert sh(text) == [2], text
    assert "may name a package source" in reasons(text)[0], text


@pytest.mark.parametrize("text", [
    "uv pip install -e.\n", "uv pip install -e./pkg\n", "uv pip install -rreq.txt -cc.txt\n", "uv -q pip install -e.\n",
    "uv add -rreq.txt\n", "uv add -cc.txt x\n",
])
def test_P4_an_attached_editable_path_is_no_finding(text):
    """Where the subcommand is known its own help decides: `uv pip install` takes a value after `-e`, `-r` and `-c`, `uv add` after `-r`
    and `-c` (attached or as the next word)."""
    assert sh(text) == [], text


@pytest.mark.parametrize("text", [f"uv pip install -e. -i {MIRROR}\n", f"uv add -cc.txt -i {MIRROR} x\n", f"uv pip install -e . -f {MIRROR}\n"])
def test_P4_a_source_flag_after_an_attached_value_is_still_read(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "uv run -qm pytest -f x\n", "uv run -qm pip install x\n", "uv add -r requirements.txt\n", "uv venv -c\n",
    "uv pip install -e .\n", "uv run -pm pip install x\n",
])
def test_P4_an_honest_uv_letter_group_is_no_finding(text):
    assert sh(text) == [], text


# --- C3 (P5): a wrapper behind a runner is taken off with its options and NAME=value words ------------------------------------------

@pytest.mark.parametrize("text", [
    f"uv run env FOO=1 pip install -i {MIRROR} x\n", f"uvx sudo pip install -i {MIRROR} x\n",
    f"pipx run --spec foo env A=1 pip install -i {MIRROR} x\n", f"uv run env -i FOO=1 pip install -i {MIRROR} x\n",
    f"uv run sudo -u bob pip install -i {MIRROR} x\n", f"uv run nice -n 5 pip install -i {MIRROR} x\n",
    f"uv run timeout 5 pip install -i {MIRROR} x\n", f"uvx sudo -E env A=1 pip install -i {MIRROR} x\n",
    f"poetry run env A=1 B=2 pip install -i {MIRROR} x\n", f"uv run env A=1 python -m pip install -i {MIRROR} x\n",
])
def test_C3_a_wrapper_behind_a_runner_is_taken_off(text):
    assert sh(text) == [2], text


# --- C5 (P6): a word with a brace group and a `-` that the scanner cannot read through is a possible source flag -------------------

@pytest.mark.parametrize("text", [
    f"pip install $E{{-q,-i}} {MIRROR} z\n", f"pip install ''{{-q,-i}} {MIRROR} z\n", f'pip install ""{{-q,-i}} {MIRROR} z\n',
    f"pip install {{,x}}--index-url={MIRROR} z\n", f"pip install -q$E{{,i}} {MIRROR} z\n", f'npm install "$P"{{-r,-x}}egistry {MIRROR} z\n',
])
def test_C5_a_brace_word_with_a_dash_is_a_possible_source_flag(text):
    assert sh(text) == [2], text
    assert reasons(text) == [UNREAD], text


@pytest.mark.parametrize("text", ["pip install -{q,v} x\n", "pip install ''-{q,v} x\n", "pip install pkg{a,b} x\n", "pip install $E{a,b} x\n"])
def test_C5_an_honest_brace_word_is_no_finding(text):
    assert sh(text) == [], text


# --- C7 (P7): uv's -t takes a value -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["uv pip install -tdir x\n", "uv pip install -t dir x\n", "uv pip install -qtdir x\n"])
def test_C7_uv_pip_install_dash_tdir_is_no_finding(text):
    """The short-option tables were checked against the help of the tools installed here on 2026-12-15.

    `uv pip install --help` (uv 0.11.25)::

        -r, --requirements <REQUIREMENTS>
        -e, --editable <EDITABLE>
        -c, --constraints <CONSTRAINTS>
        -b, --build-constraints <BUILD_CONSTRAINTS>
        -t, --target <TARGET>
        -i, --index-url <INDEX_URL>
        -f, --find-links <FIND_LINKS>
        -U, --upgrade
        -P, --upgrade-package <UPGRADE_PACKAGE>
        -C, --config-setting <CONFIG_SETTING>
        -n, --no-cache
        -p, --python <PYTHON>
        -q, --quiet...
        -v, --verbose...
        -h, --help

    `pip install --help` (pip 24.0)::

        -r, --requirement <file>
        -c, --constraint <file>
        -e, --editable <path/url>
        -t, --target <dir>
        -U, --upgrade
        -I, --ignore-installed
        -C, --config-settings <settings>
        -i, --index-url <url>
        -f, --find-links <url>
        -h, --help
        -v, --verbose
        -V, --version
        -q, --quiet

    `pipx install --help`: pipx is not installed on this machine (`command -v pipx` finds nothing), so its table was not checked
    against its help here."""
    assert sh(text) == [], text


@pytest.mark.parametrize("text", [f"uv pip install -tdir -i {MIRROR} x\n", f"uv pip install -qtdir -f {MIRROR} x\n"])
def test_C7_a_source_flag_after_a_target_is_still_read(text):
    assert sh(text) == [2], text


# --- C9 (P8): no two test files share a basename ------------------------------------------------------------------------------------

def test_C9_no_two_test_files_share_a_basename():
    seen: dict[str, list[str]] = {}
    for path in TESTS.rglob("*.py"):
        if path.name in ("__init__.py", "conftest.py") or "__pycache__" in path.parts:
            continue
        seen.setdefault(path.name, []).append(str(path.relative_to(TESTS)))
    assert {name: where for name, where in seen.items() if len(where) > 1} == {}


def test_C9_the_cli_package_sources_test_has_its_own_name():
    assert not (TESTS / "cli" / "test_1_34_0_package_sources.py").exists()
    assert (TESTS / "cli" / "test_cli_1_34_0_package_sources.py").exists()
