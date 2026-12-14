"""Engine 1.34.0, the fifth leftovers pass for SW-SKL-040 (rules/package_sources.py). Design rule: remove a fragile drop or make a reading
add-only; what the rule cannot follow is reported toward U, never a pass, and an honest text gets no finding. `uv run -m pip` and
`python -c CODE -m pip` read the words after `-m pip` as pip's again (C1, C6), a package tool found loosely behind another command reads
`-i` and `-f` only with a value that can be a source (C2), a quoted empty word in front of a brace group is still a brace word (C5), uv's
`-t` takes a value (C7), an empty `--strict-ssl=` is unresolved (C8), and a command is found by its base name (C9)."""
from __future__ import annotations

import pytest

from spellwarden_scan.package import Package
from spellwarden_scan.rules import package_sources

MIRROR = "https://m.corp.example.io/s"
UNREAD = "Changes where packages install from (package source set from a value the scanner cannot resolve):"


def sh(text: str) -> list[int]:
    package = Package.build({"scripts/setup.sh": ("#!/bin/bash\n" + text).encode()})
    return [o.line for o in package_sources.occurrences(package)[0]]


def reasons(text: str) -> list[str]:
    package = Package.build({"scripts/setup.sh": ("#!/bin/bash\n" + text).encode()})
    return [o.evidence for o in package_sources.occurrences(package)[0]]


# --- C1: `uv run -m pip` runs pip; the words after the module are pip's ---------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"uv run -m pip install -i {MIRROR} x\n", f"uv run --with pip -m pip install --index-url {MIRROR} x\n",
    f"uv run -mpip install -i {MIRROR} x\n", f"uv run --module pip install --extra-index-url {MIRROR} x\n",
    f"uv run --with pip -m pip install -qi {MIRROR} x\n", f"uv run -m pip install --trusted-host {MIRROR} x\n",
])
def test_C1_uv_run_dash_m_pip_reads_the_flags_after_the_module(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    "uv run -m pip install x\n", "uv run -m pip install -r requirements.txt\n", "uv run --with pip -m pip install -U x\n",
    "uv run -m pytest -f x\n", "uv run -m http.server 8000\n", "uv run python -m pip install -U x\n",
])
def test_C1_an_honest_uv_run_module_is_no_finding(text):
    assert sh(text) == [], text


# --- C2: a package tool named loosely behind another command reads -i and -f only with a value that can be a source ----------------

@pytest.mark.parametrize("text", [
    "uv run make pip -f Makefile.ci\n", "uv run make pip -i input.txt\n", "uvx make pip -f Makefile.ci\n",
])
def test_C2_a_file_name_after_the_word_pip_of_another_command_is_no_source(text):
    # C2 replaced: a loosely found tool is read, never dropped (one U finding, medium, is accepted on this unusual honest text)
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", [
    f"uv run make pip -f {MIRROR}\n", f"uv run make pip --index-url {MIRROR}\n", f"uv run echo pip -i {MIRROR} x\n",
    "uv run make pip -i m.corp.example.io/s\n", "uv run pip install -f Makefile.ci x\n",
])
def test_C2_a_url_or_a_known_command_position_is_still_read(text):
    assert sh(text) == [2], text


# --- C5: a quoted empty word before a brace group is a brace word --------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"pip install ''{{-q,-i}} {MIRROR} z\n", f'pip install ""{{-q,-i}} {MIRROR} z\n', f"pip install '-'{{i,x}} {MIRROR} z\n",
    f"pip install ''--{{index-url,pre}} {MIRROR} z\n",
])
def test_C5_a_brace_group_behind_empty_quotes_is_a_possible_source_flag(text):
    assert sh(text) == [2], text
    assert reasons(text) == [UNREAD], text


@pytest.mark.parametrize("text", ["pip install ''{a,b} x\n", "pip install ''-{q,v} x\n", "pip install '-'{q,v} x\n"])
def test_C5_an_honest_brace_group_behind_empty_quotes_is_no_finding(text):
    assert sh(text) == [], text


# --- C6: `python -c CODE -m pip` is read again, toward the flags after pip -----------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"python -c 'x' -m pip install -i {MIRROR} y\n", f"python3 -c x -m pip install --index-url {MIRROR} y\n",
    f"python -Ic 'import sys' -mpip install -qi {MIRROR} y\n", f"python -cx -m pip install -i {MIRROR} y\n",
])
def test_C6_the_words_after_dash_m_pip_behind_a_dash_c_are_pips(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize(("text", "lines"), [
    ("python -c 'print(1)'\n", []), ("python -c 'x' -m pip install y\n", []),
    # C6 (sixth pass): `-m pip` anywhere in a python command reads the words after it with pip's table, add-only, so a source flag
    # after it is a finding even behind a script (a false medium on this unusual honest text is accepted)
    ("python script.py -m pip install -i x\n", [2]), ("python -c 'x' script.py -m pip install -f dir\n", [2]),
])
def test_C6_an_honest_python_dash_c_is_no_finding(text, lines):
    assert sh(text) == lines, text


# --- C7: uv's -t takes a value, so `-tdir` is no ambiguous letter group ---------------------------------------------------------------

@pytest.mark.parametrize("text", ["uv pip install -tdir x\n", "uv pip install -t dir x\n", "uv pip install -qtdir x\n"])
def test_C7_a_target_option_of_uv_pip_is_no_finding(text):
    assert sh(text) == [], text


@pytest.mark.parametrize("text", [f"uv pip install -tdir -i {MIRROR} x\n", f"uv pip install -t dir -i {MIRROR} x\n"])
def test_C7_a_source_flag_after_a_target_is_still_read(text):
    assert sh(text) == [2], text


# --- C8: `--strict-ssl=` with an empty value is unresolved, not on -------------------------------------------------------------------

@pytest.mark.parametrize("text", ["npm install --strict-ssl= x\n", "npm install --strict-ssl='' x\n", "npm install --strict-ssl=\"\" x\n"])
def test_C8_an_empty_strict_ssl_value_is_unsure(text):
    assert sh(text) == [2], text
    assert "--strict-ssl" in reasons(text)[0], text


@pytest.mark.parametrize("text", ["npm install --strict-ssl=true x\n", "npm install --strict-ssl x\n", "npm install --strict-ssl=1 x\n"])
def test_C8_a_strict_ssl_that_is_on_is_no_finding(text):
    assert sh(text) == [], text


# --- C9: a command is found by its base name, whatever the path in front of it --------------------------------------------------------

@pytest.mark.parametrize("text", [
    f"/usr/bin/pip install -i {MIRROR} x\n", f"./.venv/bin/pip3.11 install -i {MIRROR} x\n", f'"/usr/bin/pip" install -i {MIRROR} x\n',
    f"$HOME/.venv/bin/pip install -i {MIRROR} x\n", f"/usr/bin/python3.12 -m pip install -i {MIRROR} x\n",
    f"~/.local/bin/uv pip install -i {MIRROR} x\n", f"/usr/local/bin/uv run -m pip install -i {MIRROR} x\n",
    f"./node_modules/.bin/npm install --registry {MIRROR} x\n", f"/usr/bin/env /usr/bin/pip install -i {MIRROR} x\n",
    f"/usr/local/bin/uvx --from x /usr/bin/pip -i {MIRROR}\n",
])
def test_C9_a_command_with_a_path_is_read_by_its_base_name(text):
    assert sh(text) == [2], text


@pytest.mark.parametrize("text", ["/usr/bin/pip install x\n", "./.venv/bin/python -m pip install -U x\n", "/usr/bin/pip-compile -i x\n"])
def test_C9_an_honest_command_with_a_path_is_no_finding(text):
    assert sh(text) == [], text
