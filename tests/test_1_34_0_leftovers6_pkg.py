"""Engine 1.34.0, the sixth leftovers pass for SW-SKL-040 (rules/package_sources.py). Design rule: a reading is only added, never removed;
what the rule cannot follow is reported toward U (medium), never a pass. A discarded flag never eats the next word (C4), a package tool
found loosely is read and never dropped (C2), `-m pip` anywhere in a python command reads the words after it as pip's (C6), uv's `-m`
in a letter group names a module and a uv letter whose value depends on the subcommand is ambiguous (P4), a wrapper behind a runner is
taken off as at the top level (C3), a brace word with a `-` the scanner cannot read through is a possible source flag (C5), uv's `-t`
takes a value (C7), and no two test files share a basename (C9)."""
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
