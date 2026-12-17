"""The packages a server entry names at one exact version (1.37.0, `launchwords`). The cases are `tests/vectors/advisory_launch.json`, which
another matcher of the same advisories can read too: each launch with the packages it names, their versions in the canonical form
(whatever registry the launch takes them from), and each near miss with the package it must not give."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from spellwarden_scan.advisories import canonical_version
from spellwarden_scan.launchwords import pinned_packages, word_packages
from spellwarden_scan.model import McpServerEntry

VECTORS = json.loads((Path(__file__).resolve().parent / "vectors" / "advisory_launch.json").read_text(encoding="utf-8"))


def name_of(vector: dict) -> str:
    return " ".join([vector["command"], *vector["args"], *(f"{name}={value}" for name, value in vector["env"].items())])


def packages(vector: dict) -> set[tuple[str, str, str]]:
    entry = McpServerEntry(name="s", transport="stdio", command=vector["command"], args=tuple(vector["args"]), url=None,
                           env=vector["env"], headers={}, raw_sha256="0" * 64, line=1)
    return {(ecosystem, name, canonical_version(ecosystem, version)) for ecosystem, name, version in pinned_packages(entry)}


@pytest.mark.parametrize("vector", VECTORS["launches"], ids=name_of)
def test_the_packages_a_launch_names(vector):
    assert packages(vector) == {tuple(package) for package in vector["packages"]}


@pytest.mark.parametrize("vector", VECTORS["near_misses"], ids=name_of)
def test_a_word_that_is_another_thing_or_is_not_written_out(vector):
    assert tuple(vector["not"]) not in packages(vector)


def test_a_launch_that_may_hide_the_guard_is_read_by_its_words():
    assert packages({"command": "sh", "args": ["-c", "spellwarden guard $X -- npx a@1.2.3"], "env": {}}) == {("npm", "a", "1.2.3")}


@pytest.mark.parametrize("text", ["\\" * 300_000, "a@" * 300_000, "'\"" * 200_000, "a-1" * 200_000, "npx a@1.2.3 " * 50_000, "=" * 300_000],
                         ids=["backslashes", "names", "quotes", "digits", "packages", "equals"])
def test_a_long_text_costs_its_length(text):
    """A hostile configuration file: each text is over a quarter of a megabyte, and reading it in more than linear time would not end."""
    assert set(word_packages(["npx", text])) <= {("npm", "a", "1.2.3")}
