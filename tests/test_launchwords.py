"""The packages a server entry names at one exact version (1.37.0, `launchwords`). The cases are `tests/vectors/advisory_launch.json`, which
another matcher of the same advisories can read too: each launch with the packages it names, their versions in the canonical form
(whatever registry the launch takes them from), and each near miss with the package it must not give."""
from __future__ import annotations

import json
import re
from pathlib import Path

import packaging.tags
import packaging.utils
import pytest

from spellwarden_scan import launchwords
from spellwarden_scan.advisories import canonical_version
from spellwarden_scan.launchwords import pinned_packages, word_packages
from spellwarden_scan.model import McpServerEntry

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests" / "vectors" / "advisory_launch.json").read_text(encoding="utf-8"))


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


def test_a_wheel_name_never_has_its_tags_combined(monkeypatch):
    """`packaging` makes every combination of the tags a wheel's name lists: 500 of each kind in one word are 125 million."""
    def refuse(*_arguments, **_options):
        raise AssertionError("the tags of a name were combined")

    for module in (packaging.tags, packaging.utils):
        monkeypatch.setattr(module, "parse_tag", refuse)
    listed = ".".join(["x"] * 500)
    word = f"Foo.Bar-1.2.3-{listed}-{listed}-{listed}.whl"
    assert list(word_packages(["uvx", word])) == [("PyPI", "foo-bar", "1.2.3")]
    sources = [path.read_text(encoding="utf-8") for path in (ROOT / "src").rglob("*.py")]
    assert not any("import parse_wheel_filename" in text or re.search(r"\bparse_tag\b|\butils\.parse_wheel_filename\(", text)
                   for text in sources)


def test_a_text_of_nested_scripts_is_split_a_bounded_number_of_times(monkeypatch):
    """A text can be another one for a shell and for `cmd` at every level: `cmd`'s way is taken once on the way down to a word."""
    read: list[int] = []
    for name in ("sh_tokens", "cmd_tokens"):
        real = getattr(launchwords, name)
        monkeypatch.setattr(launchwords, name, lambda text, _real=real, **options: read.append(len(text)) or _real(text, **options))
    text = '\\\\\\\\\\^^^"\\\'^\\\\\'\\^^\\^"^^"^\'^\\"^\'"^\'^"^\'"\\^\'^"\\^^\'\'\'\'\\\'"^\\\'\'^"\'\\"\\^^^^\\\\' + "x" * 3000
    assert list(word_packages([text])) == []
    assert 10 * len(text) < sum(read) < 50 * len(text)  # 152 times the text without the limit


@pytest.mark.parametrize("text", ["\\" * 300_000, "a@" * 300_000, "'\"" * 200_000, "a-1" * 200_000, "npx a@1.2.3 " * 50_000, "=" * 300_000,
                                  "^" * 300_000, "cmd ^a' \"" * 40_000, "a[b," * 75_000, "a=" * 150_000, "`" * 300_000,
                                  ".pnpm/a@" * 40_000, " ".join(["[" * 4000] * 75), " ".join(["a[" + "b," * 2000] * 75),
                                  " ".join(["a=" * 2000] * 75), "a@npm:1 " * 40_000],
                         ids=["backslashes", "names", "quotes", "digits", "packages", "equals", "carets", "cmd", "lists",
                              "assignments", "backticks", "stores", "brackets in words", "lists in words", "assignments in words",
                              "protocols"])
def test_a_long_text_costs_its_length(text):
    """A hostile configuration file: each text is over a quarter of a megabyte, and reading it in more than linear time would not end."""
    assert set(word_packages(["npx", text])) <= {("npm", "a", "1.2.3")}
