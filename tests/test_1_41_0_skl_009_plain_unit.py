"""Engine 1.41.0: the unit of SW-SKL-009 for plain npm spellings on its own (`rules/skl_009_plain.py`): what `names_of` reads of a
line, what `plain_findings` asks of the package and of the clock, and that a line eight times as long takes less than sixteen times
as long. `test_1_41_0_skl_009_plain.py` holds the scan's side.
The lines are in `tests/fixtures/skl_009_plain/lines.json`. Synthetic lines only."""
from __future__ import annotations

import inspect
import json
import os
import time
from collections import Counter

import pytest
from conftest import FIXTURES, clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan.package import Package
from spellwarden_scan.rules import skl_009_plain

LINES = json.loads((FIXTURES.parent / "tests" / "fixtures" / "skl_009_plain" / "lines.json").read_text(encoding="utf-8"))


def package(text: str, path: str = "scripts/setup.sh") -> dict[str, bytes]:
    return make_package({"SKILL.md": clean_md(), path: text})


@pytest.mark.parametrize("line", LINES["reported"], ids=range(len(LINES["reported"])))
def test_the_unit_reads_each_line_of_the_first_list(line):
    assert skl_009_plain.names_of(line) is not None, line


@pytest.mark.parametrize("line", LINES["not_reported"], ids=range(len(LINES["not_reported"])))
def test_the_unit_reads_no_line_of_the_second_list(line):
    assert skl_009_plain.names_of(line) is None, line


def test_a_file_descriptor_before_a_redirect_is_no_package():
    assert skl_009_plain.names_of("npm  install 2>/dev/null") is None
    assert skl_009_plain.names_of("npm  install left-pad 2>/dev/null") == ("npm", frozenset({"left-pad"}))


def test_an_install_in_any_version_that_only_this_unit_reads_counts_as_installed_for_npx():
    for first in ("npm  install left-pad@1.2.3", "npm install left-pad@1.2.3", 'npm  install "left-pad@>=1.2.3"', "npm  install pad@npm:left-pad@1.2.3"):
        assert list(skl_009_plain.plain_findings(Package.build(package(f"{first}\nnpx left-pad@\n")), frozenset())) == [], first
    (finding,) = skl_009_plain.plain_findings(Package.build(package("npm  install is-odd@1.2.3\nnpx left-pad@\n")), frozenset())
    assert finding.location.line == 2


def test_the_quote_that_makes_a_range_is_the_one_of_its_own_word():
    assert skl_009_plain.names_of('npm install "a@1.0.0" b@>log') == ("npm", frozenset({"b"}))
    assert skl_009_plain.names_of("npm install 'a@>1' b@>log") == ("npm", frozenset({"b"}))
    assert skl_009_plain.names_of("npm install 7 --silent>log") == ("npm", frozenset({"7"}))


def test_names_are_read_in_lower_case_and_behind_an_alias():
    assert skl_009_plain.names_of("npm install Pad@npm:@Scope/Pkg") == ("npm", frozenset({"@scope/pkg"}))
    assert skl_009_plain.names_of("npm install left-pad@1.0.0") is None


def test_an_option_is_read_in_its_own_case_so_force_takes_no_value_and_filter_does():
    for line in ("npm -f install left-pad", "yarn -W add left-pad", "pnpm -F web add left-pad", "NPM --prefix app INSTALL left-pad",
                 "yarn --cwd npm add left-pad", "npm -C yarn install left-pad", "yarn -C npm install left-pad"):
        assert skl_009_plain.names_of(line) == ("npm", frozenset({"left-pad"})), line
    assert skl_009_plain.names_of("npm -F install left-pad") is None  # `install` is the value of `-F`


def test_the_unit_ticks_the_clock_by_the_characters_of_each_command_it_reads():
    ticks = []

    pack = Package.build(package("npm -g install left-pad\nnpm ci\n"))
    list(skl_009_plain.plain_findings(pack, frozenset(), lambda weight, path: ticks.append((weight, path))))
    assert Counter(path for _weight, path in ticks).get("scripts/setup.sh") == 2
    assert sorted(weight for weight, _path in ticks) == [len("npm ci") + 1, len("npm -g install left-pad") + 1]


# "npm -C ": the value of each option is a program's name again, so every one of them starts a reading of the rest of the line
SHAPES = ["@", " ", "  ", "\t", " -a", " --prefix a", "npm ", "npm -C ", "@a/", "a@npm:", " install ", "\\", '"@a/b" ', "@<", "a@>", '"a@>', "@&lt;", "a@(", "@<a"]


def _seconds(shape: str, size: int, prefix: str) -> float:
    line = prefix + (shape * (size // len(shape) + 1))[:size]
    best = float("inf")
    for _ in range(3):
        started = time.perf_counter()
        skl_009_plain.names_of(line, frozenset())
        best = min(best, time.perf_counter() - started)
    return best


@pytest.mark.parametrize("prefix", ["npm", "npm  install ", "npx ", "yarn  add "])
@pytest.mark.parametrize("shape", SHAPES)
def test_a_line_eight_times_as_long_takes_less_than_sixteen_times_as_long(shape, prefix):
    factor = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
    short, long = _seconds(shape, 20_000, prefix), _seconds(shape, 160_000, prefix)
    assert long < max(16 * short, 0.05) * factor, (shape, short, long)


def test_the_unit_takes_nothing_from_the_scan_but_the_package_and_two_numbers():
    assert list(inspect.signature(skl_009_plain.plain_findings).parameters) == ["package", "older", "tick"]


def test_a_line_the_older_readings_gave_is_never_given_a_second_finding_but_its_names_count_as_reported_for_its_file():
    pack = Package.build(package("npm install left-pad\nnpm -g install left-pad\n"))
    assert [f.location.line for f in skl_009_plain.plain_findings(pack, frozenset())] == [1]
    assert [f.location.line for f in skl_009_plain.plain_findings(pack, frozenset({("scripts/setup.sh", 1)}))] == []
    other = Package.build(package("npm install a\nnpm -g install b\n"))
    assert [f.location.line for f in skl_009_plain.plain_findings(other, frozenset({("scripts/setup.sh", 1)}))] == [2]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_one_finding_is_medium_with_the_rules_title_and_the_line_as_evidence():
    from spellwarden_scan import RuleSet

    (finding,) = skl_009_plain.plain_findings(Package.build(package("npm --silent install left-pad\n")), frozenset())
    assert (finding.rule_id, finding.severity, finding.title) == ("SW-SKL-009", "medium", RuleSet.baseline().get("SW-SKL-009").title)
    assert (finding.location.path, finding.location.line) == ("scripts/setup.sh", 1) and "npm --silent install left-pad" in finding.evidence
