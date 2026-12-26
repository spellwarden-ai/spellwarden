"""Engine 1.41.0: the SW-SKL-009 unit for plain npm spellings the older readings miss (`rules/skl_009_plain.py`, one call in
`scan.py`): more than one space or a tab after `npm`, an option before `install`, a `@` or `@*` with nothing before it, an
`alias@npm:` with no version. Each line of the first list was missed by 1.40.0; nothing the older readings report changes; the unit
joins only under the caps and before the exit steps; with its call removed every report is 1.40.0's. The lines are in
`tests/fixtures/skl_009_plain/lines.json`. Synthetic lines only.

What the unit reads is what `names_of` says; what a scan reports is that and the older readings, so a line the older "normalised"
reading already reports (it collapses white space: `npm  install left-pad` is `npm install left-pad` to it) keeps that one finding,
unchanged, and the unit adds none."""
from __future__ import annotations

import json
import pathlib

import pytest
from conftest import FIXTURES, SKILL_FIXTURES, clean_md, load_skill_fixture, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan, scan_skill_package
from spellwarden_scan.model import Finding
from spellwarden_scan.rules import make_rule

RULES = RuleSet.baseline()
LINES = json.loads((FIXTURES.parent / "tests" / "fixtures" / "skl_009_plain" / "lines.json").read_text(encoding="utf-8"))


def package(text: str, path: str = "scripts/setup.sh") -> dict[str, bytes]:
    return make_package({"SKILL.md": clean_md(), path: text})


def found(result) -> list[Finding]:
    return [finding for finding in result.findings if finding.rule_id == "SW-SKL-009"]


def without_the_unit(monkeypatch) -> None:
    """The scan with this unit's one call replaced by nothing: 1.40.0's reading."""
    monkeypatch.setattr(scan, "join_plain_spellings", lambda retained, truncated, *_a, **_k: (retained, truncated))


def lines_of(text: str, **options) -> list[int]:
    return [finding.location.line for finding in found(scan_skill_package(package(text + "\n"), RULES, **options))]


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("line", LINES["reported"], ids=range(len(LINES["reported"])))
def test_each_line_is_reported_once_on_its_line_and_the_unit_changes_nothing_the_older_readings_gave(line, monkeypatch):
    now = found(scan_skill_package(package(line + "\n"), RULES))
    without_the_unit(monkeypatch)
    before = found(scan_skill_package(package(line + "\n"), RULES))
    assert [(f.severity, f.location.line, f.title) for f in now] == [("medium", 1, RULES.get("SW-SKL-009").title)]
    assert before == [] or before == now


@pytest.mark.parametrize("line", LINES["not_reported"], ids=range(len(LINES["not_reported"])))
def test_a_line_of_the_second_list_gets_no_finding_from_the_unit(line, monkeypatch):
    now = found(scan_skill_package(package(line + "\n"), RULES))
    without_the_unit(monkeypatch)
    assert now == found(scan_skill_package(package(line + "\n"), RULES))


@pytest.mark.parametrize("line", LINES["same_as_1_40_0"])
def test_a_line_1_40_0_reported_gives_exactly_its_finding(line, monkeypatch):
    now = found(scan_skill_package(package(line + "\n"), RULES))
    without_the_unit(monkeypatch)
    before = found(scan_skill_package(package(line + "\n"), RULES))
    assert len(now) == 1 and now == before and now[0].fingerprint == before[0].fingerprint


def test_two_lines_of_one_file_that_name_one_package_give_one_finding_on_the_first():
    assert lines_of("npm install left-pad\nnpm  install left-pad") == [1]
    assert lines_of("npm -g install left-pad\nnpm --silent install left-pad") == [1]
    assert lines_of("npm -g install left-pad\nnpm -g install is-odd") == [1, 2]


def test_a_line_the_older_unit_reads_first_is_its_finding_and_the_plain_unit_gives_none_for_the_other():
    assert lines_of('npm install "@a/b@*"\nnpm install "@a/b";') == [2]
    assert lines_of('npm install "@a/b";\nnpm install "@a/b@*"') == [1]


def test_the_two_families_give_two_findings():
    assert lines_of("npx is-odd@\nnpm -g install left-pad") == [1, 2]
    assert lines_of("npm -g install left-pad\nnpx is-odd@") == [1, 2]


def test_a_package_the_file_installs_is_a_local_binary_for_npx():
    assert lines_of("npm -g install left-pad\nnpx left-pad@") == [1]
    assert lines_of("npx left-pad@\nnpm -g install left-pad") == [2]
    assert lines_of("npx left-pad@") == [1]


def test_a_script_block_in_markdown_gives_one_finding_not_one_for_each_unit_that_holds_it():
    text = clean_md() + "\n```sh\nnpm -g install left-pad\n```\n"
    assert len(found(scan_skill_package(make_package({"SKILL.md": text}), RULES))) == 1


def test_nothing_the_older_reading_reports_changes_over_the_fixture_corpus(monkeypatch):
    def corpus():
        for directory in sorted(path for path in SKILL_FIXTURES.iterdir() if path.is_dir()):
            for side in ("positive", "negative"):
                files, expected = load_skill_fixture(directory.name, side)
                yield f"{directory.name}/{side}", files, expected.get("root", "")

    now = {name: scan_skill_package(files, RULES, root=root) for name, files, root in corpus()}
    without_the_unit(monkeypatch)
    for name, files, root in corpus():
        before = scan_skill_package(files, RULES, root=root)
        assert set(before.findings) <= set(now[name].findings), name
        assert [f for f in now[name].findings if f not in before.findings and f.rule_id != "SW-SKL-009"] == [], name
        assert now[name].truncated == before.truncated, name


# --- the caps ------------------------------------------------------------------------------------------------------------------

def _older_files(count: int) -> dict[str, bytes]:
    files = {"SKILL.md": clean_md(), "scripts/z.sh": "npm  install @new/pkg&\n"}
    for n in range(count):
        files[f"scripts/a{n:03}.sh"] = f"npm install @older/pkg{n};\n"
    return make_package(files)


@pytest.mark.parametrize("per_rule, older_count, kept, left_out", [(100, 99, 100, 0), (100, 100, 100, 1), (3, 2, 3, 0), (3, 3, 3, 1),
                                                                     (1, 0, 1, 0), (1, 1, 1, 1)])
def test_the_unit_never_pushes_an_older_finding_out_and_counts_what_it_cannot_keep(per_rule, older_count, kept, left_out):
    result = scan_skill_package(_older_files(older_count), RULES, max_per_rule=per_rule)
    assert (len(found(result)), result.truncated) == (kept, left_out)
    assert {f.location.path for f in found(result)} >= {f"scripts/a{n:03}.sh" for n in range(min(older_count, per_rule))}
    assert ("scripts/z.sh" in {f.location.path for f in found(result)}) == (left_out == 0)


@pytest.mark.parametrize("cap, others, kept, left_out", [(500, 499, 500, 0), (500, 500, 500, 1), (4, 3, 4, 0), (4, 4, 4, 1)])
def test_with_findings_of_other_rules_up_to_the_cap_none_is_kept_and_none_is_gone(cap, others, kept, left_out):
    files = {"SKILL.md": clean_md(), "scripts/z.sh": "npm  install @new/pkg&\n"}
    for n in range(others):
        files[f"scripts/b{n:03}.sh"] = f"rm -rf ~/dir{n}/\n"
    result = scan_skill_package(make_package(files), RULES, max_findings=cap, max_per_rule=cap)
    assert (len(result.findings), result.truncated) == (kept, left_out)
    assert sum(f.rule_id == "SW-SKL-006" for f in result.findings) == others
    assert len(found(result)) == (0 if left_out else 1)


@pytest.mark.parametrize("line", ["npm install @o/p{n}", "npx @o/p{n}", 'npm install "@o/p{n}"', "npm  install @o/p{n}", "npx @o/p{n}@"])
@pytest.mark.parametrize("count, options", [(101, {}), (120, {}), (13, {"max_per_rule": 5}), (12, {"max_findings": 10}),
                                            (11, {"max_findings": 10, "max_per_rule": 10})])
def test_a_finding_the_older_readings_report_and_a_cap_left_out_is_counted_once_as_without_the_unit(line, count, options, monkeypatch):
    files = make_package({"SKILL.md": clean_md(), **{f"scripts/s{n:03}.sh": line.format(n=n) + "\n" for n in range(count)}})
    now = scan_skill_package(files, RULES, **options)
    without_the_unit(monkeypatch)
    before = scan_skill_package(files, RULES, **options)
    if "  " in line or line.endswith("@"):
        # the plain spellings are this unit's: what it adds is only what it can keep, and the count of a cap is the older one's
        assert now.truncated >= before.truncated
        assert set(before.findings) <= set(now.findings)
    else:
        assert (now.truncated, now.findings) == (before.truncated, before.findings)


# --- the clock, the generated set and the withdrawal ----------------------------------------------------------------------------

def test_with_the_call_removed_every_report_is_the_one_without_the_unit(monkeypatch):
    files = package("npm -g install left-pad\nnpm install lodash\nrm -rf ~/dir/\n")
    now = scan_skill_package(files, RULES)
    without_the_unit(monkeypatch)
    before = scan_skill_package(files, RULES)
    assert [f for f in now.findings if f not in before.findings] == [f for f in found(now) if f.location.line == 1]
    assert [f for f in before.findings if f not in now.findings] == []


def test_nothing_else_calls_the_unit():
    root = pathlib.Path(scan.__file__).resolve().parents[1]
    users = sorted(path.relative_to(root).as_posix() for path in root.rglob("*.py")
                   if "skl_009_plain" in path.read_text(encoding="utf-8") and path.name != "skl_009_plain.py")
    assert users == ["spellwarden_scan/scan.py"]


def test_an_organisation_rule_set_and_another_detector_get_no_finding_from_the_unit():
    base = RULES.get("SW-SKL-009")
    other = make_rule("SW-SKL-009", base.title, "medium", "skill", owasp=base.owasp_agentic + base.owasp_mcp, nist=base.nist,
                      atlas=base.atlas, detect=lambda _package: iter(()))
    for rules in (RuleSet([other]), RuleSet([RULES.get("SW-SKL-001")])):
        assert found(scan_skill_package(package("npm  install left-pad\n"), rules)) == []
    assert len(found(scan_skill_package(package("npm  install left-pad\n"), RuleSet([base])))) == 1


def test_an_instruction_file_gets_the_unit():
    files = make_package({"AGENTS.md": "# Setup\n\n```sh\nnpm  install left-pad\n```\n"})
    assert len(found(scan_skill_package(files, RULES, kind="instructions"))) == 1
