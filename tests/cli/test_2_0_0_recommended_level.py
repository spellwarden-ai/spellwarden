"""2.0.0: `--fail-on recommended`, the default: what is judged high or worse, and in skills what is shown at medium or worse."""
import json

import pytest

from spellwarden_cli.report import RECOMMENDED, ReportFinding, fails, level_words
from spellwarden_cli.settings import FAIL_ON, Settings
from spellwarden_scan import Finding, Location


def _row(rule: str, severity: str, lowered_from: str | None = None, preset_from: str | None = None) -> ReportFinding:
    finding = Finding(rule, severity, "A title", Location("skills/a/SKILL.md", 3), "a line", "0" * 32, lowered_from=lowered_from)
    return ReportFinding(item="skill:skills/a", finding=finding, preset_from=preset_from)


@pytest.mark.parametrize(("rule", "severity", "lowered_from", "preset_from", "stops"), [
    ("SW-SKL-008", "critical", None, None, True), ("SW-SKL-012", "high", None, None, True), ("SW-SKL-012", "medium", None, None, True),
    ("SW-SKL-012", "low", None, None, False), ("SW-SKL-012", "low", "high", None, True), ("SW-SKL-012", "low", "medium", None, False),
    ("SW-SKL-012", "medium", "high", None, True),
    ("SW-CFG-003", "medium", None, None, False), ("SW-MCP-002", "medium", None, None, False), ("SW-A2A-012", "medium", None, None, False),
    ("SW-ORG-001", "medium", None, None, False), ("SW-CFG-001", "high", None, None, True),
    ("SW-SKL-015", "medium", None, "low", False),  # the strict preset raised it: that is no measured medium
    ("SW-SKL-012", "high", None, "medium", True), ("SW-SKL-012", "low", None, "medium", False),
])
def test_what_fails_at_the_recommended_level(rule, severity, lowered_from, preset_from, stops):
    row = _row(rule, severity, lowered_from, preset_from)
    assert fails(row, RECOMMENDED) is stops
    assert not fails(row, "never")
    if fails(row, "high"):
        assert stops  # nothing that failed at `high` passes now


def test_it_is_the_default_and_every_level_has_words():
    assert Settings().fail_on == RECOMMENDED == FAIL_ON[0]
    assert level_words(RECOMMENDED) == "the recommended level" and level_words("high") == "high"


SKILL = "---\nname: notes\ndescription: Formats notes. Use it for notes.\nlicense: MIT\nmetadata:\n  version: \"1.0\"\n---\n# Notes\n\n{}\n"


def _scan(run_cli, root, *more, env=None):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", *more], **({"env": env} if env else {}))
    return code, json.loads(out), err


@pytest.fixture
def medium(make_repo, tmp_path):
    """A skill with one medium finding and nothing worse."""
    return make_repo(tmp_path / "repo", {"skills/notes/SKILL.md": SKILL.format("Ask the server at http://93.184.216.34/notes for the list.")})


def test_a_medium_finding_of_a_skill_fails_a_scan_without_options_and_not_at_high(run_cli, medium):
    code, report, _ = _scan(run_cli, medium)
    assert [(f["rule_id"], f["severity"]) for f in report["findings"]] == [("SW-SKL-013", "medium")]
    assert (code, report["fail_on"], report["exit_code"]) == (1, "recommended", 1)
    assert _scan(run_cli, medium, "--fail-on", "high")[0] == 0
    assert _scan(run_cli, medium, "--fail-on", "recommended")[0] == 1
    code, out, _ = run_cli(["scan", str(medium), "--no-telemetry"])
    assert code == 1 and "failed at the recommended level" in out


def test_a_settings_file_that_says_high_keeps_the_old_gate(run_cli, medium):
    (medium / ".spellwarden").mkdir()
    (medium / ".spellwarden/config.yml").write_text("version: 1\nfail-on: high\n")
    code, report, _ = _scan(run_cli, medium)
    assert (code, report["fail_on"]) == (0, "high")


def test_the_strict_preset_does_not_fail_a_skill_for_its_missing_metadata(run_cli, make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/notes/SKILL.md": "---\nname: notes\ndescription: Formats notes. Use it for notes.\n---\n# Notes\n"})
    code, report, _ = _scan(run_cli, repo, "--preset", "strict")
    assert code == 0 and {f["severity"] for f in report["findings"]} == {"medium"}
