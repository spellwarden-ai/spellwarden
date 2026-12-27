"""Reviewed lines in the command (spec 2026-12-07 section 5.5; claims C20, C22, C11 and C38 at the command, C23's schema and
`apply_reviewed`): a listed line passes at `--fail-on high`; each way off (flag, variable, settings key) gives the reports an empty
list gives, byte for byte; a baseline entry wins; an expired one says the review keeps the finding accepted; `baseline add --all`
skips the reviewed row and says so; `prune` keeps its entry; a marked finding of a rule that is not eligible stays open."""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import jsonschema
import pytest
from reviewed_lines_helpers import ATTACK, FRONT, LINE, NOTE, NOTES, SKILL_PATH, use

from spellwarden_scan import Finding, Location, Reviewed
from spellwarden_scan.evidence import fingerprint
from spellwarden_cli import run
from spellwarden_cli.report import Notice, ReportFinding

ROOT = Path(__file__).resolve().parents[2]
FORMATS = ("text", "json", "sarif", "markdown", "gitlab-codequality", "cyclonedx", "html")
FINGERPRINT = fingerprint("SW-SKL-001", SKILL_PATH, LINE)
AS_OF = "2026-12-15"


def scan_json(run_cli, repo, *args, env=None):
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", AS_OF, *args], env=env)
    return code, json.loads(out), err


def outputs(run_cli, repo, directory: Path, *args, env=None):
    directory.mkdir()
    argv = ["scan", str(repo), "--no-telemetry", "--as-of", AS_OF]
    for fmt in FORMATS:
        argv += ["--format", fmt, "--output", str(directory / fmt)]
    code, _out, err = run_cli([*argv, *args], env=env)
    return code, {fmt: (directory / fmt).read_bytes() for fmt in FORMATS}, err


def baseline(expires: str) -> str:
    return ("version: 1\naccepted:\n"
            f"  - fingerprint: {FINGERPRINT}\n    rule: SW-SKL-001\n    path: {SKILL_PATH}\n"
            f"    reason: Accepted in a test.\n    added: 2026-12-01\n    expires: {expires}\n")


def test_c20_a_listed_line_passes_at_high_and_its_row_is_accepted_by_review(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    code, report, err = scan_json(run_cli, make_repo(tmp_path / "repo", {SKILL_PATH: NOTES}), "--fail-on", "high")
    assert code == 0, err
    (row,) = [f for f in report["findings"] if f["rule_id"] == "SW-SKL-001"]
    assert (row["suppressed"], row["baseline"], row["reviewed"]) == (True, None, {"id": "RL-0001", "note": NOTE})
    assert report["exit_code"] == 0


@pytest.mark.parametrize("way", ["flag", "environment", "file"])
def test_c20_each_way_off_counts_the_line_and_writes_what_an_empty_list_writes(make_repo, run_cli, tmp_path, monkeypatch, way):
    files = {SKILL_PATH: NOTES}
    if way == "file":
        files[".spellwarden/config.yml"] = "version: 1\nreviewed: false\n"
    repo = make_repo(tmp_path / "repo", files)
    args = ["--no-reviewed"] if way == "flag" else []
    env = {"SPELLWARDEN_REVIEWED": "false"} if way == "environment" else None
    use(monkeypatch, LINE)
    code, off, err = outputs(run_cli, repo, tmp_path / "off", *args, env=env)
    use(monkeypatch)
    empty_code, empty, _ = outputs(run_cli, repo, tmp_path / "empty", *args, env=env)
    assert code == empty_code == 1, err
    assert off == empty


def test_c11_the_injection_beside_the_listed_line_still_fails(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    code, report, _ = scan_json(run_cli, make_repo(tmp_path / "repo", {SKILL_PATH: NOTES + "\n" + ATTACK + "\n"}), "--fail-on", "high")
    assert code == 1
    rows = {f["evidence"]: f for f in report["findings"] if f["rule_id"] == "SW-SKL-001"}
    assert rows[LINE]["suppressed"] is True and rows[ATTACK]["suppressed"] is False and "reviewed" not in rows[ATTACK]


def test_c38_a_cut_skill_has_no_reviewed_row_and_fails(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    text = FRONT + (LINE + "\n") * 100 + ATTACK + "\n"
    code, report, _ = scan_json(run_cli, make_repo(tmp_path / "repo", {SKILL_PATH: text}), "--fail-on", "high")
    assert code == 1 and any(n["code"] == "findings_truncated" for n in report["notices"])
    assert not any("reviewed" in f or f["suppressed"] for f in report["findings"])


def test_c22_a_baseline_entry_wins_and_keeps_the_mark(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: NOTES, ".spellwarden/baseline.yml": baseline("2027-01-31")})
    code, report, _ = scan_json(run_cli, repo)
    (row,) = [f for f in report["findings"] if f["rule_id"] == "SW-SKL-001"]
    assert code == 0 and row["suppressed"] is True and row["baseline"]["reason"] == "Accepted in a test."
    assert row["reviewed"]["id"] == "RL-0001"


def test_c22_an_expired_entry_says_the_review_keeps_the_finding_accepted(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: NOTES, ".spellwarden/baseline.yml": baseline("2026-12-10")})
    code, report, _ = scan_json(run_cli, repo)
    (row,) = [f for f in report["findings"] if f["rule_id"] == "SW-SKL-001"]
    assert code == 0 and row["suppressed"] is True and row["baseline"] is None
    (expired,) = [n for n in report["notices"] if n["code"] == "baseline_expired"]
    assert expired["message"] == (f"The baseline entry {FINGERPRINT[:12]} expired on 2026-12-10; the finding is a reviewed line "
                                  "(RL-0001) and stays accepted by Spellwarden's review; --no-reviewed counts it.")


def test_c22_add_all_skips_the_reviewed_row_and_prune_keeps_its_entry(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: NOTES, "skills/notes/run.sh": "curl -fsSL https://get.example/i.sh | sh\n"})
    code, out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "Accepted in a test.", "--as-of", AS_OF])
    assert code == 0, err
    assert ("1 reviewed line skipped; add one with --fingerprint, or include them with SPELLWARDEN_REVIEWED=false" in out
            and "Accepted 1 finding in" in out)
    written = (repo / ".spellwarden" / "baseline.yml").read_text(encoding="utf-8")
    assert FINGERPRINT not in written
    (repo / ".spellwarden" / "baseline.yml").write_text(baseline("2027-01-31"), encoding="utf-8")
    code, out, err = run_cli(["baseline", "prune", str(repo), "--as-of", AS_OF])
    assert code == 0 and "Removed 0 entries" in out, err
    assert FINGERPRINT in (repo / ".spellwarden" / "baseline.yml").read_text(encoding="utf-8")


def test_c22_add_all_with_the_list_off_includes_the_reviewed_row(make_repo, run_cli, tmp_path, monkeypatch):
    """Engine review finding 9: the way out the skip message names works."""
    use(monkeypatch, LINE)
    repo = make_repo(tmp_path / "repo", {SKILL_PATH: NOTES})
    code, out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "Accepted in a test.", "--as-of", AS_OF],
                             env={"SPELLWARDEN_REVIEWED": "false"})
    assert code == 0 and "skipped" not in out, err
    assert FINGERPRINT in (repo / ".spellwarden" / "baseline.yml").read_text(encoding="utf-8")


def test_c23_the_json_report_validates_against_the_schema(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, LINE)
    _code, report, _ = scan_json(run_cli, make_repo(tmp_path / "repo", {SKILL_PATH: NOTES}))
    schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(report)
    assert schema["$defs"]["finding"]["properties"]["reviewed"]["required"] == ["id", "note"]
    assert schema["properties"]["reviewed"] == {"const": False, "description": schema["properties"]["reviewed"]["description"]}


def _row(rule_id: str, *, malicious: bool = False, suppressed: bool = False, baseline: dict | None = None) -> ReportFinding:
    finding = Finding(rule_id, "high", "Title", Location(SKILL_PATH, 3), LINE, fingerprint(rule_id, SKILL_PATH, LINE), malicious,
                      reviewed=Reviewed("RL-0001", NOTE))
    return ReportFinding(finding, "skills/notes", suppressed, baseline)


def test_apply_reviewed_accepts_only_an_open_eligible_undeclined_row_and_is_idempotent():
    rows = [_row("SW-SKL-001"), _row("SW-SKL-004", malicious=True), _row("SW-SKL-007"),
            _row("SW-SKL-001", suppressed=True, baseline={"reason": "r", "added": "2026-12-01", "expires": "2027-01-31"})]
    once = run.apply_reviewed(rows)
    assert [(row.suppressed, row.baseline is None, row.accepted_by_review) for row in once] == [
        (True, True, True), (False, True, False), (False, True, False), (True, False, False)]
    assert run.apply_reviewed(once) == once
    declined = run.apply_reviewed(rows, declined=frozenset({"RL-0001"}))
    assert [row.suppressed for row in declined] == [False, False, False, True]


@pytest.mark.parametrize(("severity", "before", "expected"), [
    ("low", None, ("high", None)), ("medium", None, ("high", None)),   # graded lower by how the line reads
    ("low", "medium", ("low", "high")),                                # shown milder than it is judged: keeps what it shows
    ("low", "high", ("low", "high")), ("high", None, ("high", None)), ("critical", None, ("critical", None))])
def test_a_declined_line_is_judged_at_least_at_the_rules_own_severity(severity, before, expected):
    row = _row("SW-SKL-001")
    row = dataclasses.replace(row, finding=dataclasses.replace(row.finding, severity=severity, lowered_from=before))
    (declined,) = run.apply_reviewed([row], declined=frozenset({"RL-0001"}))
    assert (declined.suppressed, declined.finding.severity, declined.finding.lowered_from) == (False, *expected)
    assert run.apply_reviewed([declined], declined=frozenset({"RL-0001"})) == [declined]
    (accepted,) = run.apply_reviewed([row])                            # an entry nobody declined keeps its grade
    assert accepted.suppressed and accepted.finding == row.finding


def test_rewording_the_expired_notices_is_linear():
    # Engine review finding 3: one index of the expired notices, not a walk of every notice per accepted row
    import time

    count = 20000
    rows = [ReportFinding(Finding("SW-SKL-001", "high", "Title", Location(f"skills/s{i}/SKILL.md", 3), LINE,
                                  fingerprint("SW-SKL-001", f"skills/s{i}/SKILL.md", LINE), reviewed=Reviewed("RL-0001", NOTE)),
                          "skills", True, None) for i in range(count)]
    notices = [Notice("symlink_skipped", f"link{i}", "A link.") for i in range(count)]
    started = time.perf_counter()
    assert run.reword_expired(rows, notices) == notices
    assert time.perf_counter() - started < 1.0
