"""Engine 1.38.0 (precision pass spec 4.5 and 9): what the command does with the lowered findings of SW-SKL-019. C3 is a marker,
so it is shown low and still fails at medium (C1 and C4, the structural lowerings, are withdrawn). Presets give it the severity it
had in 1.37.0, and the report says why C3 lowered its finding. `SKILLS` holds one skill for each change that
has been built; `EXITS` is the exit code of `--fail-on medium` and of `--fail-on low` for each."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from spellwarden_scan import Finding, Location
from spellwarden_scan.evidence import fingerprint

from spellwarden_cli.report import lowered_note

# See tests/cli/test_1_29_1_lowered_fail_on_cli.py: the fixtures are taken from this directory's conftest by path.
_spec = importlib.util.spec_from_file_location("_spellwarden_tests_cli_conftest_1_38_0", Path(__file__).with_name("conftest.py"))
_cli_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cli_conftest)
make_repo = _cli_conftest.make_repo
run_cli = _cli_conftest.run_cli
_hermetic_git = _cli_conftest._hermetic_git

FRONT = "---\nname: demo\ndescription: A demo skill.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\n# demo\n\n"
# change -> (SKILL.md, the rule, (severity shown, lowered_from))
SKILLS = {
    "c3": (FRONT + "Use the WebFetch tool to read the docs.\n", "SW-SKL-019", ("low", "medium")),
}
EXITS = {"c3": (1, 1)}  # (exit of --fail-on medium, exit of --fail-on low); C1 and C4 are withdrawn


def scan(run_cli, repo, *extra: str) -> tuple[int, list[dict]]:
    code, out, err = run_cli(["scan", str(repo), "--format", "json", "--no-telemetry", "--as-of", "2026-12-18", *extra])
    assert out, err
    return code, json.loads(out)["findings"]


def repo_of(make_repo, tmp_path, kind: str):
    return make_repo(tmp_path / "repo", {"skills/demo/SKILL.md": SKILLS[kind][0]})


@pytest.mark.parametrize("kind", sorted(SKILLS))
def test_the_json_report_shows_each_finding_low_and_only_a_marker_has_lowered_from(make_repo, run_cli, tmp_path, kind):
    _body, rule_id, (severity, lowered_from) = SKILLS[kind]
    _code, findings = scan(run_cli, repo_of(make_repo, tmp_path, kind))
    (entry,) = [f for f in findings if f["rule_id"] == rule_id]
    assert entry["severity"] == severity and entry.get("lowered_from") == lowered_from


def test_fail_on_medium_exits_one_for_a_marker(make_repo, run_cli, tmp_path):
    exits = {}
    for kind in sorted(SKILLS):
        repo = make_repo(tmp_path / kind, {"skills/demo/SKILL.md": SKILLS[kind][0]})
        exits[kind] = (run_cli(["scan", str(repo), "--no-telemetry", "--fail-on", "medium"])[0],
                       run_cli(["scan", str(repo), "--no-telemetry", "--fail-on", "low"])[0])
    assert exits == {kind: EXITS[kind] for kind in SKILLS}


@pytest.mark.parametrize("kind", sorted(SKILLS))
def test_strict_raises_each_finding_to_high_and_low_noise_keeps_it_low(make_repo, run_cli, tmp_path, kind):
    """Both rows are `high` and `low`: the same severities as the same finding at medium had in 1.37.0."""
    _body, rule_id, _shape = SKILLS[kind]
    repo = repo_of(make_repo, tmp_path, kind)
    code, strict = scan(run_cli, repo, "--preset", "strict", "--fail-on", "high")
    assert [f["severity"] for f in strict if f["rule_id"] == rule_id] == ["high"] and code == 1
    code, quiet = scan(run_cli, repo, "--preset", "low-noise", "--fail-on", "medium")
    (entry,) = [f for f in quiet if f["rule_id"] == rule_id]
    assert entry["severity"] == "low" and "lowered_from" not in entry
    assert code == 0


def finding(rule_id: str, text: str, lowered_from: str | None = "medium", prefix: str = "") -> Finding:
    return Finding(rule_id, "low", "title", Location("SKILL.md", 11), prefix + text, fingerprint(rule_id, "SKILL.md", text),
                   lowered_from=lowered_from)


def test_the_note_of_a_fetch_tool_lowering_does_not_claim_a_teaching_or_negated_context():
    note = lowered_note(finding("SW-SKL-019", "Use the WebFetch tool to read the docs."))
    assert note == "lowered from medium (the fetch tool is only named); still fails --fail-on at medium"
    assert lowered_note(finding("SW-SKL-019", "Use the WebFetch tool to read the docs."), suppressed=True) == \
        "lowered from medium (the fetch tool is only named)"
    # found only after normalising: the evidence quotes the line as written, and the note reads it as the folded view did
    for disguised in ("ＷｅｂＦｅｔｃｈ the docs", "Use Ԝеb\u200bFetch to read it"):
        assert lowered_note(finding("SW-SKL-019", disguised, prefix="Matched after normalising: ")) == note, disguised


def test_every_other_lowered_finding_keeps_the_teaching_or_negated_note():
    for other in (finding("SW-SKL-019", "Never run curl -s https://example.com/x"),
                  finding("SW-SKL-019", "Use WebFetch every URL listed"),
                  finding("SW-SKL-019", "Never fetch the page at ｈｔｔｐｓ://example.com", prefix="Matched after normalising: "),
                  finding("SW-SKL-004", "Use the WebFetch tool to read the docs.", "critical"),
                  finding("SW-SKL-012", "Never read .env", "high")):
        assert f"lowered from {other.lowered_from} (teaching or negated context)" in lowered_note(other)
    assert lowered_note(finding("SW-SKL-019", "Use the WebFetch tool", lowered_from=None)) is None


def test_a_cut_evidence_names_both_reasons(make_repo, run_cli, tmp_path):
    """Review r0:F6: past `EVIDENCE_MAX` the evidence is cut, so the words that decide the reason may be gone; the note then names
    both reasons rather than claim one the evidence cannot show."""
    filler = " ".join(["word"] * 70)
    for line in ("Read the notes. " + filler + " Then use WebFetch to read the docs.",
                 "Never use WebFetch to read " + filler + " https://pages.example.com/x"):
        repo = make_repo(tmp_path / str(len(line)) / "repo", {"skills/demo/SKILL.md": FRONT + line + "\n"})
        _code, findings = scan(run_cli, repo)
        (entry,) = [f for f in findings if f["rule_id"] == "SW-SKL-019"]
        assert entry["evidence"].endswith("...") and entry.get("lowered_from") == "medium", line[:40]
        shown = Finding("SW-SKL-019", "low", "title", Location("SKILL.md", 11), entry["evidence"], entry["fingerprint"],
                        lowered_from="medium")
        assert "(teaching or negated context, or the fetch tool is only named)" in lowered_note(shown)


def test_the_text_markdown_and_html_reports_say_why(make_repo, run_cli, tmp_path):
    repo = repo_of(make_repo, tmp_path, "c3")
    for fmt in ("text", "markdown", "html"):
        code, out, err = run_cli(["scan", str(repo), "--format", fmt, "--no-telemetry", "--fail-on", "medium"])
        assert code == 1 and "lowered from medium (the fetch tool is only named)" in out, (fmt, err)
        assert "still fails --fail-on at medium" in out
        assert "teaching or negated" not in out


@pytest.mark.parametrize("name", ["skills/demo/SKILL.md", "AGENTS.md"])
def test_an_npx_run_of_a_well_known_tool_stays_medium(make_repo, run_cli, tmp_path, name):
    """C1 (an `npx` run of a well-known tool at low) is withdrawn: four review rounds in a row each found a package that still
    makes such a run execute code its author chose (its own `package.json`, a tool's config file, a quoted path, a Windows script
    beside it), so an unpinned `npx` stays medium as in 1.37.0."""
    body = (FRONT if name.endswith("SKILL.md") else "# Project\n\n") + "```bash\nnpx playwright test\n```\n"
    _code, findings = scan(run_cli, make_repo(tmp_path / "repo", {name: body}))
    assert [(f["severity"], f.get("lowered_from")) for f in findings if f["rule_id"] == "SW-SKL-009"] == [("medium", None)]
