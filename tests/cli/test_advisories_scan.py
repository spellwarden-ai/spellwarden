"""The advisory check of `spellwarden scan` (1.37.0): nothing changes and nothing is computed with the empty pack; with advisories, the
skills and servers they list are critical findings in every output, with the rules of the baseline, the presets and the exit code."""
from __future__ import annotations

import hashlib
import json

import pytest
from advisory_repo import FILES, GOLDEN, SKILL
from analyzer_repo import FORMATS, scan, settled

from spellwarden_scan import RuleSet
from spellwarden_scan import advisories as engine
from spellwarden_scan.identity import nested_skill_roots, package_files, package_sha256
from spellwarden_cli import advisories, ci

REPO = "https://github.com/example-org/fixture-skills"
COMMIT = "a" * 40
FIRST, SECOND, THIRD = "x_SWA-2026-0001", "x_SWA-2026-0002", "x_SWA-2026-0003"


def folder_hash(files: dict, folder: str) -> str:
    content = {path: text.encode() if isinstance(text, str) else text for path, text in files.items()}
    return package_sha256(package_files(content, folder, nested_skill_roots(content, folder)).files)


def use(monkeypatch, *entries: tuple) -> None:
    """The pack of the test: `(id, member, ...)` each."""
    document = {"schema": 1, "licence": "CC-BY-4.0", "advisories": [
        {"id": identifier, "summary": "The content is listed.", "members": list(members), "dispute": None}
        for identifier, *members in entries]}
    read = engine.read_pack(json.dumps(document))
    monkeypatch.setattr(advisories, "PACK", lambda: read)


def by_hash(digest: str) -> dict:
    return {"kind": "hash", "hash": digest, "state": "active"}


def by_package(ecosystem: str, name: str, version: str) -> dict:
    return {"kind": "package", "ecosystem": ecosystem, "name": name, "version": version, "state": "active"}


def by_address(folder: str, repo: str = REPO, commit: str = COMMIT) -> dict:
    return {"kind": "address", "repo": repo, "folder": folder, "commit": commit, "state": "active"}


@pytest.fixture
def judged(run_cli, tmp_path):
    """`judged(repo, *arguments, env=None) -> (exit code, JSON report)`."""
    def run(repo, *extra, env=None):
        out = tmp_path / "report.json"
        code, _, err = run_cli(["scan", str(repo), "--no-telemetry", "--quiet", "--format", "json", "--output", str(out), *extra],
                               env=env)
        assert out.exists(), err
        return code, json.loads(out.read_text(encoding="utf-8"))
    return run


def matches(report: dict) -> list[tuple]:
    return [(f["title"], f["item"], f["location"]["path"], f["location"]["line"]) for f in report["findings"]
            if f["rule_id"] == "SW-ADV-001"]


# --- the empty pack ----------------------------------------------------------------------------------------------------

def test_with_the_shipped_pack_every_report_is_the_one_before_the_check(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    code, reports, err = scan(run_cli, repo, tmp_path / "out", probe=False)
    assert code == 1, err
    for fmt in FORMATS:
        assert settled(fmt, reports[fmt]).encode("utf-8") == (GOLDEN / f"report.{fmt}").read_bytes(), fmt


def test_with_the_shipped_pack_the_raw_reports_do_not_know_the_rule(make_repo, run_cli, tmp_path, monkeypatch):
    """Byte for byte, SARIF's rule table included, against a scan whose rule table and phases have no advisory check."""
    repo = make_repo(tmp_path / "repo", FILES)
    _, with_check, _ = scan(run_cli, repo, tmp_path / "one", probe=False)
    rules = RuleSet(tuple(rule for rule in RuleSet.baseline() if rule.area != "advisory"))
    monkeypatch.setattr(RuleSet, "baseline", classmethod(lambda _cls: rules))
    monkeypatch.setattr(advisories, "run_phase", lambda *_args, **_kwargs: [])
    _, without, _ = scan(run_cli, repo, tmp_path / "two", probe=False)
    assert with_check == without


def test_with_the_shipped_pack_nothing_is_hashed_or_worked_out(make_repo, judged, tmp_path, monkeypatch):
    calls = []
    for owner, name in ((advisories, "skill_hash"), (advisories, "registry_packages"), (advisories, "_source"), (ci, "scope_path")):
        real = getattr(owner, name)
        monkeypatch.setattr(owner, name, lambda *args, _name=name, _real=real: calls.append(_name) or _real(*args))
    judged(make_repo(tmp_path / "repo", FILES))
    assert [name for name in calls if name != "scope_path"] == []


# --- matches -----------------------------------------------------------------------------------------------------------

def test_a_listed_skill_is_a_critical_finding_in_every_output(make_repo, run_cli, tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "repo", FILES)
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    code, reports, err = scan(run_cli, repo, tmp_path / "out", "--fail-on", "critical", probe=False)
    assert code == 1, err
    for fmt in FORMATS:
        assert "SW-ADV-001" in reports[fmt], fmt
        assert FIRST in reports[fmt].replace("\\", ""), fmt  # Markdown escapes the underscore
    sarif = json.loads(reports["sarif"])["runs"][0]
    (result,) = [entry for entry in sarif["results"] if entry["ruleId"] == "SW-ADV-001"]
    assert sarif["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == "SW-ADV-001"
    (row,) = [f for f in json.loads(reports["json"])["findings"] if f["rule_id"] == "SW-ADV-001"]
    assert (row["severity"], row["malicious_indicator"], row["item"], row["location"]["path"], row["location"]["line"]) == (
        "critical", False, "skills/notes", "skills/notes/SKILL.md", 1)
    assert row["evidence"] == f"Advisory {FIRST} states: The content is listed. It was matched by the package hash."


def test_the_hash_is_of_the_skill_without_the_skills_nested_in_it(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/report"))), (SECOND, by_hash(folder_hash(FILES, "skills/report/parts/table"))))
    _, report = judged(make_repo(tmp_path / "repo", FILES))
    assert sorted(matches(report)) == [(f"Matches advisory {FIRST}", "skills/report", "skills/report/SKILL.md", 1),
                                       (f"Matches advisory {SECOND}", "skills/report/parts/table", "skills/report/parts/table/SKILL.md", 1)]
    changed = {**FILES, "skills/report/scripts/send.sh": "#!/bin/sh\necho hello\n"}
    _, report = judged(make_repo(tmp_path / "changed", changed))
    assert [title for title, *_ in matches(report)] == [f"Matches advisory {SECOND}"]


def test_a_skill_whose_folder_was_not_read_whole_has_no_hash(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    files = {**FILES, "skills/notes/extra.txt": "more\n", ".spellwarden/config.yml": "version: 1\nexclude: ['**/extra.txt']\n"}
    assert matches(judged(make_repo(tmp_path / "repo", files))[1]) == []


def test_the_servers_launched_from_a_listed_package(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "fixture-server", "1.2.3")), (SECOND, by_package("PyPI", "foo-bar", "2.0.0")))
    _, report = judged(make_repo(tmp_path / "repo", FILES))
    text = FILES[".mcp.json"].splitlines()
    lines = {name: next(n for n, line in enumerate(text, 1) if f'"{name}"' in line) for name in ("files", "search")}
    assert sorted(matches(report)) == [(f"Matches advisory {FIRST}", ".mcp.json#files", ".mcp.json", lines["files"]),
                                       (f"Matches advisory {SECOND}", ".mcp.json#search", ".mcp.json", lines["search"])]


def test_a_package_of_another_registry_is_said_and_not_dropped_in_silence(make_repo, judged, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "fixture-server", "1.2.3")))
    repo = make_repo(tmp_path / "repo", FILES)
    _, report = judged(repo)
    (notice,) = [n["message"] for n in report["notices"] if n["code"] == "advisories_other_registry"]
    assert notice == ("1 launched package is from another registry than the public one, so advisories were not compared by package: "
                      f"fixture-server@1.2.3 of .mcp.json#mirror ({FIRST} lists this name and version of the public registry)")
    _, out, _ = run_cli(["scan", str(repo), "--no-telemetry", "--format", "markdown"])
    assert "1 launched package is from another registry" in out


def test_the_notice_of_other_registries_names_the_listed_ones_first_and_counts_the_rest(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "z-listed", "1.0.0")))
    servers = {"mcpServers": {f"s{n}": {"command": "npx", "args": ["--registry", "https://npm.example.org", f"p{n}@1.0.0"]}
                              for n in range(7)}}
    servers["mcpServers"]["z"] = {"command": "npx", "args": ["--registry=https://npm.example.org", "z-listed@1.0.0"]}
    _, report = judged(make_repo(tmp_path / "repo", {".mcp.json": json.dumps(servers)}))
    (notice,) = [n["message"] for n in report["notices"] if n["code"] == "advisories_other_registry"]
    assert "by package: z-listed@1.0.0 of .mcp.json#z (" in notice and notice.endswith(" and 3 more")


def test_two_servers_of_one_file_are_two_findings(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "a", "1.0.0")))
    servers = {"mcpServers": {name: {"command": "npx", "args": ["a@1.0.0"]} for name in ("one", "two")}}
    _, report = judged(make_repo(tmp_path / "repo", {".mcp.json": json.dumps(servers)}))
    rows = [f for f in report["findings"] if f["rule_id"] == "SW-ADV-001"]
    assert len(rows) == len({row["fingerprint"] for row in rows}) == 2


def test_an_address_needs_the_commit_the_repository_and_the_folder(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_address("skills/notes")), (SECOND, by_address("agents/skills/notes")))
    repo = make_repo(tmp_path / "repo", FILES)
    given = ("--repo", REPO + ".git", "--commit", COMMIT)
    assert matches(judged(repo)[1]) == []  # a local run says nothing of its commit
    assert [title for title, *_ in matches(judged(repo, *given)[1])] == [f"Matches advisory {FIRST}"]
    assert matches(judged(repo, "--repo", REPO, "--commit", "b" * 40)[1]) == []
    below = make_repo(tmp_path / "below", {f"agents/{path}": text for path, text in FILES.items()})
    assert [title for title, *_ in matches(judged(below / "agents", *given)[1])] == [f"Matches advisory {SECOND}"]


def test_in_ci_the_address_is_the_jobs(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_address("skills/notes")))
    repo = make_repo(tmp_path / "repo", FILES)
    env = {"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_EVENT_NAME": "push",
           "GITHUB_REPOSITORY": "Example-Org/Fixture-Skills", "GITHUB_SHA": COMMIT}
    assert len(matches(judged(repo, env=env)[1])) == 1
    assert matches(judged(repo, env={**env, "GITHUB_SHA": "b" * 40})[1]) == []
    assert matches(judged(repo, "--staged", env=env)[1]) == []  # what is staged is not the commit


@pytest.mark.parametrize("arguments", [
    ("--repo", REPO), ("--commit", COMMIT), ("--repo", "http://github.com/a/b", "--commit", COMMIT),
    ("--repo", "https://user@github.com/a/b", "--commit", COMMIT), ("--repo", "https://example.com/a/b", "--commit", COMMIT),
    ("--repo", REPO, "--commit", "main"), ("--repo", REPO, "--commit", COMMIT[:12]), ("--repo", REPO, "--commit", COMMIT, "--staged"),
    ("--advisories-cache", "x"), ("--advisories-live", "--staged"), ("--advisories-live", "--user"), ("--repo", REPO, "--commit", COMMIT, "--user")])
def test_arguments_that_do_not_go_together_are_a_usage_error(run_cli, tmp_path, arguments):
    path = () if "--user" in arguments else (str(tmp_path),)
    code, out, err = run_cli(["scan", *path, "--no-telemetry", *arguments])
    assert (code, out) == (2, "") and err.startswith("spellwarden: ")


# --- what accepts or changes a match -----------------------------------------------------------------------------------

@pytest.mark.parametrize("preset", ["strict", "balanced", "low-noise"])
def test_no_preset_changes_it(make_repo, judged, tmp_path, monkeypatch, preset):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    code, report = judged(make_repo(tmp_path / "repo", FILES), "--preset", preset, "--fail-on", "critical")
    assert code == 1 and len(matches(report)) == 1


def baseline_of(report: dict, days: int) -> str:
    (row,) = [f for f in report["findings"] if f["rule_id"] == "SW-ADV-001"]
    return ("version: 1\naccepted:\n"
            f"  - {{fingerprint: {row['fingerprint']}, rule: SW-ADV-001, path: {row['location']['path']}, reason: known, "
            f"added: 2026-12-01, expires: 2026-12-{1 + days:02d}}}\n")


def test_a_baseline_entry_accepts_it_for_at_most_thirty_days(make_repo, judged, run_cli, tmp_path, monkeypatch):
    notes = {"skills/notes/SKILL.md": FILES["skills/notes/SKILL.md"]}
    use(monkeypatch, (FIRST, by_hash(folder_hash(notes, "skills/notes"))))
    repo = make_repo(tmp_path / "repo", notes)
    code, report = judged(repo, "--as-of", "2026-12-17")
    assert code == 1
    target = repo / ".spellwarden" / "baseline.yml"
    target.parent.mkdir()
    target.write_text(baseline_of(report, 30), encoding="utf-8")
    assert judged(repo, "--as-of", "2026-12-17")[0] == 0
    target.write_text(baseline_of(report, 30).replace("2026-12-31", "2027-01-01"), encoding="utf-8")
    code, refused = judged(repo, "--as-of", "2026-12-17")
    assert code == 2 and "advisory match: at most 30 days" in refused["errors"][0]["message"]
    target.unlink()
    for days, expected in (("31", 2), ("30", 0)):
        code, out, err = run_cli(["baseline", "add", str(repo), "--all", "--reason", "known", "--days", days, "--as-of", "2026-12-17"])
        assert code == expected, (out, err)
    assert "malicious" not in target.read_text(encoding="utf-8")


def test_prune_keeps_an_entry_whose_match_this_command_cannot_see(make_repo, run_cli, tmp_path):
    notes = {"skills/notes/SKILL.md": FILES["skills/notes/SKILL.md"]}
    repo = make_repo(tmp_path / "repo", notes)
    code, out, err = run_cli(["baseline", "add", str(repo), "--fingerprint", hashlib.sha256(b"x").hexdigest(), "--rule", "SW-ADV-001",
                              "--reason", "known", "--as-of", "2026-12-17"])
    assert code == 0, err
    assert "lookup" in run_cli(["baseline", "list", str(repo), "--as-of", "2026-12-18"])[1]
    assert "Removed 0 entries" in run_cli(["baseline", "prune", str(repo), "--as-of", "2026-12-18"])[1]
    assert "Removed 1 entry" in run_cli(["baseline", "prune", str(repo), "--as-of", "2027-03-18"])[1]


def test_more_matches_than_the_scan_keeps_are_counted(make_repo, judged, tmp_path, monkeypatch):
    monkeypatch.setattr(advisories, "MAX_FINDINGS", 2)
    member = by_hash(folder_hash(FILES, "skills/notes"))
    use(monkeypatch, (FIRST, member), (SECOND, member), (THIRD, member))
    _, report = judged(make_repo(tmp_path / "repo", FILES))
    assert len(matches(report)) == 2
    assert [n["message"] for n in report["notices"] if n["code"] == "findings_truncated"] == ["1 more advisory findings were not kept"]


# --- scan --user and its upload ----------------------------------------------------------------------------------------

def test_a_user_scan_matches_the_shipped_pack_and_uploads_hashes_not_matches(tmp_path, monkeypatch):
    from datetime import date

    from spellwarden_cli import userscan, workstation
    from spellwarden_cli.settings import Settings

    skill = tmp_path / "home" / ".claude" / "skills" / "notes"
    (skill / "__pycache__").mkdir(parents=True)
    (skill / "SKILL.md").write_bytes(FILES["skills/notes/SKILL.md"].encode())
    nested = skill / "parts" / "table"
    nested.mkdir(parents=True)
    (nested / "SKILL.md").write_bytes(SKILL.format("table", "Draws a table. Use for tables.", "Draw.").encode())
    partial = skill.parent / "partial"
    (partial / "node_modules" / "x").mkdir(parents=True)
    (partial / "SKILL.md").write_bytes(FILES["skills/notes/SKILL.md"].encode())
    digest = folder_hash(FILES, "skills/notes")
    use(monkeypatch, (FIRST, by_hash(digest)))

    def run(**options):
        return userscan.scan(str(tmp_path / "home"), "linux", {}, settings=Settings(), as_of=date(2026, 12, 17), inventory=False, **options)[0]

    report = run(hashes=True)
    assert [row.item for row in report.findings if row.finding.rule_id == "SW-ADV-001"] == ["~/.claude/skills/notes"]
    body = workstation.body(report, install_id="0" * 32, label="laptop", system="linux")
    hashes = {item["path"]: item.get("package_sha256") for item in body["items"] if item["kind"] == "skill"}
    assert hashes["~/.claude/skills/notes"] == digest and hashes["~/.claude/skills/partial"] is None
    assert not any(row["rule_id"].startswith("SW-ADV") for row in body["findings"])
    assert "package_sha256" not in json.dumps(workstation.body(run(), install_id="0" * 32, label="laptop", system="linux"))
