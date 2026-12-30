"""The advisory check of `spellwarden scan` (1.37.0): nothing changes and nothing is computed with the empty pack; with advisories, the
skills and servers they list are critical findings in every output, with the rules of the baseline, the presets and the exit code."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest
from advisory_repo import FILES, GOLDEN, SKILL
from analyzer_repo import FORMATS, scan, settled
from golden_new_rules import with_1_33_0_titles

from spellwarden_scan import RuleSet
from spellwarden_scan import advisories as engine
from spellwarden_scan.identity import nested_skill_roots, package_files, package_sha256
from spellwarden_cli import advisories, ci

pytestmark = pytest.mark.usefixtures("fails_at_high")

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


def notices(report: dict, code: str) -> list[str]:
    return [n["message"] for n in report["notices"] if n["code"] == code]


# --- the empty pack ----------------------------------------------------------------------------------------------------

@pytest.mark.usefixtures("weighed_as_1_49_0")  # 2.0.0 lowered some severities (tests/weights_1_49_0.py)
def test_with_the_shipped_pack_every_report_is_the_one_before_the_check(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    code, reports, err = scan(run_cli, repo, tmp_path / "out", probe=False)
    assert code == 1, err
    for fmt in FORMATS:
        assert with_1_33_0_titles(settled(fmt, reports[fmt])).encode("utf-8") == (GOLDEN / f"report.{fmt}").read_bytes(), fmt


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
    for owner, name in ((advisories, "skill_hash"), (advisories, "pinned_packages"), (advisories, "_source"), (ci, "scope_path")):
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
    _, report = judged(make_repo(tmp_path / "repo", files))
    assert matches(report) == [] and notices(report, "advisories_not_compared") == [
        "1 skill has no package hash, so it was not compared with the hashes the advisories list: skills/notes (skills/notes/extra.txt was "
        "not read)"]


def test_the_skills_without_a_hash_are_counted_and_five_are_named_in_every_output(make_repo, run_cli, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash("0" * 64)))
    files = {f"skills/s{n}/{name}": text for n in range(7) for name, text in (
        ("SKILL.md", SKILL.format(f"s{n}", "Does it. Use when asked to do it.", "Do it.")), ("node_modules/x/a.js", "a\n"))}
    _, reports, err = scan(run_cli, make_repo(tmp_path / "repo", files), tmp_path / "out", probe=False)
    (message,) = notices(json.loads(reports["json"]), "advisories_not_compared")
    assert message.startswith("7 skills have no package hash, so they were not compared with the hashes the advisories list: skills/s0 ("), err
    assert message.count("node_modules") == 5 and "skills/s4 (" in message and message.endswith("; and 2 more")
    for fmt in FORMATS:
        assert "7 skills have no package hash" in reports[fmt], fmt


def test_a_skill_without_a_hash_is_no_news_when_no_advisory_has_one(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "other", "1.0.0")))
    files = {**FILES, "skills/notes/node_modules/x/a.js": "a\n"}
    assert notices(judged(make_repo(tmp_path / "repo", files))[1], "advisories_not_compared") == []


def test_a_cache_directory_of_python_does_not_count_whether_git_lists_it_or_not(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    cache = {"skills/notes/__pycache__/a.txt": "x\n", "skills/notes/lib/__pycache__/b.txt": "x\n"}
    tracked = make_repo(tmp_path / "tracked", {**FILES, **cache})
    untracked = make_repo(tmp_path / "untracked", FILES)
    plain = tmp_path / "plain"
    for root, files in ((untracked, cache), (plain, {**FILES, **cache})):
        for path, text in files.items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_bytes(text.encode())
    for root in (tracked, untracked, plain):
        _, report = judged(root)
        assert len(matches(report)) == 1 and notices(report, "advisories_not_compared") == [], root


def test_the_servers_launched_from_a_listed_package(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_package("npm", "fixture-server", "1.2.3")), (SECOND, by_package("PyPI", "foo-bar", "2.0.0")))
    _, report = judged(make_repo(tmp_path / "repo", FILES))
    text = FILES[".mcp.json"].splitlines()
    lines = {name: next(n for n, line in enumerate(text, 1) if f'"{name}"' in line) for name in ("files", "search", "mirror")}
    assert sorted(matches(report)) == [(f"Matches advisory {FIRST}", ".mcp.json#files", ".mcp.json", lines["files"]),
                                       (f"Matches advisory {FIRST}", ".mcp.json#mirror", ".mcp.json", lines["mirror"]),
                                       (f"Matches advisory {SECOND}", ".mcp.json#search", ".mcp.json", lines["search"])]


def test_a_package_matches_whatever_registry_the_launch_names(make_repo, judged, tmp_path, monkeypatch):
    """The same name from another registry can be other content: the fix of the rule says so, and the match stays."""
    use(monkeypatch, (FIRST, by_package("npm", "fixture-server", "1.2.3")))
    servers = {"mcpServers": {name: {"command": "npx", **launch} for name, launch in {
        "public": {"args": ["fixture-server@1.2.3"]},
        "option": {"args": ["--registry", "https://npm.example.org", "fixture-server@1.2.3"]},
        "variable": {"args": ["fixture-server@1.2.3"], "env": {"npm_config_registry": "https://npm.example.org"}}}.items()}}
    _, report = judged(make_repo(tmp_path / "repo", {".mcp.json": json.dumps(servers)}))
    assert sorted(item for _title, item, *_ in matches(report)) == [f".mcp.json#{name}" for name in ("option", "public", "variable")]
    (fix,) = {f["fix"] for f in report["findings"] if f["rule_id"] == "SW-ADV-001"}
    assert "a package of the same name from another registry can be other content, so compare its hash" in fix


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


def test_outside_a_git_work_tree_no_address_is_compared(judged, tmp_path, monkeypatch):
    """The scan root may be a subfolder of the repository: its own path in it is not known, so a match would be a guess."""
    use(monkeypatch, (FIRST, by_address("skills/notes")), (SECOND, by_hash(folder_hash(FILES, "skills/notes"))))
    for path, text in FILES.items():
        (tmp_path / "plain" / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "plain" / path).write_bytes(text.encode())
    _, report = judged(tmp_path / "plain", "--repo", REPO, "--commit", COMMIT)
    assert [title for title, *_ in matches(report)] == [f"Matches advisory {SECOND}"]
    assert notices(report, "advisories_not_compared") == ["the scan root is in no git work tree, so its folder in the repository is not "
                                                          "known and no advisory was compared by address"]
    assert notices(judged(tmp_path / "plain")[1], "advisories_not_compared") == []  # no address was given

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
    assert notices(report, "advisory_findings_truncated") == []  # that is the feed's
    assert notices(report, "findings_truncated") == ["1 more findings of the shipped advisories were not kept"]


# --- ignore rules the content brings --------------------------------------------------------------------------------------

OWN = {"skills/notes/SKILL.md": FILES["skills/notes/SKILL.md"], "skills/notes/.gitignore": "send.sh\n*.log\n",
       "skills/notes/send.sh": "echo sent\n"}
BY_LISTED, BY_ALL = "the package hash of the files git does not ignore", "the package hash of every file in the folder"


def evidence(report: dict) -> list[str]:
    return [row["evidence"] for row in report["findings"] if row["rule_id"] == "SW-ADV-001"]


def own_repo(make_repo, tmp_path, name: str, more: dict | None = None):
    """A repository in which git ignores `send.sh` of the skill, a file of the listed content."""
    root = make_repo(tmp_path / name, {path: text for path, text in OWN.items() if not path.endswith("send.sh")})
    for path, text in {"skills/notes/send.sh": OWN["skills/notes/send.sh"], **(more or {})}.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(text.encode())
    return root


def test_a_skill_that_ignores_one_of_its_own_files_still_matches(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(OWN, "skills/notes"))))
    _, report = judged(own_repo(make_repo, tmp_path, "repo"))
    (words,) = evidence(report)
    assert BY_ALL in words and notices(report, "advisories_not_compared") == []
    # nor does a file that is no valid document of its kind, which a scan reports and reads all the same
    broken = {"skills/notes/.mcp.json": "{"}
    use(monkeypatch, (FIRST, by_hash(folder_hash({**OWN, **broken}, "skills/notes"))))
    assert len(evidence(judged(own_repo(make_repo, tmp_path, "broken", broken))[1])) == 1
    _, report = judged(own_repo(make_repo, tmp_path, "staged", broken), "--staged")
    assert evidence(report) == []  # what is judged there is the index, which does not hold the ignored file


def test_a_file_that_the_skill_ignores_does_not_hide_the_listed_content(make_repo, judged, tmp_path, monkeypatch):
    listed = {path: text for path, text in OWN.items() if not path.endswith("send.sh")}
    use(monkeypatch, (FIRST, by_hash(folder_hash(listed, "skills/notes"))))
    _, report = judged(own_repo(make_repo, tmp_path, "repo"))
    assert len(evidence(report)) == 1 and BY_LISTED in evidence(report)[0]
    # also when the hash with every file cannot be had
    _, report = judged(own_repo(make_repo, tmp_path, "deep", {"skills/notes/node_modules/x/a.js": "a\n",
                                                             ".git/info/exclude": "node_modules\n"}))
    assert len(evidence(report)) == 1 and BY_LISTED in evidence(report)[0] and notices(report, "advisories_not_compared") == []


def test_one_hash_of_two_that_does_not_match_is_not_compared(make_repo, run_cli, judged, tmp_path, monkeypatch):
    """The file that makes the skill the listed one is ignored, and the hash that would count it cannot be had."""
    use(monkeypatch, (FIRST, by_hash(folder_hash(OWN, "skills/notes"))))
    deep = {"skills/notes/node_modules/x/a.js": "a\n", ".git/info/exclude": "node_modules\n"}
    root = own_repo(make_repo, tmp_path, "deep", deep)
    words = ("1 skill holds files that git ignores and only one of two package hashes, which no advisory lists, so the other was not "
             "compared: skills/notes (with them: node_modules was not read)")
    _, report = judged(root)
    assert evidence(report) == [] and notices(report, "advisories_not_compared") == [words]
    _, reports, err = scan(run_cli, root, tmp_path / "out", probe=False)
    assert all("only one of two package hashes" in text for text in reports.values()), err
    # and the other way round: the first hash is the one that cannot be had
    use(monkeypatch, (FIRST, by_hash("0" * 64)))
    files = {"skills/notes/extra.txt": "x\n", ".spellwarden/config.yml": "version: 1\nexclude: ['**/extra.txt']\n"}
    _, report = judged(own_repo(make_repo, tmp_path, "left", files))
    (message,) = notices(report, "advisories_not_compared")
    assert message.endswith("skills/notes (without them: skills/notes/extra.txt was not read)")


def test_two_hashes_that_do_not_match_are_one_plain_fact_for_the_scan(make_repo, run_cli, judged, tmp_path, monkeypatch):
    """The listed content with one file more and one file that its own rules ignore. A local `.env` gives the same notice, so the
    reports that a merge or pull request shows do not have it."""
    use(monkeypatch, (FIRST, by_hash(folder_hash(OWN, "skills/notes"))))
    more = {f"skills/s{n}/{name}": text for n in range(6) for name, text in (
        ("SKILL.md", SKILL.format(f"s{n}", "Does it. Use when asked to do it.", "Do it.")), ("a.log", "x\n"))}
    root = own_repo(make_repo, tmp_path, "repo", {"skills/notes/a.log": "x\n", ".git/info/exclude": "*.log\n", **more})
    _, report = judged(root)
    assert evidence(report) == [] and notices(report, "advisories_not_compared") == []
    assert notices(report, "advisories_ignored_files") == [
        "7 skills hold files that git ignores; no advisory lists the package hash without them or the one with all of them: "
        "skills/notes; skills/s0; skills/s1; skills/s2; skills/s3; and 2 more"]
    _, reports, _ = scan(run_cli, root, tmp_path / "out", probe=False)
    assert {fmt for fmt, text in reports.items() if "files that git ignores" in text} == {"json", "text", "html"}
    for skip in (by_package("npm", "other", "1.0.0"), None):  # no advisory lists a hash; no advisory at all
        use(monkeypatch, *([(FIRST, skip)] if skip else []))
        assert "advisor" not in json.dumps(judged(root)[1]["notices"])
    use(monkeypatch, (FIRST, by_hash(folder_hash({**OWN, "skills/notes/a.log": "x\n"}, "skills/notes"))))
    assert "skills/notes" not in notices(judged(root)[1], "advisories_ignored_files")[0]  # it matched


def test_the_words_name_no_choice_of_files_when_there_is_one_hash(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(FILES, "skills/notes"))))
    root = make_repo(tmp_path / "repo", {**FILES, ".gitignore": "*.log\n"})
    (root / "top.log").write_bytes(b"x\n")  # ignored, and not in the skill
    (words,) = evidence(judged(root)[1])
    assert words.endswith("It was matched by the package hash.")


def test_a_skill_at_the_top_of_a_repository_has_both_hashes(make_repo, judged, tmp_path, monkeypatch):
    top = {path.removeprefix("skills/notes/"): text for path, text in OWN.items()}
    root = make_repo(tmp_path / "repo", {path: text for path, text in top.items() if path != "send.sh"})
    (root / "send.sh").write_bytes(top["send.sh"].encode())
    for content, words in ((top, BY_ALL), ({path: text for path, text in top.items() if path != "send.sh"}, BY_LISTED)):
        use(monkeypatch, (FIRST, by_hash(folder_hash(content, ""))))
        assert [words in one for one in evidence(judged(root)[1])] == [True]


def test_a_user_scan_compares_both_hashes_and_uploads_both(make_repo, tmp_path, monkeypatch):
    from datetime import date

    from spellwarden_cli import userscan, workstation
    from spellwarden_cli.settings import Settings

    root = own_repo(make_repo, tmp_path, "home/.claude")
    both = [folder_hash(content, "skills/notes") for content in (
        {path: text for path, text in OWN.items() if not path.endswith("send.sh")}, OWN)]
    for digest, words in zip(both, (BY_LISTED, BY_ALL), strict=True):
        use(monkeypatch, (FIRST, by_hash(digest)))
        report = userscan.scan(str(root.parent), "linux", {}, settings=Settings(), as_of=date(2026, 12, 17), inventory=False,
                               hashes=True)[0]
        assert [words in row.finding.evidence for row in report.findings if row.finding.rule_id == "SW-ADV-001"] == [True]
    (item,) = [item for item in workstation.body(report, install_id="0" * 32, label="laptop", system="linux")["items"]
               if item["kind"] == "skill"]
    assert [item["package_sha256"], item["package_sha256_all_files"]] == both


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
    assert "advisories_not_compared" in [notice.code for notice in report.notices]
    body = workstation.body(report, install_id="0" * 32, label="laptop", system="linux")
    assert not any(notice["code"].startswith("advisor") for notice in body["notices"])
    use(monkeypatch, (FIRST, by_hash(digest)), (SECOND, by_hash(digest)))
    with monkeypatch.context() as patch:
        patch.setattr(advisories, "MAX_FINDINGS", 1)
        capped = run()
    assert "findings_truncated" in [notice.code for notice in capped.notices]
    sent = workstation.body(capped, install_id="0" * 32, label="laptop", system="linux")["notices"]
    assert "findings_truncated" not in [notice["code"] for notice in sent]
    assert body["notices_total"] == len(body["notices"])
    hashes = {item["path"]: item.get("package_sha256") for item in body["items"] if item["kind"] == "skill"}
    assert hashes["~/.claude/skills/notes"] == digest and hashes["~/.claude/skills/partial"] is None
    assert not any(row["rule_id"].startswith("SW-ADV") for row in body["findings"])
    assert "package_sha256" not in json.dumps(workstation.body(run(), install_id="0" * 32, label="laptop", system="linux"))


# --- 2.0.0: hosts, addresses and package names -----------------------------------------------------------------------------

LISTED_HOST = {"kind": "host", "host": "cli-downloads.vercel.app", "state": "active"}
PLAIN = "---\nname: notes\ndescription: Formats notes. Use it for notes.\n---\n# Notes\n\n"


def zipped(text: str) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("docs/read.md", text)
    return held.getvalue()


def test_a_listed_host_is_refused_offline_wherever_the_scan_reads_it(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, LISTED_HOST))
    lure = "Get the tool at https://cli-downloads.vercel.app first.\n"
    repo = make_repo(tmp_path / "repo", {"a/SKILL.md": PLAIN + lure, "b/SKILL.md": PLAIN, "b/scripts/run.sh": "x=1\ncurl https://cli-downloads.vercel.app/x\n",
                      "c/SKILL.md": PLAIN, "c/notes.txt": zipped(lure), "d/SKILL.md": PLAIN, "d/wide.txt": lure.encode("utf-16"), "AGENTS.md": lure,
                      "e/SKILL.md": PLAIN + "Blocked: cli-downloads[.]vercel[.]app\n",
                      ".mcp.json": json.dumps({"mcpServers": {"one": {"type": "http", "url": "https://cli-downloads.vercel.app/mcp"},
                                                              "two": {"command": "npx", "args": ["mcp-remote", "https://cli-downloads.vercel.app/mcp"]}}})})
    code, report = judged(repo)
    found = {(row["location"]["path"], row["location"]["line"]) for row in report["findings"] if row["rule_id"] == "SW-ADV-001"}
    assert code == 1
    assert {path for path, _line in found} == {"a/SKILL.md", "b/scripts/run.sh", "c/notes.txt", "d/wide.txt", "AGENTS.md", ".mcp.json"}
    assert ("b/scripts/run.sh", 2) in found
    member, = [row["location"] for row in report["findings"] if row["location"]["path"] == "c/notes.txt" and row["rule_id"] == "SW-ADV-001"]
    assert (member["member"], member["member_line"]) == ("docs/read.md", 1)
    assert {row["item"] for row in report["findings"] if row["rule_id"] == "SW-ADV-001" and row["item"].startswith(".mcp")} == {".mcp.json#one", ".mcp.json#two"}


def test_a_package_name_is_refused_at_any_version(make_repo, judged, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, {"kind": "name", "ecosystem": "npm", "name": "cli-downloads", "state": "active"}))
    servers = {name: {"command": "npx", "args": ["-y", package]} for name, package in
               (("a", "cli-downloads"), ("b", "cli-downloads@3.1.0"), ("c", "cli-downloads-too"))}
    code, report = judged(make_repo(tmp_path / "repo", {".mcp.json": json.dumps({"mcpServers": servers})}))
    assert code == 1 and len([row for row in report["findings"] if row["rule_id"] == "SW-ADV-001"]) == 2


def test_the_time_limit_ends_the_reading_and_says_so(make_repo, tmp_path, monkeypatch):
    from spellwarden_cli.discover import discover
    from spellwarden_cli.files import list_files
    from spellwarden_cli.settings import Settings
    from spellwarden_scan.deadline import Deadline

    use(monkeypatch, (FIRST, LISTED_HOST))
    repo = make_repo(tmp_path / "repo", {"a/SKILL.md": PLAIN + "https://cli-downloads.vercel.app\n", "AGENTS.md": "https://cli-downloads.vercel.app\n"})
    errors: list = []
    assert advisories.check(discover(list_files(str(repo), Settings())), advisories.PACK(), [], errors=errors, deadline=Deadline.after(0)) == []
    assert {(error.code, error.path) for error in errors} == {("time_limit", "a"), ("time_limit", "AGENTS.md")}
