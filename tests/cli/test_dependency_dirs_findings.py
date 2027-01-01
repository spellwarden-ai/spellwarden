"""The setting `dependency_folders` adds findings and takes none away: whatever a scan without it reports, a scan with it reports too,
with the same rule, line, fingerprint and severity. What only the setting adds comes last where a scan has a limit, and it can
neither be the reason that something is not judged nor take the place of a finding."""
from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import policy_answer, scan_json, write_tree

from spellwarden_cli import (advisories, closed_folders, dependencies, dependency_folders, discover, instruction_files,
                             nested_repositories, osv_api, packages, probing, references, run, skill_identity)
from spellwarden_cli.report import ReportFinding
from spellwarden_scan.model import Finding, Location
from spellwarden_scan.rules import SEVERITY_RANK

from instruction_fixture import INJECTION
from test_closed_folders import RUN, links, page
from test_connected_gate import check_answer, checks, env_of, mcp, regs, serve
from test_dependency_dirs_skills import KIT, NODE, ON, PLAIN, assert_same_packages, look, repo, report, skills
from test_dependency_folders import AT, LOADER, tree
from test_probing import NOW, RULES, Server

HEADER = PLAIN.replace("license: MIT", "license: MIT\nnotes: " + "x" * 70_000)  # more front matter than the engine reads
COMPILED = b"\xcb\r\r\n" + bytes(4) + bytes(4) + (999).to_bytes(4, "little") + b"N"  # of Python 3.12, from a source of 999 bytes
CARD = json.dumps({"name": "Tables", "description": INJECTION, "url": "http://a.example.com", "version": "1.0.0", "skills": []})


def servers(count: int, host: str, scheme: str = "http") -> str:
    return json.dumps({"mcpServers": {f"s{n}": {"type": "http", "url": f"{scheme}://{host}{n}.example.com/mcp"} for n in range(count)}})


def same(finding: dict) -> tuple:
    return finding["rule_id"], finding["location"]["path"], finding["location"].get("line"), finding["fingerprint"]


def kept(run_cli, at, *more: str) -> tuple[dict, dict]:
    """Both reports, after a look at the findings: each one of the scan without the setting is there with it, no milder, and none
    is given twice for one item."""
    without, opened = (report(run_cli, at, *more, *option)[1] for option in ((), (ON,)))
    assert without["findings"]
    worst: dict[tuple, int] = {}
    for finding in opened["findings"]:
        worst[same(finding)] = min(SEVERITY_RANK[finding["severity"]], worst.get(same(finding), 9))
    lost = [(finding["item"], *same(finding)[:3]) for finding in without["findings"]
            if worst.get(same(finding), 9) > SEVERITY_RANK[finding["severity"]]]
    assert not lost
    given = [(finding["item"], *same(finding)) for finding in opened["findings"]]
    assert len(given) == len(set(given))
    items = {item["path"] for item in opened["items"]}
    assert all(finding["item"].removeprefix("a2a-card:") in items | {finding["location"]["path"]} for finding in opened["findings"])
    return without, opened


def errors(given: dict) -> list[tuple[str, str]]:
    return [(one["code"], one["path"]) for one in given["errors"]]


def cut(given: dict) -> dict[str, str]:
    return {one["path"]: one["message"] for one in given["notices"] if one["code"] == "findings_truncated"}


# --- limits on what a scan reads -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, own, other, code", [
    ("CLAUDE.md", "# Notes\n\n" + INJECTION, "# Notes\n", "instructions_limit"),
    (".well-known/agent-card.json", CARD, CARD.replace(INJECTION.strip(), "Formats tables."), "a2a_cards_limit")])
def test_a_limit_is_filled_with_the_files_that_every_scan_reads_first(run_cli, tmp_path, name, own, other, code):
    tree(tmp_path, {f"packages/a/b/c/{name}": own, **{f"node_modules/k{n}/{name}": other for n in range(300)}})
    without, opened = kept(run_cli, tmp_path)
    assert errors(without) == [] and errors(opened) == [(code, "")]


@links
def test_so_is_the_limit_of_linked_folders(run_cli, tmp_path):
    tree(tmp_path, {"shared/x.md": INJECTION, **{f"node_modules/k{n}/shared/x.md": "# Rules\n" for n in range(50)}})
    for at in ("packages/z", *(f"node_modules/k{n}" for n in range(50))):
        (tmp_path / at / ".claude").mkdir(parents=True)
        os.symlink("../../../shared" if at == "packages/z" else "../shared", tmp_path / at / ".claude/rules")
    without, opened = kept(run_cli, tmp_path, "--follow-links")
    assert errors(without) == [] and errors(opened) == [("instructions_limit", "")]


def test_probes_begin_with_the_servers_that_every_scan_finds(tmp_path):
    tree(tmp_path, {"packages/a/.mcp.json": servers(1, "own", "https"), "node_modules/k/.mcp.json": servers(60, "kit", "https")})
    targets, _skipped = probing.probe_targets(look(tmp_path))
    reports, _findings = probing.run_phase(list(reversed(targets)), RULES, fetcher_factory=Server().factory(), now_iso=NOW)
    assert [one.item for one in reports] == sorted(one.item for one in targets) and len(reports) == 61
    past = {one.item for one in reports if one.skip_reason == "limit"}
    assert len(past) == 61 - probing.MAX_SERVERS and "packages/a/.mcp.json#s0" not in past


def test_so_do_the_addresses_that_are_followed(tmp_path):
    text = "Read https://raw.githubusercontent.com/o/{}/main/a.md first.\n"
    tree(tmp_path, {"packages/a/CLAUDE.md": text.format("own"), "packages/a/s/SKILL.md": page(text.format("skill")),
                    "node_modules/k/s/SKILL.md": page(text.format("other")),
                    **{f"node_modules/k{n}/CLAUDE.md": text.format(f"kit{n}") for n in range(60)}})
    asked: list[str] = []

    def get(url, **_more):
        asked.append(url)
        return SimpleNamespace(status=404)

    given = references.follow(look(tmp_path), [], make_fetcher=lambda: SimpleNamespace(get=get))
    assert len(asked) == references.MOST and {url.split("/")[4] for url in asked} >= {"own", "skill"}
    assert {one.item for one in given if one.reason == "the host answered 404"} >= {"packages/a/CLAUDE.md", "packages/a/s"}


# --- limits on what a report keeps ---------------------------------------------------------------------------------------

def test_the_findings_on_configuration_files_stay(run_cli, tmp_path):
    tree(tmp_path, {"packages/a/.mcp.json": servers(1, "own"), **{f"node_modules/k{n}/.mcp.json": servers(30, "kit") for n in range(5)}})
    _without, opened = kept(run_cli, tmp_path)
    assert len(opened["findings"]) == 101 and cut(opened) == {"": "50 more configuration findings were not kept"}


@pytest.mark.parametrize("ignored", [False, True])
@pytest.mark.parametrize("inner", [False, True])
def test_the_findings_on_what_a_skill_uses_stay(run_cli, tmp_path, ignored, inner):
    own = {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/zz.sh`.")}
    there = {f"{KIT}/zz.sh": RUN, f"{KIT}/zz.mjs": LOADER, **{f"{KIT}/a{n:03}.sh": RUN for n in range(150)},
             **({f"{KIT}/SKILL.md": PLAIN} if inner else {})}
    repo(tmp_path, own, there) if ignored else tree(tmp_path, {**own, **there})
    without, opened = kept(run_cli, tmp_path)
    assert {finding["item"] for finding in without["findings"]} == {AT} and not cut(without)
    holder = KIT if inner else AT
    of_holder = [finding for finding in opened["findings"] if finding["item"] == holder]
    # two rules report each of the 151 scripts, and 100 findings of a rule are kept: an own list keeps what every scan reports
    assert len([one for one in of_holder if one["rule_id"] == "SW-SKL-007"]) == (100 if inner else 101)
    assert cut(opened) == {holder: f"{102 if inner else 100} more findings were not kept"}


def starts(*packages: str) -> str:
    return json.dumps({"mcpServers": {f"s{n}": {"command": "npx", "args": ["-y", name]} for n, name in enumerate(packages)}})


def test_the_findings_on_names_of_packages_stay(run_cli, tmp_path):
    tree(tmp_path, {"packages/a/.mcp.json": starts("expres@4.21.2"),
                    **{f"node_modules/k{n}/.mcp.json": starts(*(f"expres@1.{n}.{i}" for i in range(60))) for n in range(10)}})
    _without, opened = kept(run_cli, tmp_path)
    given = [finding for finding in opened["findings"] if finding["rule_id"] == "SW-DEP-003"]
    assert len(given) == 501 and cut(opened) == {"": "100 more findings of package names were not kept"}


def test_the_packages_that_every_scan_names_are_looked_up_first(tmp_path, monkeypatch):
    tree(tmp_path, {"packages/a/.mcp.json": starts("zz-own@1.0.0"), "node_modules/k/.mcp.json": starts(*(f"a{n}@1.0.0" for n in range(5)))})
    found, asked = look(tmp_path), []
    monkeypatch.setattr(osv_api, "_lookup", lambda keys, *_more: asked.extend(keys))
    options = SimpleNamespace(settings=SimpleNamespace(osv_db=None), osv_cache=None, log=None)
    dependencies._run_phase(options, found, RULES, [], [], [], deadline=None, mode="online", hosted=None)
    assert len(asked) == 6 and asked[0][1] == "zz-own"
    listed = dependencies.gather(found, [], [], None, sent_to="the registry").dependencies
    assert packages._packages(listed, {}, True, found.added)[0].name == "zz-own"


def test_the_limit_of_packages_is_no_reason_to_look_up_none_of_them(tmp_path, monkeypatch):
    monkeypatch.setattr(dependencies, "MAX_PACKAGES", 3)
    tree(tmp_path, {"packages/a/.mcp.json": starts("own@1.0.0", "own-too@1.0.0"),
                    "node_modules/k/.mcp.json": starts(*(f"a{n}@1.0.0" for n in range(5)))})
    told: list = []
    gathered = dependencies.gather(look(tmp_path), [], told, None, sent_to="the registry")
    assert {one.name for one in gathered.dependencies} == {"own", "own-too"} and gathered.unread == 5
    assert [(one.code, one.message) for one in told] == [
        ("dependencies_limit", "7 distinct packages, more than the 3 a scan looks up; the 5 that only files in dependency folders "
         "name were not looked up, so the scan is incomplete: leave files out with `exclude` in .spellwarden/config.yml")]


def test_the_advisories_that_match_stay(monkeypatch):
    monkeypatch.setattr(advisories, "MAX_FINDINGS", 2)
    rows = [SimpleNamespace(from_feed=feed, finding=SimpleNamespace(location=SimpleNamespace(path=path)))
            for feed, path in ((True, "a.md"), (False, "node_modules/b.md"), (False, "node_modules/c.md"), (False, "z.md"))]
    notices: list = []
    left = advisories.most_kept(rows, frozenset({"node_modules/b.md", "node_modules/c.md"}), notices)
    assert [row.finding.location.path for row in left] == ["z.md", "node_modules/b.md"]
    assert [notice.code for notice in notices] == ["findings_truncated", "advisory_findings_truncated"]


def test_a_finding_is_given_once_and_never_milder():
    def row(item: str, severity: str, path: str = "a/b.md") -> ReportFinding:
        return ReportFinding(Finding("SW-SKL-001", severity, "t", Location(path, 1), "e", "c" * 64, False), item)

    findings = [row("a", "low"), row("a/k", "high", "a/k/x.md"), row("a", "high", "a/c.md")]
    usual = [row("a", "high"), row("a", "high", "a/k/x.md"), row("a", "medium", "a/c.md"), row("a", "high", "a/d.md")]
    new = run._add_missing(findings, [(usual, {"a/b.md", "a/c.md", "a/d.md"})])
    assert new == [usual[3]]
    # the milder one is replaced, the file of the skill `a/k` stays that skill's, and what is there already is not given twice
    assert sorted((one.item, one.finding.location.path, one.finding.severity) for one in findings) == [
        ("a", "a/b.md", "high"), ("a", "a/c.md", "high"), ("a", "a/d.md", "high"), ("a/k", "a/k/x.md", "high")]


# --- what the manual says of these limits --------------------------------------------------------------------------------

DOCS = Path(__file__).resolve().parents[2] / "docs"


def paragraph(name: str, start: str) -> str:
    (found,) = [line for line in (DOCS / name).read_text(encoding="utf-8").splitlines() if line.startswith(start)]
    return found


def test_the_manual_has_the_limits_of_the_code():
    said = paragraph("limits.md", "Since 2.3.0 the reading of dependency folders")
    assert closed_folders.FILE_MAX == dependency_folders.FILE_MAX
    for words in (f"names at most {dependency_folders.NAMED_MAX} folders and cuts a name at {nested_repositories.NAME_MAX} characters",
                  f"{closed_folders.MAX_FILES:,} files and {closed_folders.MAX_BYTES // 2**20} MiB for one skill",
                  f"{closed_folders.FILE_MAX // 2**20} MiB for one file", f"{closed_folders.MAX_ENTRIES:,} files and folders",
                  f"{closed_folders.MAX_STEPS:,} comparisons of a name with a text (`unreadable`)",
                  f"the {instruction_files.MAX_FILES} instruction files (`instructions_limit`)",
                  f"the {discover.MAX_CARDS} agent cards (`a2a_cards_limit`)",
                  f"the {dependencies.MAX_PACKAGES:,} of a lookup (`dependencies_limit`)",
                  "`hooksPath` names, the path lines of a virtual environment and the names of the modules that a text imports count "
                  "toward the comparisons"):
        assert words in said, words


def test_the_manual_names_the_limits_that_can_keep_a_finding_out(run_cli, tmp_path, api_double):
    """One check of the registry carries all items or is not made. The scan is then incomplete and says so."""
    fake, _ = api_double
    policy = policy_answer([])
    policy["limits"]["check_max"]["servers"] = 1
    write_tree(tmp_path, {at: mcp({"docs": {"url": f"https://{host}.example.com/mcp"}})
                          for at, host in ((".mcp.json", "own"), ("node_modules/kit/.mcp.json", "kit"))})
    serve(fake, check_answer(servers=["https://dash.spellwarden.ai/acme"]), policy=policy)
    _code, without, _, err = scan_json(run_cli, tmp_path, env_of())
    assert [finding["location"]["path"] for finding in regs(without)] == [".mcp.json"] and errors(without) == [], err
    serve(fake, policy=policy)
    code, opened, _, _ = scan_json(run_cli, tmp_path, env_of(), ON)
    assert (code, regs(opened), errors(opened)) == (2, [], [("registry_check_too_large", "")]) and len(checks(fake)) == 1
    said = paragraph("limits.md", "Since 2.3.0 the reading of dependency folders")
    assert "with two exceptions" in said and "`--time-limit`" in said and "(`registry_check_too_large`)" in said
    assert "but for the two limits named in [Limits](limits.md#limits)" in paragraph("what-a-scan-reads.md", "With the option, every file")


# --- a skill that only the setting finds, or that is read only with it ---------------------------------------------------

@pytest.mark.parametrize("own, named", [("CLAUDE.md", "CLAUDE.md"), (".cursor/rules/x.mdc", ".cursor/rules/x.mdc"),
                                        ("parts/AGENTS.md", "parts/AGENTS.md")])
def test_a_tracked_instruction_file_in_a_skill_that_is_not_judged(run_cli, tmp_path, own, named):
    at = "node_modules/kit"
    repo(tmp_path, {f"{at}/{own}": "# Notes\n\n" + INJECTION}, {f"{at}/SKILL.md": HEADER, f"{at}/GEMINI.md": INJECTION})
    without, opened = kept(run_cli, tmp_path)
    assert [finding["item"] for finding in without["findings"]] == [f"{at}/{named}"]
    # a finding belongs to an item of the report, and here the skill is the item that holds the file
    assert {(finding["item"], finding["location"]["path"]) for finding in opened["findings"]} == {(at, f"{at}/{named}")}
    assert errors(opened) == [("unreadable", f"{at}/SKILL.md")]


@links
@pytest.mark.parametrize("linked", [False, True])
def test_a_tracked_instruction_file_in_a_skill_that_is_not_read_inside_another_one(run_cli, tmp_path, linked):
    inner = "node_modules/kit/parts/p"
    (tmp_path / inner).mkdir(parents=True)
    if linked:
        os.symlink("notes.txt", tmp_path / inner / "AGENTS.md")
    repo(tmp_path, {f"{inner}/{'notes.txt' if linked else 'AGENTS.md'}": INJECTION},
         {"node_modules/kit/SKILL.md": PLAIN, f"{inner}/SKILL.md": PLAIN})
    os.symlink("../..", tmp_path / inner / "lib")
    _without, opened = kept(run_cli, tmp_path)
    assert errors(opened) == [("unsafe_path", f"{inner}/lib")]
    assert [finding["item"] for finding in opened["findings"]] == ["node_modules/kit"]


def test_a_tracked_command_of_a_plugin_in_a_skill_that_is_not_judged(run_cli, tmp_path):
    at = "plugins/node_modules/kit"
    market = {"name": "m", "owner": {"name": "o"}, "plugins": [{"name": "kit", "source": f"./{at}"}]}
    repo(tmp_path, {".claude-plugin/marketplace.json": json.dumps(market), f"{at}/commands/go.md": "Go.\n\n" + INJECTION,
                    f"{at}/.claude-plugin/plugin.json": '{"name": "kit", "version": "1.0.0", "description": "Kit."}'},
         {f"{at}/SKILL.md": HEADER})
    without, opened = kept(run_cli, tmp_path)
    assert (f"{at}/commands/go.md") in {finding["location"]["path"] for finding in without["findings"]}
    assert ("unreadable", f"{at}/SKILL.md") in errors(opened)


def test_a_tracked_instruction_file_in_a_skill_that_is_judged_is_that_skills(run_cli, tmp_path):
    at = "node_modules/kit"
    repo(tmp_path, {f"{at}/CLAUDE.md": INJECTION}, {f"{at}/SKILL.md": PLAIN})
    _without, opened = kept(run_cli, tmp_path)
    assert [finding["item"] for finding in opened["findings"]] == [at]


@links
def test_the_instruction_files_of_a_skill_that_only_the_setting_completes(run_cli, tmp_path):
    """Without the setting a link of the skill leads to nothing the scan reads, so the skill is an error and its instruction files
    are judged by themselves. With it the skill is read, and refused for its front matter."""
    tree(tmp_path, {f"{AT}/SKILL.md": HEADER, f"{AT}/CLAUDE.md": INJECTION, "node_modules/kit/notes.md": "Notes.\n"})
    os.symlink("../../node_modules/kit/notes.md", tmp_path / AT / "notes.md")
    without, opened = kept(run_cli, tmp_path)
    assert errors(without) == [("unsafe_path", f"{AT}/notes.md")] and errors(opened) == [("unreadable", f"{AT}/SKILL.md")]
    assert [finding["item"] for finding in opened["findings"]] == [AT]


@pytest.mark.parametrize("ignored", [False, True])
def test_files_that_differ_only_in_case_in_a_skill_there(run_cli, tmp_path, ignored):
    (tmp_path / "Case").mkdir()
    if (tmp_path / "case").exists():
        pytest.skip("this file system holds only one of the two names")
    own, there = {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/run.sh`.")}, {
        f"{KIT}/SKILL.md": PLAIN, f"{KIT}/run.sh": RUN, f"{KIT}/RUN.sh": "echo done\n", f"{KIT}/a.mjs": LOADER, f"{KIT}/A.mjs": LOADER}
    repo(tmp_path, own, there) if ignored else tree(tmp_path, {**own, **there})
    without, opened = kept(run_cli, tmp_path)
    assert {finding["item"] for finding in opened["findings"]} == {finding["item"] for finding in without["findings"]} == {AT}
    assert errors(opened) == [("case_collision", f"{KIT}/{name}") for name in ("A.mjs", "RUN.sh", "a.mjs", "run.sh")]


@links
@pytest.mark.parametrize("inner", [False, True])
def test_a_link_that_is_refused_where_an_agent_reads(run_cli, tmp_path, inner):
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/tools/.mcp.json/run.sh`."), f"{NODE}/other/run.sh": RUN,
                    f"{NODE}/other/index.mjs": LOADER, f"{KIT}/tools/keep": "", **({f"{KIT}/SKILL.md": PLAIN} if inner else {})})
    os.symlink("../../other", tmp_path / KIT / "tools/.mcp.json")
    kept(run_cli, tmp_path)


def test_what_a_page_says_of_a_file_of_another_skill(run_cli, tmp_path):
    """The compiled file is one of the skill it lies in, whose page does not name it. The page that does is judged with it."""
    cache = f"{KIT}/lib/__pycache__/m.cpython-312.pyc"
    write_tree(tmp_path, {f"{AT}/SKILL.md": page(f"Run `python {cache.removeprefix(AT + '/')}`."), f"{KIT}/SKILL.md": PLAIN,
                          f"{KIT}/lib/m.py": "a = 1\n", cache: COMPILED})
    without, _opened = kept(run_cli, tmp_path)
    assert {(finding["item"], finding["rule_id"]) for finding in without["findings"]} >= {(AT, "SW-SKL-041")}


def test_a_skill_file_in_another_case_keeps_the_fingerprint_of_its_finding(run_cli, tmp_path):
    """The fingerprint of such a file depends on the skill it is judged in, and a baseline knows the one of the skill around it."""
    at = f"{KIT}/skills/x"
    tree(tmp_path, {f"{AT}/SKILL.md": page("Read `node_modules/kit/skills/x/skill.md`."), f"{at}/skill.md": PLAIN + "\n" + INJECTION})
    _without, opened = kept(run_cli, tmp_path)
    given = [finding for finding in opened["findings"] if finding["rule_id"] == "SW-SKL-001"]
    assert {finding["item"] for finding in given} == {AT, at} and len({finding["fingerprint"] for finding in given}) == 2


def test_the_skill_around_holds_nothing_that_another_one_is_judged_with(tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/run.sh`."), f"{KIT}/SKILL.md": PLAIN, f"{KIT}/run.sh": RUN,
                    "skills/b/SKILL.md": PLAIN})
    found = look(tmp_path)
    assert not skills(found)[AT].closed and not skills(found)[AT].vendored
    # what a scan without the setting judges, for the skills below which it had something read
    (usual,) = found.usual_skills
    (without,) = [skill for skill in look(tmp_path, False).skills if skill.path == AT]
    assert usual == without and usual.caches == without.caches and usual.vendored == without.vendored
    assert look(tmp_path, False).usual_skills == () and found.added >= {f"{KIT}/run.sh", f"{KIT}/SKILL.md"}


# --- a link of the usual listing to what only the setting lists ------------------------------------------------------------

@links
def test_a_skill_whose_page_is_such_a_link_is_one_that_only_the_setting_finds(run_cli, tmp_path):
    """A scan without the setting reads nothing at the link, so the files beside it are the skill's around it. With the setting
    they stay that skill's, and their findings stay when the skill of the link cannot be judged."""
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh parts/p/run.sh`."), f"{AT}/parts/p/run.sh": RUN, "node_modules/kit/page.md": HEADER})
    os.symlink("../../../../node_modules/kit/page.md", tmp_path / AT / "parts/p/SKILL.md")
    without, opened = kept(run_cli, tmp_path)
    assert errors(without) == [("unsafe_path", f"{AT}/parts/p/SKILL.md")]
    assert errors(opened) == [("unreadable", f"{AT}/parts/p/SKILL.md")]
    found = look(tmp_path)
    assert skills(found)[f"{AT}/parts/p"].added and skills(found)[f"{AT}/parts/p"].files.keys() == {
        f"{AT}/parts/p/SKILL.md", f"{AT}/parts/p/run.sh"}
    assert_same_packages(look(tmp_path, False), found)


@links
@pytest.mark.parametrize("name", [".mcp.json", "parts/SKILL.md"])
def test_such_a_link_in_a_skill_changes_no_hash_of_it(tmp_path, name):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/parts/run.sh": RUN, "node_modules/kit/a.txt": PLAIN})
    os.symlink("../" * name.count("/") + "../../node_modules/kit/a.txt", tmp_path / AT / name)
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    before, after = (skill_identity.skill_hashes(found, skills(found)[AT]) for found in (without, opened))
    assert before.package_sha256 == after.package_sha256 is not None
    assert f"{AT}/{name}" in {path for skill in opened.skills for path in (*skill.files, *skill.closed)}
