"""With the setting `dependency_folders` every file of a skill's `node_modules`, `.venv` and `venv` is judged with the skill and enters
no hash: the package of a skill that a scan without the setting finds is the same with it. A skill that only the setting finds has
the package its files would have in a folder of any other name."""
from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from conftest import write_tree

from spellwarden_cli import closed_folders, dependency_folders, discover, files, nested_repositories, run
from spellwarden_cli.discover import Discovery, SkillPackage
from spellwarden_cli.report import ReportFinding
from spellwarden_cli.settings import Settings
from spellwarden_cli.skill_identity import skill_hashes
from spellwarden_scan import RuleSet
from spellwarden_scan.deadline import Deadline
from spellwarden_scan.model import Finding, Location

from instruction_fixture import INJECTION
from test_closed_folders import RUN, links, page, scan
from test_dependency_folders import AT, LOADER, git, tree

ON = "--dependency-folders"
NODE = f"{AT}/node_modules"
PLAIN = page("Formats tables.")
IGNORE = "node_modules\n.venv\nvenv/\n"
ELEVEN_MIB = 11 * 2**20
# what a skill's hash, its lock entry and its identity are made of
PACKAGE = ("path", "name", "files", "links", "directories", "own", "targets", "variant", "nested", "executable", "plugin")


def look(root, on: bool = True, *, exclude: tuple[str, ...] = (), **more) -> Discovery:
    """What a scan finds, with the setting or without it."""
    settings = Settings(dependency_folders=on, exclude=exclude)
    given = {"vendored": lambda path: files.selected(path, settings),
             "vendored_folder": lambda path: nested_repositories.left_out(path, settings), **more}
    found = discover.discover(files.list_files(str(root), settings), **given)
    assert [skill.path for skill in found.skills] == sorted(skill.path for skill in found.skills)
    return found


def skills(found: Discovery) -> dict[str, SkillPackage]:
    return {skill.path: skill for skill in found.skills}


def package(skill: SkillPackage) -> dict[str, object]:
    return {name: getattr(skill, name) for name in PACKAGE}


def assert_same_packages(without: Discovery, opened: Discovery) -> None:
    """Every skill and every plugin directory that is found without the setting has the same package with it."""
    after = skills(opened)
    for path, skill in skills(without).items():
        assert package(after[path]) == package(skill) and not after[path].added
    kept = {plugin.path: plugin for plugin in opened.plugin_dirs}
    for plugin in without.plugin_dirs:
        assert (kept[plugin.path].files, kept[plugin.path].links, kept[plugin.path].own) == (plugin.files, plugin.links, plugin.own)


def repo(at, content: dict[str, str], ignored: dict[str, str] | None = None) -> None:
    """A git work tree that tracks `content` and ignores whatever else lies in a dependency folder, as `ignored` does."""
    tree(at, {".gitignore": IGNORE, **content})
    git(at, "init", "-q", ".")
    git(at, "add", "-A", "-f")
    git(at, "commit", "-q", "-m", "one")
    tree(at, ignored or {})


def report(run_cli, at, *more: str) -> tuple[int, dict]:
    code, out, _err = run_cli(["scan", str(at), "--format", "json", "--no-telemetry", *more])
    return code, json.loads(out)


def rows(run_cli, at, *more: str) -> list[tuple[str, str, str]]:
    """Every finding as `(item, path, rule)`. None is given twice for one item."""
    given = [(f["item"], f["location"]["path"], f["rule_id"], f["location"]["line"], f["fingerprint"])
             for f in report(run_cli, at, *more)[1]["findings"]]
    assert len(given) == len(set(given))
    return sorted(row[:3] for row in given)


def sparse(at, name: str, head: bytes = b"") -> None:
    place = os.path.join(str(at), *name.split("/"))
    os.makedirs(os.path.dirname(place), exist_ok=True)
    with open(place, "wb") as handle:
        handle.write(head)
        handle.truncate(ELEVEN_MIB)


def test_the_mark_of_an_added_file():
    found = SkillPackage(path="skills/a", name="a", files={})
    assert found.added is False
    for path in ("skills/a/node_modules/x.sh", "skills/a/run.sh", "skills/a/venv"):
        assert found.is_added_file(path) and found.is_added_file(path, link=True)
    only = SkillPackage(path="node_modules/kit", name="kit", files={}, added=True)
    for path in ("node_modules/kit/run.sh", "node_modules/kit/a/b.sh", "node_modules/kit/venv", "node_modules/kit/a/.venv",
                 "node_modules/kit/Node_Modules/x.sh", "node_modules/kit/node_modules.d/x.sh"):
        assert not only.is_added_file(path), path
    for path in ("node_modules/kit/node_modules/x.sh", "node_modules/kit/a/.venv/b/x.sh", "node_modules/kit/venv/x.sh"):
        assert only.is_added_file(path) and only.is_added_file(path, link=True), path
    assert only.is_added_file("node_modules/kit/venv", link=True) and only.is_added_file("node_modules/kit/a/.venv", link=True)
    assert not only.is_added_file("node_modules/kit/run.sh", link=True)
    top = SkillPackage(path=".", name=".", files={}, added=True)
    assert not top.is_added_file("run.sh") and top.is_added_file("node_modules/x.sh") and top.is_added_file("venv", link=True)
    assert SkillPackage(path=".", name=".", files={}).is_added_file("run.sh")


@pytest.mark.parametrize("ignored", [False, True])
def test_the_files_of_an_opened_folder_are_judged_and_are_no_members(run_cli, tmp_path, ignored):
    own = {f"{AT}/SKILL.md": PLAIN, f"{AT}/a.py": "print(1)\n", f"{AT}/sub/SKILL.md": PLAIN}
    there = {f"{NODE}/kit/deep/down/x.sh": RUN, f"{AT}/scripts/.venv/lib/y.sh": RUN, f"{AT}/venv/z.txt": "z\n"}
    if ignored:
        repo(tmp_path, own, there)
    else:
        tree(tmp_path, {**own, **there})
    if sys.platform != "win32":
        (tmp_path / NODE / "kit/deep/down/x.sh").chmod(0o755)
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    skill = skills(opened)[AT]
    assert skill.files.keys() == {f"{AT}/SKILL.md", f"{AT}/a.py"} and skill.nested == (f"{AT}/sub",)
    assert skill.closed == there.keys() and {path: text.encode() for path, text in there.items()} == dict(skill.caches)
    assert not skill.executable and all(skill.is_added_file(path) for path in there)
    scripts = {path for path in there if path.endswith(".sh")}
    assert scan(run_cli, tmp_path, ON) == (1, scripts, {}, [])
    code, found, notices, errors = scan(run_cli, tmp_path)
    assert (code, found, errors) == (0, set(), []) and notices.keys() == {NODE, f"{AT}/scripts/.venv", f"{AT}/venv"}


@links
def test_a_link_of_an_opened_folder_is_no_member(tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/a.sh": "echo a\n", f"{NODE}/kit/x.sh": RUN, f"{NODE}/.bin/keep": ""})
    os.symlink("a.sh", tmp_path / AT / "b.sh")
    os.symlink("../kit/x.sh", tmp_path / NODE / ".bin/x")
    os.symlink("../kit", tmp_path / NODE / ".bin/kit")
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    skill = skills(opened)[AT]
    assert skill.targets == {f"{AT}/a.sh"} and not skill.links and not skill.directories
    assert skill.closed == {f"{NODE}/kit/x.sh", f"{NODE}/.bin/keep"}


@links
def test_a_followed_link_has_the_mark_of_its_link(tmp_path):
    tree(tmp_path, {"node_modules/kit/mcp.txt": '{"mcpServers": {}}', "node_modules/kit/keep": "", "conf/keep": ""})
    os.symlink("mcp.txt", tmp_path / "node_modules/kit/.mcp.json")
    os.symlink("../node_modules/kit/mcp.txt", tmp_path / "conf/.mcp.json")
    builder = discover._Builder(files.list_files(str(tmp_path), Settings(dependency_folders=True)))
    marks = {}
    for path in ("node_modules/kit/.mcp.json", "conf/.mcp.json"):
        assert builder.follow(path)
        marks[path] = builder.entries[path].added
    assert marks == {"node_modules/kit/.mcp.json": True, "conf/.mcp.json": False}


def test_a_file_beside_a_tracked_skill_file_is_judged_and_no_member(run_cli, tmp_path):
    at = "node_modules/kit/skills/x"
    repo(tmp_path, {f"{at}/SKILL.md": PLAIN, f"{at}/own.py": "print(1)\n"}, {f"{at}/run.sh": RUN, f"{at}/venv/y.sh": RUN})
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    skill = skills(opened)[at]
    assert skill.files.keys() == {f"{at}/SKILL.md", f"{at}/own.py"} and skill.closed == {f"{at}/run.sh", f"{at}/venv/y.sh"}
    assert scan(run_cli, tmp_path, ON) == (1, {f"{at}/run.sh", f"{at}/venv/y.sh"}, {}, [])


@pytest.mark.parametrize("ignored", [False, True])
def test_a_skill_that_only_lies_in_an_opened_folder_has_its_own_files(run_cli, tmp_path, ignored):
    """Compared with the same files in a folder of another name."""
    inside = {"SKILL.md": page("Run `sh run.sh`."), "run.sh": RUN, "scripts/a.py": "print(1)\n", "venv": "a plain file\n",
              "parts/p/SKILL.md": PLAIN, "parts/p/p.sh": RUN}
    packages = {"node_modules/y.js": "let y = 1;\n", "node_modules/z.sh": RUN, "scripts/.venv/w.sh": RUN}
    found, there, usual = {}, "node_modules/kit/skills/x", "packages/kit/skills/x"
    for at in (there, usual):
        root = tmp_path / at.split("/")[0].strip("_")
        own = {f"{at}/{name}": text for name, text in inside.items()}
        rest = {f"{at}/{name}": text for name, text in packages.items()}
        if ignored:
            repo(root, {"README.md": "x\n", **(own if at == usual else {})}, {**(own if at == there else {}), **rest})
        else:
            tree(root, {**own, **rest})
        if sys.platform != "win32":
            (root / at / "run.sh").chmod(0o755)
            if ignored and at == usual:
                git(root, "commit", "-q", "-a", "-m", "executable")
        held = skills(look(root))
        assert held.keys() == {at, f"{at}/parts/p"}
        skill = held[at]
        inner = {name: {path.removeprefix(at + "/") for path in getattr(skill, name)}
                 for name in ("files", "closed", "executable", "nested", "caches", "vendored")}
        code, given = report(run_cli, root, ON)
        judged = sorted((f["item"].removeprefix(at), f["location"]["path"].removeprefix(at), f["rule_id"]) for f in given["findings"])
        found[at] = inner, code, judged, [(e["code"], e["path"]) for e in given["errors"]]
        assert skill.added is (at == there)
    assert found[there] == found[usual]
    inner, code, judged, errors = found[there]
    assert inner["files"] == {"SKILL.md", "run.sh", "scripts/a.py", "venv"} and inner["closed"] == packages.keys()
    assert inner["nested"] == {"parts/p"} and (code, errors) == (1, [])
    assert {path for _item, path, _rule in judged} >= {"/run.sh", "/parts/p/p.sh", "/node_modules/z.sh", "/scripts/.venv/w.sh"}
    assert look(tmp_path / "node_modules", False).skills == ()


@links
def test_the_links_of_a_skill_that_lies_there(tmp_path):
    kept = {}
    for at in ("node_modules/kit", "packages/kit"):
        root = tmp_path / at.split("/")[0]
        tree(root, {f"{at}/SKILL.md": PLAIN, f"{at}/run.sh": RUN, "other/keep": "", f"{at}/lib/keep": ""})
        os.symlink("run.sh", root / at / "also.sh")
        os.symlink("../../../other", root / at / "lib/venv")  # called like a dependency folder, so it is no member
        skill = skills(look(root))[at]
        kept[at] = ({path.removeprefix(at): content for path, content in skill.files.items()},
                    {path.removeprefix(at) for path in skill.targets}, dict(skill.links))
        assert skill.files[f"{at}/also.sh"] == RUN.encode()
    assert kept["node_modules/kit"] == kept["packages/kit"]


def test_a_skill_inside_the_packages_of_another_is_judged_once(run_cli, tmp_path):
    inner, text = f"{NODE}/k/skills/y", page("Run `sh node_modules/k/skills/y/run.sh`.")
    repo(tmp_path, {f"{AT}/SKILL.md": text, f"{AT}/sub/SKILL.md": PLAIN, f"{NODE}/tracked/SKILL.md": PLAIN,
                    f"{NODE}/tracked/t.sh": RUN},
         {f"{inner}/SKILL.md": PLAIN, f"{inner}/run.sh": RUN, f"{inner}/p.mjs": LOADER, f"{inner}/parts/z/SKILL.md": PLAIN,
          f"{inner}/parts/z/z.sh": RUN, f"{inner}/node_modules/w/SKILL.md": PLAIN, f"{inner}/node_modules/w/w.sh": RUN,
          f"{inner}/__pycache__/odd.sh": RUN})
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    found = skills(opened)
    assert found.keys() == {AT, f"{AT}/sub", f"{NODE}/tracked", inner, f"{inner}/parts/z", f"{inner}/node_modules/w"}
    assert found[AT].nested == (f"{NODE}/tracked", f"{AT}/sub") and found[inner].nested == (f"{inner}/parts/z",)
    assert not found[AT].closed and not found[AT].caches and not found[AT].vendored
    given = {(item, path) for item, path, _rule in rows(run_cli, tmp_path, ON)}
    assert len(given) == 6 and {path: item for item, path in given} == {
        f"{NODE}/tracked/t.sh": f"{NODE}/tracked", f"{inner}/run.sh": inner, f"{inner}/p.mjs": inner,
        f"{inner}/__pycache__/odd.sh": inner, f"{inner}/parts/z/z.sh": f"{inner}/parts/z",
        f"{inner}/node_modules/w/w.sh": f"{inner}/node_modules/w"}


@pytest.mark.parametrize("outer, inner", [(AT, f"{NODE}/k/skills/y"), ("node_modules/kit", "node_modules/kit/sub")])
def test_a_tracked_file_stays_in_the_package_it_was_in(run_cli, tmp_path, outer, inner):
    """The file lies beside a skill file that git ignores, and is in the packages of both skills. The skill around it has its findings,
    each once and as a scan without the setting gives them; the verdict on the other one counts them too."""
    repo(tmp_path, {f"{outer}/SKILL.md": PLAIN, f"{inner}/run.sh": RUN}, {f"{inner}/SKILL.md": PLAIN, f"{inner}/more.sh": RUN})
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    before, skill, other = skills(without)[outer], skills(opened)[outer], skills(opened)[inner]
    assert skill.files.keys() == {f"{outer}/SKILL.md", f"{inner}/run.sh"} and skill.nested == ()
    assert skill_hashes(replace(opened, skills=(skill,)), skill) == skill_hashes(without, before)
    assert other.added and other.files.keys() == {f"{inner}/SKILL.md", f"{inner}/run.sh", f"{inner}/more.sh"}
    assert not skill.closed and not other.closed
    known, given = rows(run_cli, tmp_path), rows(run_cli, tmp_path, ON)
    assert [row for row in given if row[0] == outer] == known and {row[1] for row in known} == {f"{inner}/run.sh"}
    assert {row[1] for row in given if row[0] == inner} == {f"{inner}/more.sh"}
    before, after = report(run_cli, tmp_path)[1], report(run_cli, tmp_path, ON)[1]
    prints = [f["fingerprint"] for f in after["findings"]]
    assert len(prints) == len(set(prints)) and {f["fingerprint"] for f in before["findings"]} < set(prints)
    os.unlink(tmp_path / inner / "more.sh")
    after = report(run_cli, tmp_path, ON)[1]
    assert [f["item"] for f in after["findings"]] == [outer] * len(known)
    verdicts = {one["skill"]: (one["verdict"], one["rules"]) for one in after["verdicts"]}
    assert verdicts[outer] == verdicts[inner] and verdicts[inner][1]


def test_only_the_same_finding_of_the_skill_around_a_file_takes_a_row_away():
    around = SkillPackage(path=AT, name="demo", files={f"{AT}/a.sh": b"", f"{NODE}/k/a.sh": b"", f"{NODE}/k/a.zip": b""})
    inner = SkillPackage(path=f"{NODE}/k", name="k", files={f"{NODE}/k/a.sh": b""}, added=True)
    beside = SkillPackage(path="skills/other", name="other", files={f"{NODE}/k/a.sh": b""})
    found = SimpleNamespace(skills=(around, inner, beside))

    def row(item: str, path: str = f"{NODE}/k/a.sh", line: int | None = 1, rule: str = "SW-SKL-007", fingerprint: str = "f", **more) -> ReportFinding:
        return ReportFinding(Finding(rule_id=rule, severity=more.pop("severity", "high"), title="t", location=Location(path=path, line=line, **more),
                                     evidence="e", fingerprint=fingerprint), item)

    first, second = row(AT), row(inner.path)
    assert run.one_row_each(found, [second, first]) == ([first], {run._same(first.finding): [inner.path]})
    assert run.with_every_row([first], {run._same(first.finding): [inner.path]}) == [first, second]
    members = [row(AT, f"{NODE}/k/a.zip", None, member="x.sh"), row(inner.path, f"{NODE}/k/a.zip", None, member="x.sh"),
               row(inner.path, f"{NODE}/k/a.zip", None, member="y.sh")]
    assert run.one_row_each(found, members)[0] == [members[0], members[2]]
    for rows in ([second], [first], [first, row(inner.path, line=2)], [first, row(inner.path, rule="SW-SKL-019")], [first, row(inner.path, fingerprint="g")],
                 [first, row(beside.path)], [row(beside.path), second], [row(AT, severity="medium"), second], [first, first],
                 [row(AT, f"{NODE}/k/b.sh"), row(inner.path, f"{NODE}/k/b.sh")]):  # a file that is not in the package around it
        assert run.one_row_each(found, rows) == (rows, {})


def test_the_limits_of_a_package_count_its_members(tmp_path):
    many = {f"d/{n}.txt": "x" for n in range(1_998)}
    for at, there in ((AT, f"{NODE}/kit"), ("node_modules/kit", "node_modules/kit/node_modules/dep")):
        root = tmp_path / at.replace("/", "-")
        write_tree(root, {f"{at}/SKILL.md": PLAIN, **{f"{at}/{name}": text for name, text in many.items()},
                          **{f"{there}/{n}.txt": "x" for n in range(500)}})
        found = look(root)
        assert (len(skills(found)[at].files), len(skills(found)[at].closed), found.errors) == (1_999, 500, ())
        write_tree(root, {f"{at}/e/{n}.txt": "x" for n in range(2)})
        assert [(error.code, error.path) for error in look(root).errors] == [("package_too_large", at)]


def test_too_many_files_make_the_scan_incomplete_and_keep_the_findings(run_cli, tmp_path):
    own = {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/zz.sh`."), f"{AT}/run.sh": RUN}
    write_tree(tmp_path, {**own, **{f"{NODE}/kit/{n:04}.txt": "x" for n in range(1_999)},
                          f"{NODE}/kit/zz.sh": RUN, f"{NODE}/kit/zzz.mjs": LOADER})
    code, given = report(run_cli, tmp_path, ON)
    found = {(f["location"]["path"], f["rule_id"]) for f in given["findings"]}
    assert {path for path, _rule in found} >= {f"{AT}/run.sh", f"{NODE}/kit/zz.sh"} and (f"{NODE}/kit/zzz.mjs", "SW-SKL-004") in found
    (error,) = given["errors"]
    assert (code, error["code"], error["path"]) == (2, "unreadable", NODE) and "`exclude`" in error["message"]
    assert not [notice for notice in given["notices"] if notice["code"] == "dependency_folder"]


KIT = f"{NODE}/kit"
USES = page("Run `sh node_modules/kit/run.sh`.")
SKILL_OF_KIT = {f"{KIT}/SKILL.md": PLAIN, f"{KIT}/run.sh": RUN, f"{KIT}/index.mjs": LOADER}


def _no_target(root) -> None:
    os.symlink("missing.md", root / KIT / "ref.md")


def _many(root) -> None:
    write_tree(root, {f"{KIT}/data/{n}.txt": "x" for n in range(2_001)})


def _many_compiled(root) -> None:
    write_tree(root, {f"{KIT}/__pycache__/m{n}.cpython-312.pyc": "" for n in range(2_001)})


def _front_matter(root) -> None:
    tree(root, {f"{KIT}/SKILL.md": PLAIN.replace("license: MIT", "license: MIT\nnotes: " + "x" * 70_000)})


@pytest.mark.parametrize("ignored", [False, True])
@pytest.mark.parametrize("spoil, error", [
    pytest.param(_no_target, ("unsafe_path", f"{KIT}/ref.md"), marks=links), (_many, ("package_too_large", KIT)),
    (_many_compiled, ("package_too_large", KIT)), (_front_matter, ("unreadable", f"{KIT}/SKILL.md"))])
def test_a_skill_there_that_is_not_judged_costs_the_skill_around_it_no_finding(run_cli, tmp_path, spoil, error, ignored):
    own = {f"{AT}/SKILL.md": USES, f"{AT}/own.sh": RUN}
    repo(tmp_path, own, SKILL_OF_KIT) if ignored else tree(tmp_path, {**own, **SKILL_OF_KIT})
    spoil(tmp_path)
    without = rows(run_cli, tmp_path)
    assert {(AT, f"{KIT}/run.sh", "SW-SKL-007"), (AT, f"{KIT}/index.mjs", "SW-SKL-004")} <= {*without}
    code, given = report(run_cli, tmp_path, ON)
    assert (code, [(one["code"], one["path"]) for one in given["errors"]]) == (2, [error])
    assert [row for row in rows(run_cli, tmp_path, ON) if row[0] == AT] == without
    assert_same_packages(look(tmp_path, False), look(tmp_path))


def test_a_skill_there_that_is_judged_has_its_findings_alone(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": USES, **SKILL_OF_KIT})
    given = rows(run_cli, tmp_path, ON)
    assert {(KIT, f"{KIT}/run.sh", "SW-SKL-007"), (KIT, f"{KIT}/index.mjs", "SW-SKL-004")} <= {*given}
    assert {item for item, _path, _rule in given} == {KIT}


@links
def test_a_skill_there_that_is_not_judged_inside_one_that_is(run_cli, tmp_path):
    """Each file is judged with the innermost skill that holds it and is judged, or with the skill around them all."""
    inner = f"{KIT}/parts/p"
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/parts/p/run.sh` and `sh node_modules/kit/run.sh`."), **SKILL_OF_KIT,
                    f"{inner}/SKILL.md": PLAIN, f"{inner}/run.sh": RUN, f"{inner}/index.mjs": LOADER, f"{inner}/more/q/SKILL.md": PLAIN,
                    f"{inner}/more/q/index.mjs": LOADER})
    os.symlink("missing.md", tmp_path / inner / "ref.md")
    given = {path: item for item, path, rule in rows(run_cli, tmp_path, ON) if rule in ("SW-SKL-004", "SW-SKL-007")}
    assert given == {f"{KIT}/run.sh": KIT, f"{KIT}/index.mjs": KIT, f"{inner}/run.sh": AT, f"{inner}/index.mjs": AT,
                     f"{inner}/more/q/index.mjs": f"{inner}/more/q"}


def test_a_skill_there_that_is_read_in_part_costs_the_skill_around_it_no_finding(run_cli, tmp_path):
    named = f"{KIT}/node_modules/dep/zz.txt"
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/node_modules/dep/zz.txt`."), f"{KIT}/SKILL.md": PLAIN, named: RUN})
    write_tree(tmp_path, {f"{KIT}/node_modules/dep/{n}.txt": "x" for n in range(2_001)})
    without = rows(run_cli, tmp_path)
    assert (AT, named, "SW-SKL-007") in without
    code, given = report(run_cli, tmp_path, ON)
    assert (code, [(one["code"], one["path"]) for one in given["errors"]]) == (2, [("unreadable", f"{KIT}/node_modules")])
    assert [row for row in rows(run_cli, tmp_path, ON) if row[0] == AT] == without


@pytest.mark.parametrize("at", [f"{NODE}/other", f"{KIT}/node_modules/other"])
def test_files_that_no_rule_can_read_cost_the_skill_around_them_no_finding(run_cli, tmp_path, at):
    """Compiled files of a Python that the scanner does not know. After five of them the files of such a folder are not judged."""
    tree(tmp_path, {f"{AT}/SKILL.md": page(f"Run `sh {at.removeprefix(AT + '/')}/run.txt`."), f"{at}/run.txt": RUN, f"{at}/index.mjs": LOADER,
                    **({f"{KIT}/SKILL.md": PLAIN} if at.startswith(KIT) else {})})
    for number in range(7):
        (tmp_path / at / f"m{number}.pyc").write_bytes(b"\x99\x0f\r\n" + bytes(60))
    without = rows(run_cli, tmp_path)
    assert {(AT, f"{at}/run.txt", "SW-SKL-007"), (AT, f"{at}/index.mjs", "SW-SKL-004")} <= {*without}
    for more in ((), ("--time-limit", "600")):
        code, given = report(run_cli, tmp_path, ON, *more)
        assert code == 2 and {one["path"] for one in given["errors"]} == {
            *(f"{at}/m{number}.pyc" for number in range(5)), KIT if at.startswith(KIT) else AT}
        assert [row for row in rows(run_cli, tmp_path, ON, *more) if row[0] == AT] == without


@links
def test_a_skill_at_the_top_of_a_work_tree_around_one_that_is_not_judged(run_cli, tmp_path):
    repo(tmp_path, {"SKILL.md": USES}, {"node_modules/kit/SKILL.md": PLAIN, "node_modules/kit/run.sh": RUN})
    os.symlink("missing.md", tmp_path / "node_modules/kit/ref.md")
    without = rows(run_cli, tmp_path)
    assert (".", "node_modules/kit/run.sh", "SW-SKL-007") in without and rows(run_cli, tmp_path, ON) == without


@pytest.mark.parametrize("spoil", [pytest.param(_no_target, marks=links), _front_matter])
def test_a_time_limit_leaves_what_the_skill_around_it_uses(run_cli, tmp_path, spoil):
    tree(tmp_path, {f"{AT}/SKILL.md": USES, **SKILL_OF_KIT})
    spoil(tmp_path)
    assert [row for row in rows(run_cli, tmp_path, ON, "--time-limit", "600") if row[0] == AT] == rows(run_cli, tmp_path)


@pytest.mark.parametrize("at, there", [(AT, f"{NODE}/kit"), ("node_modules/kit", "node_modules/kit")])
def test_too_many_compiled_files_do_too(run_cli, tmp_path, at, there):
    repo(tmp_path, {f"{at}/SKILL.md": PLAIN, f"{at}/run.sh": RUN})
    write_tree(tmp_path, {f"{there}/__pycache__/m{n}.cpython-312.pyc": "" for n in range(2_001)})
    code, found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert code == 2 and f"{at}/run.sh" in found
    assert errors == [("unreadable", NODE if at == AT else at)]
    assert_same_packages(look(tmp_path, False), look(tmp_path))


def test_compiled_files_that_are_no_part_of_a_package_folder_count_as_before(tmp_path):
    """Those beside the skill's own sources have limits of their own; those of a package count with its other files."""
    names = [f"{AT}/__pycache__/m.cpython-312.pyc", f"{NODE}/kit/__pycache__/m.cpython-312.pyc"]
    repo(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/m.py": "m = 1\n"}, {name: "x" for name in names})
    git(tmp_path, "config", "core.excludesFile", "")
    skill = skills(look(tmp_path))[AT]
    assert skill.closed == {names[1]}
    assert skills(look(tmp_path, False))[AT].caches.keys() == skill.caches.keys() - skill.closed


def test_a_large_file_has_one_error(run_cli, tmp_path):
    names = [f"{NODE}/kit/big.bin", f"{NODE}/kit/notes.docx", f"{NODE}/kit/__pycache__/m.cpython-312.pyc", f"{NODE}/kit/m.pyc"]
    tree(tmp_path, {f"{AT}/SKILL.md": page("Read " + ", ".join(f"`{name.removeprefix(AT + '/')}`" for name in names) + "."),
                    f"{AT}/run.sh": RUN, f"{NODE}/kit/x.sh": RUN})
    for name in names:
        sparse(tmp_path, name, b"PK\x03\x04" if name.endswith(".docx") else b"")
    code, found, notices, errors = scan(run_cli, tmp_path, ON)
    assert (code, found, notices) == (2, {f"{AT}/run.sh", f"{NODE}/kit/x.sh"}, {})
    assert sorted(errors) == sorted(("unreadable", name) for name in names)
    assert skills(look(tmp_path))[AT].closed == {f"{NODE}/kit/x.sh"}


def test_a_large_file_of_a_skill_that_lies_there_is_what_it_is_anywhere(run_cli, tmp_path):
    given = {}
    for at in ("node_modules/kit", "packages/kit"):
        root = tmp_path / at.split("/")[0]
        tree(root, {f"{at}/SKILL.md": PLAIN, f"{at}/run.sh": RUN})
        for name in ("big.bin", "notes.docx"):
            sparse(root, f"{at}/{name}", b"PK\x03\x04" if name.endswith(".docx") else b"")
        code, found, _notices, errors = scan(run_cli, root, ON)
        given[at] = code, {path.removeprefix(at) for path in found}, sorted((kind, path.removeprefix(at)) for kind, path in errors)
    assert given["node_modules/kit"] == given["packages/kit"] and given["packages/kit"][0] == 2


def test_a_large_compiled_file_of_an_inner_skill_is_said_once(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/run.sh": RUN, f"{NODE}/k/SKILL.md": PLAIN})
    sparse(tmp_path, f"{NODE}/k/__pycache__/m.cpython-312.pyc")
    code, found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert (code, found, errors) == (2, {f"{AT}/run.sh"}, [("unreadable", f"{NODE}/k/__pycache__/m.cpython-312.pyc")])


def test_what_the_settings_leave_out_is_not_judged(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/x.sh`."), f"{NODE}/kit/x.sh": RUN, f"{NODE}/kit/x.mjs": LOADER,
                    f"{NODE}/kit/y.sh": RUN, f"{NODE}/out/z.sh": RUN, f"{NODE}/out/z.mjs": LOADER})
    exclude = (f"{NODE}/kit/x.*", f"{NODE}/out/**")
    tree(tmp_path, {".spellwarden/config.yml": f"version: 1\nexclude: {json.dumps(exclude)}\n"})
    skill = skills(look(tmp_path, exclude=exclude))[AT]
    assert {*skill.files, *skill.caches, *skill.vendored} == {f"{AT}/SKILL.md", f"{NODE}/kit/y.sh"}
    assert scan(run_cli, tmp_path, ON) == (1, {f"{NODE}/kit/y.sh"}, {}, [])


def test_an_instruction_file_there_is_read_as_markdown(run_cli, tmp_path):
    rule = "node_modules/kit/.cursor/rules/x.mdc"
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/{rule}": "# Rules\n\n" + INJECTION, f"{NODE}/kit/CLAUDE.md": "# Kit\n",
                    f"{NODE}/kit/notes.txt": "x\n", rule: "# Rules\n\n" + INJECTION})
    found = look(tmp_path)
    assert skills(found)[AT].markdown == {f"{AT}/{rule}", f"{NODE}/kit/CLAUDE.md"}
    assert [(item.kind, item.path) for item in found.items] == [("instructions", rule), ("skill", AT)]
    given = rows(run_cli, tmp_path, ON)
    assert [(item, path) for item, path, _rule in given if path.endswith(".mdc")] == [(rule, rule), (AT, f"{AT}/{rule}")]
    assert rows(run_cli, tmp_path) == [] and skills(look(tmp_path, instructions=False))[AT].markdown == frozenset()


def test_what_a_page_names_in_a_closed_folder_is_read_as_before(tmp_path):
    """Without the setting a rule file that the page names is judged as the text it is."""
    tree(tmp_path, {f"{AT}/SKILL.md": page("Read `node_modules/kit/.cursor/rules/x.mdc`."), f"{NODE}/kit/.cursor/rules/x.mdc": "x\n"})
    (skill,) = look(tmp_path, False).skills
    assert skill.closed == {f"{NODE}/kit/.cursor/rules/x.mdc"} and not skill.markdown


@links
def test_a_payload_behind_a_link_of_an_inner_skill_is_that_skills(run_cli, tmp_path):
    inner = f"{NODE}/k"
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{inner}/SKILL.md": PLAIN, f"{inner}/node_modules/other/a.js": "let a = 1;\n",
                    "vendor/kit/index.mjs": LOADER})
    os.symlink("../../../../../vendor/kit", tmp_path / inner / "node_modules/kit")
    given = {item for item, path, _rule in rows(run_cli, tmp_path, ON) if path == f"{inner}/node_modules/kit/index.mjs"}
    assert given == {inner}


@links
def test_a_payload_behind_a_link_is_still_found(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{NODE}/other/a.js": "let a = 1;\n", "vendor/kit/index.mjs": LOADER})
    os.symlink("../../../vendor/kit", tmp_path / NODE / "kit")
    for more in ((), (ON,)):
        assert (AT, f"{NODE}/kit/index.mjs", "SW-SKL-004") in rows(run_cli, tmp_path, *more)


def test_a_skill_at_the_top_of_a_work_tree(run_cli, tmp_path):
    large = ("word " * 200 + "\n") * 1_100  # over 1 MiB, which is not judged there without the setting
    repo(tmp_path, {"SKILL.md": page("Uses `node_modules/kit/large.txt`."), "a.py": "print(1)\n"},
         {"node_modules/kit/x.sh": RUN, "node_modules/kit/large.txt": large, "node_modules/kit/node_modules/dep/y.sh": RUN,
          "node_modules/kit/__pycache__/m.cpython-312.pyc": ""})
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    there = {"node_modules/kit/x.sh", "node_modules/kit/large.txt", "node_modules/kit/node_modules/dep/y.sh",
             "node_modules/kit/__pycache__/m.cpython-312.pyc"}
    assert skills(opened)["."].closed == there
    code, found, notices, errors = scan(run_cli, tmp_path, ON)
    assert (code, notices, errors) == (1, {}, []) and found >= {path for path in there if path.endswith(".sh")}
    code, found, notices, errors = scan(run_cli, tmp_path)
    assert (code, found, errors) == (0, set(), []) and "not in git: not read" in notices["node_modules"]


@links
def test_a_linked_folder_is_judged_by_every_rule_only_with_the_setting(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, "vendor/kit/index.mjs": LOADER, "vendor/kit/x.sh": RUN})
    os.symlink("../../vendor", tmp_path / NODE)
    assert_same_packages(look(tmp_path, False), look(tmp_path))
    given = []
    for more in ((), (ON,)):
        code, one = report(run_cli, tmp_path, *more)
        given.append((code, [(f["item"], f["location"]["path"], f["rule_id"]) for f in one["findings"]],
                      [(n["path"], n["message"]) for n in one["notices"] if n["code"] == "dependency_folder"]))
    hidden = (AT, f"{NODE}/kit/index.mjs", "SW-SKL-004")
    assert given[0][:2] == (1, [hidden]) and [path for path, _message in given[0][2]] == [NODE]
    assert given[1][0] == 1 and hidden in given[1][1] and f"{NODE}/kit/x.sh" in {path for _item, path, _rule in given[1][1]}
    assert given[1][2] == []


FAR = f"{NODE}/kit"
BESIDE = "../../../../"  # from the folder of the package to the scan root


@links
@pytest.mark.parametrize("files, place, target, found", [
    ({"lib/x.sh": RUN}, f"{FAR}/x.sh", f"{BESIDE}lib/x.sh", "x.sh"), ({"lib/x.txt": RUN}, f"{FAR}/y.txt", f"{BESIDE}lib/x.txt", "y.txt"),
    ({"lib/a/x.sh": RUN}, f"{FAR}/lib", f"{BESIDE}lib", "lib/a/x.sh"), ({"node_modules/k/x.sh": RUN}, f"{FAR}/k", f"{BESIDE}node_modules/k", "k/x.sh"),
    ({"skills/b/SKILL.md": PLAIN, "skills/b/x.sh": RUN}, f"{FAR}/b", "../../../b", "b/x.sh"),
    ({f"{AT}/sub/SKILL.md": PLAIN, f"{AT}/sub/x.sh": RUN}, f"{FAR}/x.sh", "../../sub/x.sh", "x.sh"),
    ({"x.sh": RUN}, f"{FAR}/up", "../../../..", "up/x.sh")])
def test_what_a_link_leads_to_beside_the_skill_is_judged_with_it(run_cli, tmp_path, files, place, target, found):
    """At its path behind the link, whether or not another skill holds it at its own."""
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{FAR}/a.txt": "a\n", **files})
    os.symlink(target, tmp_path / place)
    given = rows(run_cli, tmp_path, ON)
    assert AT in {item for item, path, _rule in given if path == f"{FAR}/{found}"}
    assert {(item, path) for item, path, _rule in given if item != AT} <= {("skills/b", "skills/b/x.sh"), (f"{AT}/sub", f"{AT}/sub/x.sh")}
    assert all(path != f"{FAR}/{found}" for _item, path, _rule in rows(run_cli, tmp_path))
    assert_same_packages(look(tmp_path, False), look(tmp_path))


@links
def test_a_link_to_another_link_beside_the_skill_and_a_circle_of_links(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{FAR}/a.txt": "a\n", "lib/a.txt": "a\n", "more/x.sh": RUN})
    for target, place in ((f"{BESIDE}lib", f"{FAR}/lib"), ("../more", "lib/more"), ("../lib", "more/lib")):
        os.symlink(target, tmp_path / place)
    given = {path for item, path, _rule in rows(run_cli, tmp_path, ON) if item == AT}
    assert given == {f"{FAR}/lib/more/x.sh"}


@links
@pytest.mark.parametrize("config, code", [("exclude: ['lib/**']", 2), (f"exclude: ['lib/**', '{NODE}/kit/lib/**', '{NODE}/kit/lib']", 0),
                                          ("exclude: ['lib/x.sh']", 1)])
def test_what_the_settings_leave_out_at_its_own_path_does_not_pass_behind_a_link(run_cli, tmp_path, config, code):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{FAR}/a.txt": "a\n", "lib/x.sh": RUN, "lib/a.txt": "a\n",
                    ".spellwarden/config.yml": f"version: 1\n{config}\n"})
    os.symlink(f"{BESIDE}lib", tmp_path / FAR / "lib")
    got, found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert (got, found) == (code, {f"{FAR}/lib/x.sh"} if code == 1 else set())
    assert errors == ([("unsafe_path", f"{FAR}/lib")] if code == 2 else [])


@links
def test_more_behind_a_link_than_a_skill_can_hold_is_not_passed_over(run_cli, tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "MAX_FILES", 5)
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{FAR}/a.txt": "a\n", **{f"lib/{n}.txt": "a\n" for n in range(9)}})
    os.symlink(f"{BESIDE}lib", tmp_path / FAR / "lib")
    code, _found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert (code, [what for what, _path in errors]) == (2, ["unreadable"])
    assert scan(run_cli, tmp_path)[0] == 0


OUT = "a place that is not in the repository"
SHARED = {"kit -> a folder outside": ("kit", OUT, "unsafe_path"), "x.sh -> a file outside": ("x.sh", f"{OUT}/x.sh", "unsafe_path"),
          "notes.md -> a file outside": ("notes.md", f"{OUT}/x.sh", "unsafe_path"), "kit -> nothing": ("kit", "../gone", "unreadable"),
          "kit -> a folder elsewhere": ("kit", "../else", ""), "x.sh -> a file elsewhere": ("x.sh", "../else/x.sh", "")}


@links
@pytest.mark.parametrize("place, target", [(NODE, "../../shared"), (f"{NODE}/lib", "../../../shared"), (f"{NODE}/lib", "../../../more/shared")])
@pytest.mark.parametrize("name, end, refused", SHARED.values(), ids=SHARED)
def test_a_link_behind_a_link_is_judged_or_refused(run_cli, tmp_path, place, target, name, end, refused):
    """Nothing that a scan without the setting says is incomplete is complete with it."""
    top = tmp_path / "top"
    tree(top, {f"{AT}/SKILL.md": PLAIN, "shared/ok.js": "1\n", "else/x.sh": RUN, "more/a.txt": "a\n"})
    tree(tmp_path, {f"{OUT}/x.sh": RUN})
    os.symlink("../shared", top / "more/shared")
    os.symlink(f"../../{end}" if refused == "unsafe_path" else end, top / "shared" / name)
    (top / place).parent.mkdir(exist_ok=True)
    os.symlink(target, top / place)
    without, opened = scan(run_cli, top), scan(run_cli, top, ON)
    behind = f"{place}/{name}"
    assert ((refused, behind) in opened[3]) is bool(refused) and set(without[3]) <= set(opened[3])
    if refused:
        assert opened[0] == 2 and (without[0] == 2 or refused == "unreadable" or name != "kit")
    else:
        assert (opened[0], opened[1], opened[3]) == (1, {behind if name == "x.sh" else f"{behind}/x.sh"}, [])
        assert (without[0], without[3]) == (0, []) or name == "x.sh"


@links
def test_the_interpreter_of_a_linked_environment_is_this_machines(run_cli, tmp_path):
    top = tmp_path / "top"
    tree(top, {f"{AT}/SKILL.md": PLAIN, "shared/bin/activate": "a\n", "shared/lib/kit.py": "a = 1\n"})
    tree(tmp_path, {"python": "a\n"})
    for target, place in (("../../../python", "shared/bin/python"), ("python", "shared/bin/python3"), ("../../shared", f"{AT}/.venv")):
        os.symlink(target, top / place)
    assert scan(run_cli, top, ON)[0] == 0 == scan(run_cli, top)[0]


@links
@pytest.mark.parametrize("place, target", [(NODE, "../../shared"), (f"{NODE}/lib", "../../../shared")])
def test_a_file_behind_a_link_that_git_ignores_keeps_the_notice(run_cli, tmp_path, place, target):
    """No rule but the one for hidden payloads reads it, and the notice says so. Without such a file there is none."""
    repo(tmp_path, {f"{AT}/SKILL.md": PLAIN, "shared/kit/ok.js": "1\n", ".gitignore": IGNORE + "local.txt\n"})
    (tmp_path / place).parent.mkdir(exist_ok=True)
    os.symlink(target, tmp_path / place)
    assert scan(run_cli, tmp_path, ON) == (0, set(), {}, [])
    tree(tmp_path, {"shared/kit/local.txt": "a\n"})
    code, found, notices, errors = scan(run_cli, tmp_path, ON)
    assert (code, found, list(notices), errors) == (0, set(), [NODE], []) and "not judged by the other rules" in notices[NODE]


@links
@pytest.mark.parametrize("opened", [False, True])
def test_the_time_can_run_out_at_any_place_behind_a_link(tmp_path, opened):
    """It is an error then, and no failure of the scan."""
    tree(tmp_path, {"skill/SKILL.md": PLAIN, "shared/a/x.txt": "a\n", "shared/b/x.txt": "a\n", "skill/node_modules/a.txt" if opened else "a.txt": "a\n"})
    os.symlink("../../shared" if opened else "../shared", tmp_path / ("skill/node_modules/kit" if opened else "skill/node_modules"))
    said = []
    for ticks in range(12):
        left = iter([0.0] * ticks)
        read = dependency_folders.read(str(tmp_path / "skill"), "skill", dependency_folders.Budget(), root=str(tmp_path),
                                       deadline=Deadline(1.0, lambda left=left: next(left, 2.0)), opened=lambda _folder: opened,
                                       judged=lambda _path, _place: True)
        said.append((len(read.errors), len(read.notices)))
    assert said[0] == (1, 0) and said[-1] == (0, 0) and set(said) == {(1, 0), (0, 0)}


@links
def test_a_file_that_the_settings_leave_out_behind_one_link_is_judged_behind_the_next(run_cli, tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{NODE}/a.txt": "a\n", "lib/x.sh": RUN, "lib/y.txt": "a\n",
                    ".spellwarden/config.yml": f"version: 1\nexclude: ['{NODE}/one/**']\n"})
    for name in ("one", "two"):
        os.symlink("../../../lib", tmp_path / NODE / name)
    assert scan(run_cli, tmp_path, ON) == (1, {f"{NODE}/two/x.sh"}, {}, [])


MARKET = '{{"name": "m", "owner": {{"name": "o"}}, "plugins": [{{"name": "p", "source": "./{0}"}}]}}'
MANIFEST = '{"name": "p"}'


@pytest.mark.parametrize("ignored", [False, True])
def test_a_plugin_directory_keeps_its_files(tmp_path, monkeypatch, ignored):
    at = "plugins/p"
    own = {".claude-plugin/marketplace.json": MARKET.format(at), f"{at}/.claude-plugin/plugin.json": MANIFEST, f"{at}/a.txt": "a\n"}
    there = {f"{at}/node_modules/kit/{n}.txt": "x\n" for n in range(5)}
    if ignored:
        repo(tmp_path, own, there)
    else:
        tree(tmp_path, {**own, **there})
    monkeypatch.setattr(discover, "DEFAULT_LIMITS", replace(discover.DEFAULT_LIMITS, max_files=3))
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    (plugin,) = opened.plugin_dirs
    assert plugin.files.keys() == {f"{at}/.claude-plugin/plugin.json", f"{at}/a.txt"} and not opened.errors


@links
def test_a_link_in_the_packages_of_a_plugin_is_none_of_its_links(tmp_path):
    at = "plugins/p"
    tree(tmp_path, {".claude-plugin/marketplace.json": MARKET.format(at), f"{at}/.claude-plugin/plugin.json": MANIFEST,
                    f"{at}/docs/a.txt": "a\n", f"{at}/node_modules/kit/x.txt": "x\n"})
    os.symlink("docs", tmp_path / at / "manual")
    os.symlink("kit", tmp_path / at / "node_modules/also")
    os.symlink("kit/x.txt", tmp_path / at / "node_modules/x.txt")
    without, opened = look(tmp_path, False), look(tmp_path)
    assert_same_packages(without, opened)
    assert opened.plugin_dirs[0].links.keys() == {f"{at}/manual"} and len(opened.plugin_dirs[0].files) == 2


def test_a_plugin_directory_that_lies_in_an_opened_folder(tmp_path):
    at = "node_modules/p"
    manifest, own = {f"{at}/.claude-plugin/plugin.json": MANIFEST}, {f"{at}/a.txt": "a\n"}
    there, market = {f"{at}/node_modules/q/z.txt": "z\n"}, {".claude-plugin/marketplace.json": MARKET.format(at)}
    repo(tmp_path / "ignored", market, {**manifest, **own, **there})
    assert look(tmp_path / "ignored", False).plugin_dirs == ()
    (plugin,) = look(tmp_path / "ignored").plugin_dirs
    assert plugin.files.keys() == {*manifest, *own}
    repo(tmp_path / "in-part", {**market, **own}, {**manifest, f"{at}/b.txt": "b\n", **there})  # one file of it is tracked
    without, opened = look(tmp_path / "in-part", False), look(tmp_path / "in-part")
    assert_same_packages(without, opened)
    assert opened.plugin_dirs[0].files.keys() == own.keys()


def test_a_lock_reads_the_same_members(tmp_path, monkeypatch):
    only = "node_modules/kit"
    repo(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/x.sh`."), f"{AT}/m.py": "m = 1\n"},
         {f"{NODE}/kit/x.sh": RUN, f"{NODE}/kit/m.pyc": "x", f"{only}/SKILL.md": PLAIN, f"{only}/a.sh": RUN,
          f"{only}/node_modules/b.sh": RUN})
    scanned = look(tmp_path)
    monkeypatch.setattr(closed_folders, "read", None)
    locked = look(tmp_path, vendored=None)
    assert_same_packages(look(tmp_path, False, vendored=None), locked)
    assert {path: package(skill) for path, skill in skills(locked).items()} == {
        path: package(skill) for path, skill in skills(scanned).items()}
    assert skills(locked)[only].files.keys() == {f"{only}/SKILL.md", f"{only}/a.sh"}
    assert not any(skill.caches or skill.closed or skill.vendored for skill in locked.skills)


def test_one_skill_does_not_use_up_what_the_others_need(run_cli, tmp_path, monkeypatch):
    names = [f"skills/{name}" for name in "abc"]
    for at in names:
        tree(tmp_path, {f"{at}/SKILL.md": page("Run `sh node_modules/kit/x.sh`."), f"{at}/node_modules/kit/x.sh": RUN})
    tree(tmp_path, {f"skills/a/node_modules/much/{n}/x.txt": "x\n" for n in range(120)})
    monkeypatch.setattr(closed_folders.Budget, "__init__", lambda self: self.__dict__.update(entries=100, steps=100_000))
    code, found, _notices, errors = scan(run_cli, tmp_path)
    assert (code, errors) == (1, []) and found == {f"{at}/node_modules/kit/x.sh" for at in names}
    code, found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert code == 2 and found == {f"{at}/node_modules/kit/x.sh" for at in names}
    assert errors[0] == ("unreadable", "skills/a")


def test_a_skill_that_lies_there_has_the_budgets_of_what_is_added(run_cli, tmp_path, monkeypatch):
    """100 folders for the skills found without the setting, and 100 for the rest."""
    tree(tmp_path, {f"{at}/SKILL.md": PLAIN for at in (AT, "node_modules/kit")})
    tree(tmp_path, {f"{AT}/docs/{n}/a.txt": "a\n" for n in range(80)})
    tree(tmp_path, {f"node_modules/kit/docs/{n}/a.txt": "a\n" for n in range(60)})
    for reader in (closed_folders, dependency_folders):
        few = replace(reader.Budget(), entries=100)
        monkeypatch.setattr(reader, "Budget", lambda few=few: replace(few))
    assert scan(run_cli, tmp_path, ON) == (0, set(), {}, [])


def test_what_every_rule_judges_is_not_read_a_second_time(run_cli, tmp_path, monkeypatch):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{NODE}/kit/x.mjs": LOADER})
    nothing = replace(dependency_folders.Budget(), bytes=0)
    monkeypatch.setattr(dependency_folders, "Budget", lambda: replace(nothing))
    assert scan(run_cli, tmp_path)[3] == [("unreadable", NODE)]
    assert scan(run_cli, tmp_path, ON) == (1, {f"{NODE}/kit/x.mjs"}, {}, [])


class Ticking:
    """A clock that goes on by one each time it is read, until it is stopped."""

    def __init__(self) -> None:
        self.now, self.step = 0, 1

    def __call__(self) -> float:
        self.now += self.step
        return float(self.now)


def test_a_time_limit_that_ends_among_the_added_files_costs_the_skills_no_finding(tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN, f"{AT}/run.sh": RUN, "skills/z/SKILL.md": PLAIN, "skills/z/run.sh": RUN,
                    **{f"{NODE}/kit/{n:04}.txt": "x\n" for n in range(1_000)},
                    "node_modules/kit/SKILL.md": PLAIN, **{f"node_modules/kit/{n:04}/.git/x.txt": "x\n" for n in range(1_000)}})
    clock = Ticking()
    found = look(tmp_path, deadline=Deadline(600.0, clock))
    clock.step = 0
    assert {AT, "skills/z"} <= skills(found).keys() and clock() < 600
    assert ("unreadable", AT) in {(error.code, error.path) for error in found.errors}
    errors: list = []
    given = run.engine_findings(found, RuleSet.baseline(), [], errors, deadline=Deadline(600.0, clock))
    assert {row.finding.location.path for row in given} >= {f"{AT}/run.sh", "skills/z/run.sh"} and not errors


def test_without_the_setting_the_clock_is_read_as_often_as_before(tmp_path):
    """Before a skill is read and after it."""
    tree(tmp_path, {f"{AT}/SKILL.md": PLAIN})
    clock = Ticking()
    assert look(tmp_path, False, deadline=Deadline(600.0, clock)).skills and clock.now == 2


def test_a_skill_that_lies_there_takes_no_time_from_the_others(tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/x.sh`."), f"{NODE}/kit/x.sh": RUN, "a/node_modules/k/SKILL.md": PLAIN,
                    **{f"a/node_modules/k/{n:04}/.git/x.txt": "x\n" for n in range(1_000)}})
    found = look(tmp_path, deadline=Deadline(600.0, Ticking()))
    assert skills(found)[AT].closed == {f"{NODE}/kit/x.sh"} and "a/node_modules/k" in skills(found)
    assert [(error.code, error.path) for error in found.errors] == [("unreadable", "a/node_modules/k")]


def test_the_limit_of_instruction_files_counts_those_of_opened_folders(run_cli, tmp_path):
    write_tree(tmp_path, {f"docs/{n}/CLAUDE.md": "# Docs\n" for n in range(300)})
    write_tree(tmp_path, {"node_modules/kit/CLAUDE.md": "# Kit\n"})
    assert scan(run_cli, tmp_path)[0::3] == (0, [])
    code, _found, _notices, errors = scan(run_cli, tmp_path, ON)
    assert code == 2 and [kind for kind, _path in errors] == ["instructions_limit"]


def test_without_the_setting_nothing_is_marked(tmp_path):
    tree(tmp_path, {f"{AT}/SKILL.md": page("Run `sh node_modules/kit/x.sh`."), f"{NODE}/kit/x.sh": RUN, f"{NODE}/kit/y.sh": RUN,
                    "node_modules/kit/SKILL.md": PLAIN})
    found = look(tmp_path, False)
    (skill,) = found.skills
    assert not skill.added and skill.closed == {f"{NODE}/kit/x.sh"} and [notice.code for notice in found.notices] == ["dependency_folder"]


def test_many_skills_with_many_compiled_files_take_no_long_time(tmp_path):
    def taken(count: int) -> float:
        root = tmp_path / str(count)
        write_tree(root, {f"node_modules/k{n}/{name}": text for n in range(count) for name, text in (
            ("SKILL.md", PLAIN), ("m.py", "m = 1\n"), ("__pycache__/m.cpython-312.pyc", "x"), ("node_modules/d/a.txt", "a\n"))})
        fileset, best = files.list_files(str(root), Settings(dependency_folders=True)), 99.0
        for _ in range(3):
            start = time.perf_counter()
            assert len(discover.discover(fileset).skills) == count
            best = min(best, time.perf_counter() - start)
        return best
    assert taken(800) < 10 * taken(200) + 0.5 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def test_skills_in_the_packages_of_each_other_take_no_long_time(tmp_path):
    write_tree(tmp_path, {f"{AT}/" + "node_modules/k/" * n + "SKILL.md": PLAIN for n in range(120)})
    fileset, best = files.list_files(str(tmp_path), Settings(dependency_folders=True)), 99.0
    for _ in range(3):
        start = time.perf_counter()
        assert len(discover.discover(fileset).skills) == 120
        best = min(best, time.perf_counter() - start)
    assert best < 3 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
