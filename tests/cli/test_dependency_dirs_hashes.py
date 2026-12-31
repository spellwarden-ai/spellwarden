"""No hash depends on the setting `dependency_folders`: the package hash of a skill, its lock entry, the identity the registry is
asked about, the subject of a statement and the match of an advisory are those of a scan without it. A skill that only the setting
finds has the hash its files have in a folder of any other name."""
from __future__ import annotations

import json
import sys

import pytest
from conftest import admit_all, git, scan_json, write_tree
from test_advisories_scan import FIRST, by_hash, folder_hash, matches, notices, use
from test_connected_gate import checks, env_of, regs, serve
from verify_support import SKILL, scan_statement, skill_files

from spellwarden_cli import advisories, files, lockfile, skill_identity
from spellwarden_cli.discover import SkillPackage, discover
from spellwarden_cli.settings import Settings

links = pytest.mark.skipif(sys.platform == "win32", reason="making a link needs a right on Windows")
LARGE = 11 * 2**20
A = "skills/a"
OWN = {**skill_files("a"), f"{A}/run.sh": "#!/bin/sh\necho done\n"}
IGNORES = {".gitignore": "node_modules/\n"}
X = "node_modules/kit/skills/x"
KIT = {f"{A}/node_modules/kit/index.js": "let a = 1;\n", f"{A}/node_modules/kit/notes.txt": "A note.\n",
       f"{A}/{X}/SKILL.md": SKILL.format(name="x"), f"{A}/{X}/run.js": "let b = 2;\n"}
# what the settings drop, and what is too large, in the folder of the skill
CASES = pytest.mark.parametrize("dropped, large", [((), None), ((f"{A}/node_modules/kit/notes.txt",), None),
                                                   ((), f"{A}/node_modules/kit/data.bin")],
                                ids=["the folder", "a file there is left out", "a file there is too large"])


def configure(root, on: bool, dropped=()) -> None:
    lines = ["version: 1", f"dependency_folders: {'true' if on else 'false'}", *(["exclude:"] if dropped else []),
             *(f"  - \"{path}\"" for path in dropped)]
    write_tree(root, {".spellwarden/config.yml": "\n".join(lines) + "\n"})


def grow(root, path: str) -> None:
    place = root.joinpath(*path.split("/"))
    place.parent.mkdir(parents=True, exist_ok=True)
    with open(place, "wb") as handle:
        handle.truncate(LARGE)


def found_in(root, on: bool, dropped=()):
    return discover(files.list_files(str(root), Settings(exclude=tuple(dropped), dependency_folders=on)))


def at(found, path: str):
    (skill,) = [skill for skill in found.skills if skill.path == path]
    return skill


def hashes(found, path: str) -> tuple[str, str | None]:
    both = skill_identity.skill_hashes(found, at(found, path))
    return both.sha256, both.package_sha256


def entry(found, path: str) -> dict:
    (item,) = [item for item in lockfile.compute_lock(found)["items"] if (item["kind"], item["path"]) == ("skill", path)]
    return item


def subject(statement: dict, path: str) -> dict:
    (found,) = [found for found in statement["subject"] if found["name"] == f"skill:{path}"]
    return found["digest"]


def asked(run_cli, fake, root) -> tuple[dict[str, dict], dict[str, dict]]:
    """What the registry is asked about each skill, and the finding on each skill that cannot be named to it."""
    fake.requests.clear()
    serve(fake, admit_all)
    _, report, _, err = scan_json(run_cli, root, env_of())
    assert report is not None, err
    fake._answers.clear()  # an answer nobody asked for: no skill had an identity
    sent = {item["path"]: item for body in checks(fake) for item in body["skills"]}
    return sent, {finding["item"]: finding for finding in regs(report)}


def plain(tmp_path, content: dict):
    root = write_tree(tmp_path, content)
    if files.work_tree_top(str(root)) is not None:
        pytest.skip("the temporary directory is inside a git work tree")
    return root


def track(repo, content: dict) -> None:
    """Files that git holds though the repository ignores their folder."""
    write_tree(repo, content)
    git(repo, "add", "-f", "--", *content)
    git(repo, "commit", "-q", "-m", "more")


# --- a skill that a scan without the setting finds too -------------------------------------------------------------------

@CASES
def test_the_hash_of_a_skill_does_not_depend_on_the_option(run_cli, make_repo, tmp_path, dropped, large):
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), KIT)
    if large:
        grow(repo, large)
    seen = []
    for on in (False, True):
        configure(repo, on, dropped)
        found = found_in(repo, on, dropped)
        assert bool(found.fileset.opened_dirs) is on and (f"{A}/{X}" in {skill.path for skill in found.skills}) is on
        assert found.fileset.added_unread == ({*dropped, *([large] if large else [])} if on else set())
        seen.append((hashes(found, A), entry(found, A), subject(scan_statement(run_cli, repo, tmp_path), A),
                     advisories.skill_hash(found, at(found, A))))
        code, report, _, _ = scan_json(run_cli, repo)
        assert [(error["code"], error["path"]) for error in report["errors"]] == ([("unreadable", large)] if on and large else [])
        assert (code == 2) is bool(on and large)
    assert seen[0] == seen[1]
    expected = folder_hash(OWN, A)
    assert seen[1][0][1] == seen[1][3][0] == seen[1][2]["sha256"] == expected


@CASES
def test_the_registry_gets_the_same_identity(run_cli, make_repo, tmp_path, api_double, dropped, large):
    fake, _ = api_double
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), KIT)
    if large:
        grow(repo, large)
    seen = []
    for on in (False, True):
        configure(repo, on, dropped)
        sent, refused = asked(run_cli, fake, repo)
        assert set(sent) == ({A, f"{A}/{X}"} if on else {A}) and refused == {}
        seen.append(sent[A])
    assert seen[0] == seen[1] == {"path": A, "name": "a", "identity": folder_hash(OWN, A), "links": False}


def test_a_file_of_the_skill_that_is_left_out_still_costs_the_hash(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN, f"{A}/notes.txt": "A note.\n"}), KIT)
    # one path of the skill, and one of its packages beside it: only the first is in the reason and in the fingerprint
    dropped = (f"{A}/notes.txt", f"{A}/node_modules/kit/notes.txt")
    seen = []
    for on in (False, True):
        configure(repo, on, dropped)
        sent, refused = asked(run_cli, fake, repo)
        assert A not in sent and refused[A]["evidence"] == f"a ({A}/notes.txt): unhashable"
        found = found_in(repo, on, dropped)
        assert advisories.skill_hash(found, at(found, A)) == (None, f"{A}/notes.txt was not read")
        seen.append(refused[A])
    assert seen[0] == seen[1]
    grow(repo, f"{A}/data.bin")
    git(repo, "add", "-A")
    for on in (False, True):
        found = found_in(repo, on)
        assert advisories.skill_hash(found, at(found, A)) == (None, f"{A}/data.bin was not read")


def test_a_skill_outside_git_has_no_hash_and_the_reason_is_true(run_cli, tmp_path, api_double, monkeypatch):
    fake, _ = api_double
    root = plain(tmp_path / "plain", {**OWN, **KIT})
    use(monkeypatch, (FIRST, by_hash("0" * 64)))
    seen = []
    for on, why in ((False, "was not read"), (True, "is in no hash")):
        configure(root, on)
        sent, refused = asked(run_cli, fake, root)
        assert A not in sent and refused[A]["evidence"] == f"a ({A}/node_modules): unhashable"
        seen.append(refused[A])
        _, report, _, _ = scan_json(run_cli, root)
        assert notices(report, "advisories_not_compared") == [
            "1 skill has no package hash, so it was not compared with the hashes the advisories list: "
            f"{A} ({A}/node_modules {why})"]
    assert seen[0] == seen[1]


def test_a_folder_that_was_left_out_is_still_said_to_be_unread(tmp_path):
    root = plain(tmp_path / "plain", {**OWN, **KIT})
    found = found_in(root, True, (f"{A}/node_modules/**",))
    assert found.fileset.opened_dirs == ()
    assert advisories.skill_hash(found, at(found, A)) == (None, f"{A}/node_modules was not read")


def test_the_reason_is_true_for_a_folder_that_git_ignores(run_cli, make_repo, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash("0" * 64)))
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), {f"{A}/node_modules/kit/index.js": "let a = 1;\n"})
    for on, why in ((False, "was not read"), (True, "is in no hash")):
        configure(repo, on)
        _, report, _, _ = scan_json(run_cli, repo)
        assert notices(report, "advisories_not_compared") == [
            "1 skill holds files that git ignores and only one of two package hashes, which no advisory lists, so the other was "
            f"not compared: {A} (with them: node_modules {why})"]


def test_an_attributes_file_of_a_package_costs_no_skill_its_identity(run_cli, tmp_path, api_double):
    """Outside git every `.gitattributes` that changes what an archive holds counts for every skill. One that only the setting
    lists counts for the skills that only the setting finds."""
    fake, _ = api_double
    held = {"node_modules/kit/.gitattributes": "docs export-ignore\n", f"{X}/SKILL.md": SKILL.format(name="x")}
    root = plain(tmp_path / "plain", {**OWN, **held})
    seen = []
    for on in (False, True):
        configure(root, on)
        sent, refused = asked(run_cli, fake, root)
        assert set(sent) == {A} and set(refused) == ({X} if on else set())
        seen.append(sent[A])
    assert seen[0] == seen[1] and refused[X]["evidence"] == "x (node_modules/kit/.gitattributes): unhashable"
    # one that both list costs both the identity, with the same fingerprint for the skill that both find
    write_tree(root, {"docs/.gitattributes": "docs export-ignore\n"})
    seen = []
    for on in (False, True):
        configure(root, on)
        seen.append(asked(run_cli, fake, root)[1][A])
    assert seen[0] == seen[1] and seen[0]["evidence"] == "a (docs/.gitattributes): unhashable"
    # one in the packages of a skill costs that skill nothing either
    root = plain(tmp_path / "deep", {f"{X}/SKILL.md": SKILL.format(name="x"), f"{X}/node_modules/dep/.gitattributes": "a export-ignore\n"})
    configure(root, True)
    sent, refused = asked(run_cli, fake, root)
    assert set(sent) == {X} and refused == {}


def test_an_advisory_finds_the_skill_by_its_hash(run_cli, make_repo, tmp_path, monkeypatch):
    use(monkeypatch, (FIRST, by_hash(folder_hash(OWN, A))))
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), KIT)
    for on in (False, True):
        for dropped in ((), (f"{A}/node_modules/kit/notes.txt",)):
            configure(repo, on, dropped)
            _, report, _, _ = scan_json(run_cli, repo)
            assert matches(report) == [(f"Matches advisory {FIRST}", A, f"{A}/SKILL.md", 1)], (on, dropped)


# --- a skill that only the setting finds ---------------------------------------------------------------------------------

@pytest.mark.parametrize("ignored", [False, True], ids=["outside git", "ignored in git"])
def test_a_skill_in_an_opened_folder_has_the_hash_of_its_files(run_cli, make_repo, tmp_path, api_double, ignored):
    fake, _ = api_double
    own = {"SKILL.md": SKILL.format(name="x"), "run.sh": "#!/bin/sh\necho done\n", "docs/a.md": "Read the plan.\n",
           "docs/b.md": "Read it again.\n"}
    usual = "packages/kit/skills/x"
    both = {f"{folder}/{path}": text for folder in (X, usual) for path, text in own.items()}
    root = write_tree(make_repo(tmp_path / "repo", IGNORES), both) if ignored else plain(tmp_path / "plain", both)
    configure(root, True)
    found = found_in(root, True)
    assert at(found, X).nested == () and hashes(found, X) == hashes(found, usual)
    assert hashes(found, X)[1] == advisories.skill_hash(found, at(found, X))[0] == folder_hash(both, usual)
    assert entry(found, X) == {**entry(found, usual), "path": X}
    sent, refused = asked(run_cli, fake, root)
    assert refused == {} and sent[X] == {**sent[usual], "path": X} and sent[X]["identity"] == hashes(found, X)[1]

    # what is left out of its packages costs it nothing
    write_tree(root, {f"{X}/node_modules/dep/index.js": "let a = 1;\n", f"{X}/node_modules/dep/notes.txt": "A note.\n"})
    grow(root, f"{X}/node_modules/dep/data.bin")
    dropped = (f"{X}/node_modules/dep/notes.txt",)
    configure(root, True, dropped)
    found = found_in(root, True, dropped)
    assert {*dropped, f"{X}/node_modules/dep/data.bin"} == found.fileset.added_unread
    assert advisories.skill_hash(found, at(found, X)) == (hashes(found, X)[1], None) == (hashes(found, usual)[1], None)
    assert asked(run_cli, fake, root)[0][X]["identity"] == hashes(found, usual)[1]

    # a file of its own that the settings drop costs it the hash, as in any folder: by itself, and with the folder around it
    for pattern, name in (("**/docs/b.md", "docs/b.md"), ("**/docs/**", "docs")):
        configure(root, True, (pattern,))
        sent, refused = asked(run_cli, fake, root)
        assert sent == {}
        assert refused[X]["evidence"].startswith(f"x ({X}/{name}") and refused[usual]["evidence"].startswith(f"x ({usual}/{name}")
        found = found_in(root, True, (pattern,))
        assert all(advisories.skill_hash(found, at(found, path))[0] is None for path in (X, usual))

    # and so does one that is too large to be read
    for folder in (X, usual):
        grow(root, f"{folder}/data.bin")
    found = found_in(root, True)
    for folder in (X, usual):
        assert advisories.skill_hash(found, at(found, folder)) == (None, f"{folder}/data.bin was not read")
    configure(root, True)
    sent, refused = asked(run_cli, fake, root)
    assert X not in sent and refused[X]["evidence"] == f"x ({X}/data.bin): unhashable"


def test_a_skill_that_is_the_opened_folder_itself_has_the_hash_of_its_files(run_cli, tmp_path, api_double):
    fake, _ = api_double
    own = nested("kit", "node_modules")
    root = plain(tmp_path / "plain", {**own, **nested("kit", "packages")})
    configure(root, True)
    found = found_in(root, True)
    assert found.fileset.skipped_dirs == ("node_modules",) and at(found, "node_modules").added
    assert hashes(found, "node_modules") == hashes(found, "packages")
    assert advisories.skill_hash(found, at(found, "node_modules")) == (folder_hash(own, "node_modules"), None)
    sent, refused = asked(run_cli, fake, root)
    assert refused == {} and sent["node_modules"]["identity"] == sent["packages"]["identity"]


def test_a_folder_that_a_scan_read_only_in_part_costs_its_skill_the_hash():
    """The skill is found without the setting, so what the setting reads of the folder is in no hash. Such a listing is that of a
    git that lists the tracked files and fails for the others: a walk then passes the folder."""
    kept = files.FileSet("/repo", (), "", (), (), skipped_dirs=("node_modules",), opened_dirs=("node_modules",), git_listed=True,
                         reads_dependency_folders=True)
    for added, unread in ((False, ["node_modules"]), (True, [])):
        assert list(skill_identity.unread(kept, SkillPackage("node_modules", "kit", {}, added=added), kept.skipped_dirs)) == unread


def test_a_cache_of_python_costs_a_skill_its_identity_in_every_folder_outside_git(run_cli, make_repo, tmp_path, api_double):
    """It is on the disk with the skill and no hash holds it. Where git lists the files, one that git ignores costs nothing."""
    fake, _ = api_double
    usual = "packages/kit/skills/x"
    both = {f"{folder}/{path}": text for folder in (X, usual) for path, text in (
        ("SKILL.md", SKILL.format(name="x")), ("lib/m.py", "a = 1\n"), ("lib/__pycache__/notes.txt", "A note.\n"))}
    root = plain(tmp_path / "plain", both)
    configure(root, True, ("**/__pycache__/**",))
    sent, refused = asked(run_cli, fake, root)
    assert sent == {} and {path: finding["evidence"] for path, finding in refused.items()} == {
        folder: f"x ({folder}/lib/__pycache__): unhashable" for folder in (X, usual)}
    # an advisory does not ask about a cache in any folder, and one in the packages of the skill is none of its own
    found = found_in(root, True)
    assert len({advisories.skill_hash(found, at(found, folder)) for folder in (X, usual)}) == 1
    (root / X / "lib" / "__pycache__" / "notes.txt").unlink()
    (root / X / "lib" / "__pycache__").rmdir()
    write_tree(root, {f"{X}/node_modules/dep/__pycache__/m.cpython-312.pyc": b"x"})
    assert set(asked(run_cli, fake, root)[0]) == {X}

    repo = write_tree(make_repo(tmp_path / "repo", {".gitignore": "node_modules/\n__pycache__/\n"}), both)
    configure(repo, True)
    sent, refused = asked(run_cli, fake, repo)
    assert refused == {} and sent[X]["identity"] == sent[usual]["identity"]


# --- skills inside a skill -----------------------------------------------------------------------------------------------

def nested(name: str, folder: str) -> dict[str, str]:
    return {f"{folder}/SKILL.md": SKILL.format(name=name), f"{folder}/run.sh": f"#!/bin/sh\necho {name}\n"}


def inputs(found, path: str) -> tuple[set[str], list]:
    held, _root, _nested, folded = skill_identity.package_inputs(found, at(found, path))
    return set(held), folded


def test_a_skill_in_the_packages_of_a_skill_is_in_none_of_its_hashes(make_repo, tmp_path):
    inner = f"{A}/{X}"
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), nested("x", inner))
    without, opened = found_in(repo, False), found_in(repo, True)
    assert at(opened, inner).added and not at(opened, A).added
    assert inputs(opened, A) == inputs(without, A) == (set(OWN), [])
    assert hashes(opened, A) == hashes(without, A)


def test_nor_is_one_beside_a_tracked_skill_in_an_opened_folder(make_repo, tmp_path):
    kit, inner = "node_modules/kit", "node_modules/kit/sub"
    repo = make_repo(tmp_path / "repo", IGNORES)
    tracked = {**nested("kit", kit), f"{inner}/run.sh": "#!/bin/sh\necho sub\n"}
    track(repo, tracked)
    write_tree(repo, {f"{inner}/SKILL.md": SKILL.format(name="sub"), f"{inner}/more.sh": "#!/bin/sh\necho more\n"})
    without, opened = found_in(repo, False), found_in(repo, True)
    assert at(opened, inner).added and not at(opened, kit).added
    assert inputs(opened, kit) == inputs(without, kit) == (set(tracked), [])
    assert hashes(opened, kit) == hashes(without, kit) and hashes(opened, kit)[1] == folder_hash(tracked, kit)
    assert entry(opened, kit) == entry(without, kit)


def test_a_skill_inside_a_skill_that_every_scan_finds_goes_into_the_scan_hash_as_before(make_repo, tmp_path):
    inner = f"{A}/parts/t"
    repo = make_repo(tmp_path / "repo", {**IGNORES, **OWN, **nested("t", inner)})
    write_tree(repo, {f"{inner}/node_modules/dep/index.js": "let a = 1;\n", **nested("y", f"{inner}/node_modules/dep/skills/y")})
    without, opened = found_in(repo, False), found_in(repo, True)
    assert at(opened, A).nested == at(without, A).nested == (inner,)
    assert inputs(opened, A) == inputs(without, A) == ({*OWN, *nested("t", inner)}, [])
    for path in (A, inner):
        assert hashes(opened, path) == hashes(without, path)
    # what is left out of the inner one costs the outer one nothing
    dropped = (f"{inner}/run.sh", f"{inner}/node_modules/dep/skills/y/run.sh")
    for on in (False, True):
        found = found_in(repo, on, dropped)
        assert advisories.skill_hash(found, at(found, A)) == (folder_hash(OWN, A), None)
        assert advisories.skill_hash(found, at(found, inner)) == (None, f"{inner}/run.sh was not read")


@pytest.mark.parametrize("ignored", [False, True], ids=["outside git", "ignored in git"])
def test_two_skills_of_one_package_are_hashed_as_in_any_folder(make_repo, tmp_path, ignored):
    usual = "packages/kit/skills/x"
    both = {**nested("x", X), **nested("y", f"{X}/parts/y"), **nested("x", usual), **nested("y", f"{usual}/parts/y")}
    found = found_in(write_tree(make_repo(tmp_path / "repo", IGNORES), both) if ignored else plain(tmp_path / "plain", both), True)
    assert at(found, X).nested == (f"{X}/parts/y",) and at(found, f"{X}/parts/y").added
    assert inputs(found, X)[0] == {*nested("x", X), *nested("y", f"{X}/parts/y")}
    for end in ("", "/parts/y"):
        assert hashes(found, X + end) == hashes(found, usual + end)


@pytest.mark.parametrize("folder", ["node_modules/dep", "node_modules"])
@pytest.mark.parametrize("ignored", [False, True], ids=["outside git", "ignored in git"])
def test_a_package_that_needs_another_has_the_hash_of_its_own_files(run_cli, make_repo, tmp_path, api_double, ignored, folder):
    fake, _ = api_double
    kit, usual, dep = "node_modules/kit", "packages/kit", f"node_modules/kit/{folder}"
    both = {**nested("kit", kit), **nested("dep", dep), **nested("kit", usual)}
    root = write_tree(make_repo(tmp_path / "repo", IGNORES), both) if ignored else plain(tmp_path / "plain", both)
    configure(root, True)
    found = found_in(root, True)
    assert at(found, kit).added and at(found, dep).added and dep not in at(found, kit).nested
    assert inputs(found, kit) == (set(nested("kit", kit)), [])
    assert hashes(found, kit) == hashes(found, usual) and hashes(found, kit)[1] is not None
    assert entry(found, kit) == {**entry(found, usual), "path": kit}
    sent, refused = asked(run_cli, fake, root)
    assert refused == {} and sent[kit]["identity"] == sent[usual]["identity"] and dep in sent


def test_a_tracked_skill_in_the_packages_of_another_is_hashed_as_in_any_folder(make_repo, tmp_path):
    kit, usual = "node_modules/kit", "packages/kit"
    repo = make_repo(tmp_path / "repo", {**IGNORES, **nested("kit", usual)})
    track(repo, {**nested("dep", f"{kit}/node_modules/dep"), **nested("dep", f"{usual}/node_modules/dep")})
    write_tree(repo, nested("kit", kit))
    found = found_in(repo, True)
    assert at(found, kit).added and not at(found, f"{kit}/node_modules/dep").added
    for path in ("", "/node_modules/dep"):
        assert hashes(found, kit + path) == hashes(found, usual + path)
    assert hashes(found, kit)[1] == folder_hash(nested("kit", kit), kit)


@links
def test_a_link_to_a_folder_with_packages_in_it_keeps_its_place_in_the_hash(run_cli, make_repo, tmp_path, api_double):
    fake, _ = api_double
    repo = make_repo(tmp_path / "repo", {**IGNORES, **OWN, f"{A}/vendor/a.sh": "#!/bin/sh\necho a\n"})
    (repo / A / "lib").symlink_to("vendor", target_is_directory=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "link")
    write_tree(repo, {f"{A}/vendor/node_modules/kit/index.js": "let a = 1;\n", f"{A}/vendor/node_modules/kit/notes.txt": "A note.\n"})
    (repo / A / "vendor" / "node_modules" / "kit" / "main.js").symlink_to("index.js")
    dropped = (f"{A}/vendor/node_modules/kit/notes.txt",)
    seen = []
    for on in (False, True):
        configure(repo, on, dropped)
        found = found_in(repo, on, dropped)
        assert at(found, A).directories == {f"{A}/lib": f"{A}/vendor"} and bool(found.fileset.opened_dirs) is on
        sent, refused = asked(run_cli, fake, repo)
        assert refused == {} and sent[A]["identity"] == hashes(found, A)[1]
        seen.append((hashes(found, A), entry(found, A), advisories.skill_hash(found, at(found, A)), sent[A]))
    assert seen[0] == seen[1] and seen[0][0][1] is not None


@links
def test_a_linked_folder_of_a_skill_in_the_packages_is_in_no_hash_of_the_skill_around_it(make_repo, tmp_path):
    inner = f"{A}/{X}"
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), {**nested("x", inner), f"{inner}/docs/a.md": "Read it.\n"})
    (repo / inner / "refs").symlink_to("docs", target_is_directory=True)
    without, opened = found_in(repo, False), found_in(repo, True)
    assert at(opened, inner).directories == {f"{inner}/refs": f"{inner}/docs"}
    assert inputs(opened, inner)[1] == [(f"{inner}/refs", f"{inner}/docs")]
    assert inputs(opened, A) == inputs(without, A) == (set(OWN), [])
    assert hashes(opened, A) == hashes(without, A)


# --- the lock file and the hash command ----------------------------------------------------------------------------------

def locked(run_cli, root, env=None) -> bytes:
    (root / ".spellwarden" / "lock.json").unlink(missing_ok=True)
    code, _, err = run_cli(["lock", str(root)], env=env)
    assert code == 0, err
    return (root / ".spellwarden" / "lock.json").read_bytes()


def as_written(item: dict) -> str:
    """An entry as the lock file holds it, without the comma behind it."""
    return "\n".join(f"    {line}" for line in json.dumps(item, indent=2, sort_keys=True, ensure_ascii=False).splitlines())


def test_the_lock_file_holds_what_the_key_opens_and_the_scan_agrees(run_cli, make_repo, tmp_path):
    server = json.dumps({"mcpServers": {"docs": {"url": "https://mcp.example.com/docs"}}}) + "\n"
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN, ".mcp.json": server, "AGENTS.md": "Read the plan.\n"}),
                      {**KIT, f"{X}/SKILL.md": SKILL.format(name="x"), "node_modules/kit/.mcp.json": server,
                       "node_modules/kit/AGENTS.md": "Read the notes.\n"})
    option = {"SPELLWARDEN_DEPENDENCY_FOLDERS": "true"}
    before = locked(run_cli, repo)
    assert run_cli(["scan", str(repo), "--locked", "--no-telemetry"], env=option)[0] == 3  # the option reads more than was locked
    by_variable = locked(run_cli, repo, option)
    configure(repo, True)
    by_key = locked(run_cli, repo)
    assert by_variable == by_key != before
    old, new = ({(item["kind"], item["path"]): item for item in json.loads(data)["items"]} for data in (before, by_key))
    assert set(new) - set(old) == {("skill", X), ("skill", f"{A}/{X}"), ("document", "node_modules/kit/.mcp.json"),
                                   ("mcp-server", "node_modules/kit/.mcp.json#docs"), ("instructions", "node_modules/kit/AGENTS.md")}
    assert ("skill", A) in old and all(as_written(item).encode() in by_key for item in old.values())
    assert json.loads(by_key)["capabilities"]["skills"].items() >= json.loads(before)["capabilities"]["skills"].items()
    for env in (None, option):
        code, out, err = run_cli(["scan", str(repo), "--locked", "--no-telemetry"], env=env)
        assert code == 0, out + err
    configure(repo, False)
    assert run_cli(["scan", str(repo), "--locked", "--no-telemetry"])[0] == 3
    assert run_cli(["scan", str(repo), "--locked", "--no-telemetry"], env=option)[0] == 0


@links
def test_an_environment_and_a_folder_of_pnpm_can_be_locked(run_cli, make_repo, tmp_path):
    repo = write_tree(make_repo(tmp_path / "repo", {".gitignore": "node_modules/\n.venv/\n", **OWN}), {
        "node_modules/.pnpm/tool@1.0.0/node_modules/tool/cli.js": "let a = 1;\n", ".venv/pyvenv.cfg": "version = 3.12.1\n",
        ".venv/lib/python3.12/site-packages/kit.py": "a = 1\n", "node_modules/.bin/keep": "x\n", ".venv/bin/activate": "x\n"})
    for link, target in (("node_modules/tool", ".pnpm/tool@1.0.0/node_modules/tool"), ("node_modules/.bin/tool", "../tool/cli.js"),
                         (".venv/bin/python3", sys.executable), (".venv/bin/python", "python3"), (".venv/lib64", "lib")):
        (repo / link).symlink_to(target)
    before = locked(run_cli, repo)
    configure(repo, True)
    assert locked(run_cli, repo) == before
    assert run_cli(["scan", str(repo), "--locked", "--no-telemetry"])[0] == 0


def test_the_hash_command_does_not_read_the_variable(run_cli, make_repo, tmp_path):
    repo = write_tree(make_repo(tmp_path / "repo", {**IGNORES, **OWN}), KIT)
    outside = plain(tmp_path / "plain", {**OWN, **KIT})
    for root in (repo, outside):
        for more in ((), ("--json",)):
            asked_for = ["hash", *more, str(root / "skills" / "a")]
            said = run_cli(asked_for)
            assert run_cli(asked_for, env={"SPELLWARDEN_DEPENDENCY_FOLDERS": "true"}) == said
            assert said[0] == (0 if root == repo else 2) and (root != repo or folder_hash(OWN, A) in said[1])
