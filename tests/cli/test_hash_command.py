"""`spellwarden hash PATH` (1.37.0): the hash of a folder, of its zip and of a scan are one value; without a hash the command says why
and exits 2."""
from __future__ import annotations

import io
import json
import os
import zipfile

import pytest
from advisory_repo import FILES
from conftest import HERMETIC_GIT
from test_advisories_scan import folder_hash

from spellwarden_cli import advisories, discover, files
from spellwarden_cli.settings import Settings


def archive(files: dict, top: str = "") -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w") as handle:
        for path, text in files.items():
            handle.writestr(top + path, text)
    return target.getvalue()


SKILL = {path.removeprefix("skills/report/"): text for path, text in FILES.items() if path.startswith("skills/report/")}


def test_a_folder_and_its_zip_have_the_hash_an_advisory_lists(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", FILES)
    (tmp_path / "flat.zip").write_bytes(archive(SKILL))
    (tmp_path / "top.zip").write_bytes(archive(SKILL, "report-1.0/"))
    expected = folder_hash(FILES, "skills/report")
    for path, beside in ((repo / "skills" / "report", "parts/"), (tmp_path / "flat.zip", "parts/table/SKILL.md"),
                         (tmp_path / "top.zip", "parts/table/SKILL.md")):  # the skill inside it is another skill
        code, out, err = run_cli(["hash", str(path)])
        note = f"spellwarden: the hash counts SKILL.md, scripts/send.sh; not {beside} (--json lists them all)"
        assert (code, out.splitlines(), err.splitlines()) == (0, [expected], [note]), path  # Windows ends a line with CR LF
        code, out, _ = run_cli(["hash", "--json", str(path)])
        assert (code, json.loads(out)) == (0, {"path": str(path), "package_sha256": expected,
                                               "package_sha256_all_files": expected, "reason": None,
                                               "files": ["SKILL.md", "scripts/send.sh"], "left_out": [beside]})
    code, out, err = run_cli(["hash", str(repo / "skills" / "notes")])
    assert (code, out.splitlines(), err) == (0, [folder_hash(FILES, "skills/notes")], "")  # every file counts: nothing to say


def three_hashes(run_cli, home, name: str, root=None) -> tuple:
    """What `spellwarden hash`, a scan of `root` (the repository, or the folder the skills are in) and `scan --user` give for
    `~/.claude/skills/<name>`: each `(hash, reason)`."""
    from datetime import date

    from spellwarden_cli import userscan

    folder = home / ".claude" / "skills" / name
    answer = json.loads(run_cli(["hash", "--json", str(folder)])[1])
    fileset = files.list_files(str(root or folder), Settings(), env={**os.environ, **HERMETIC_GIT})
    found = discover.discover(fileset)
    scanned = [advisories.skill_hash(found, skill) for skill in found.skills if skill.name == name or skill.path == "."]
    seen = []
    real = advisories.check
    try:
        advisories.check = lambda found, listed, notices, **more: seen.extend(
            advisories.skill_hash(found, skill) for skill in found.skills if skill.name == name) or real(found, listed, notices, **more)
        userscan.scan(str(home), "linux", {}, settings=Settings(), as_of=date(2026, 12, 17), inventory=False)
    finally:
        advisories.check = real
    return (answer["package_sha256"], answer["reason"]), *scanned, *seen


NOTES = {"SKILL.md": FILES["skills/notes/SKILL.md"], "lib/a.txt": "a\n"}


def test_the_three_ways_leave_out_what_git_ignores(make_repo, run_cli, tmp_path):
    home = tmp_path / "home"
    prefix = ".claude/skills/notes/"
    repo = make_repo(home, {**{prefix + path: text for path, text in NOTES.items()}, ".gitignore": "*.log\nnode_modules/\n"})
    for path in ("debug.log", "lib/b.log", "node_modules/x/a.js", "__pycache__/a.txt"):
        (repo / prefix / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / prefix / path).write_bytes(b"x\n")
    (repo / prefix / "new.txt").write_bytes(b"not ignored, and not added yet\n")
    expected = folder_hash({**NOTES, "new.txt": "not ignored, and not added yet\n"}, "")
    assert three_hashes(run_cli, home, "notes", repo) == ((expected, None),) * 3
    answer = json.loads(run_cli(["hash", "--json", str(repo / prefix)])[1])
    assert answer["files"] == ["SKILL.md", "lib/a.txt", "new.txt"]
    assert answer["left_out"] == ["__pycache__/", "debug.log", "lib/b.log", "node_modules/"]
    assert answer["package_sha256_all_files"] is None  # `node_modules` is not read
    assert "git ignores files in it; with every file it has no hash" in run_cli(["hash", str(repo / prefix)])[2]


def test_the_command_gives_the_hash_with_the_files_git_ignores_too(make_repo, run_cli, tmp_path):
    folder = make_repo(tmp_path / "repo", {f"notes/{path}": text for path, text in {**NOTES, ".gitignore": "own.sh\n"}.items()}) / "notes"
    (folder / "own.sh").write_bytes(b"echo\n")
    listed = {**NOTES, ".gitignore": "own.sh\n"}
    both = folder_hash(listed, ""), folder_hash({**listed, "own.sh": "echo\n"}, "")
    answer = json.loads(run_cli(["hash", "--json", str(folder)])[1])
    assert (answer["package_sha256"], answer["package_sha256_all_files"]) == both
    code, out, err = run_cli(["hash", str(folder)])
    assert (code, out) == (0, both[0] + "\n") and f"git ignores files in it; with every file the hash is {both[1]}" in err


def test_a_skill_that_git_ignores_itself_is_read_without_git(make_repo, run_cli, tmp_path):
    home = tmp_path / "home"
    make_repo(home, {".gitignore": ".claude/\n"})
    for path, text in {**NOTES, "debug.log": "x\n"}.items():
        target = home / ".claude" / "skills" / "notes" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode())
    expected = (folder_hash({**NOTES, "debug.log": "x\n"}, ""), None)
    command, *user = three_hashes(run_cli, home, "notes", home)  # a scan of the repository does not read the skill at all
    assert command == expected and user == [expected]


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
@pytest.mark.parametrize(("link", "target", "have"), [
    ("same.txt", "lib/a.txt", (True, True, True)),
    ("near.txt", "../../near.txt", (False, True, True)),  # out of the skill, inside the scan root and the home
    ("out.txt", "/etc/hostname", (False, False, False)),
    ("again", "lib", (True, True, False)),
    ("beside", "../../beside", (False, False, False)),
    ("gone.txt", "missing.txt", (False, False, False))])
def test_a_link_gives_the_same_hash_or_a_reason_as_the_readme_says(run_cli, tmp_path, link, target, have):
    home = tmp_path / "home"
    folder = home / ".claude" / "skills" / "notes"
    for path, text in {**NOTES, "../../near.txt": "near\n", "../../beside/b.txt": "b\n"}.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(text.encode())
    (folder / link).symlink_to(target)
    command, *others = three_hashes(run_cli, home, "notes", home / ".claude")
    if len(others) == 1:  # the scan of the folder is incomplete: it names the link as an error and judges no skill
        others.insert(0, (None, link))
    answers = (command, *others)
    assert tuple(digest is not None for digest, _reason in answers) == have, answers
    assert all(digest is not None or link in reason for digest, reason in answers), answers
    assert len({digest for digest, _reason in answers if digest is not None}) <= 1


def test_a_folder_without_a_skill_file_has_a_hash_too(run_cli, tmp_path):
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "a.txt").write_bytes(b"a\n")
    (tmp_path / "plain.zip").write_bytes(archive({"a.txt": "a\n"}))
    assert run_cli(["hash", str(tmp_path / "plain")])[:2] == run_cli(["hash", str(tmp_path / "plain.zip")])[:2] == (
        0, folder_hash({"a.txt": "a\n"}, "") + "\n")


def refused(run_cli, path) -> str:
    code, out, err = run_cli(["hash", str(path)])
    assert (code, out) == (2, "") and err.startswith("spellwarden: no package hash for ")
    code, out, _ = run_cli(["hash", "--json", str(path)])
    answer = json.loads(out)
    assert code == 2 and answer["package_sha256"] is None and answer["reason"] and answer["files"] == answer["left_out"] == []
    return answer["reason"]


def test_why_there_is_no_hash(run_cli, tmp_path):
    folder = tmp_path / "skill"
    (folder / "node_modules" / "x").mkdir(parents=True)
    (folder / "node_modules" / "x" / "a.js").write_bytes(b"a\n")
    (folder / "SKILL.md").write_bytes(SKILL["SKILL.md"].encode())
    assert "node_modules" in refused(run_cli, folder)
    (tmp_path / "modules.zip").write_bytes(archive({"SKILL.md": "x", "node_modules/x/a.js": "a"}))
    assert "node_modules" in refused(run_cli, tmp_path / "modules.zip")
    (tmp_path / "bad.zip").write_bytes(b"not a zip")
    assert "bad_zip" in refused(run_cli, tmp_path / "bad.zip")
    (tmp_path / "up.zip").write_bytes(archive({"SKILL.md": "x", "../up.txt": "a"}))
    assert "unsafe_path" in refused(run_cli, tmp_path / "up.zip")
    (tmp_path / "empty").mkdir()
    refused(run_cli, tmp_path / "empty")
    refused(run_cli, tmp_path / "missing")


@pytest.mark.skipif(os.name == "nt", reason="needs symbolic links")
def test_a_folder_with_a_link_that_is_not_read_has_no_hash(run_cli, tmp_path):
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain" / "a.txt").write_bytes(b"a\n")
    (tmp_path / "outside.txt").write_bytes(b"b\n")
    os.symlink(tmp_path / "outside.txt", tmp_path / "plain" / "b.txt")
    refused(run_cli, tmp_path / "plain")
