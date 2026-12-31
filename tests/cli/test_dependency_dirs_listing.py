"""The listing says which dependency folders (`node_modules`, `.venv`, `venv`) it left out: `FileSet.dependency_dirs`, and in
`partly_listed` those of which it lists some files. Outside git they are the folders the walk passes, in a git work tree those that
hold something git ignores. None of them is opened for it, and nothing else of the listing depends on it."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import git, write_tree
from test_files import _symlink
from test_nested_repositories import nested, submodule

from spellwarden_cli import files
from spellwarden_cli.files import FileSet, StagedIndex, list_files
from spellwarden_cli.settings import Settings

SPEED = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
NAMES = {"node_modules", ".venv", "venv"}


def _git_gives_the_list() -> bool:
    try:
        said = subprocess.run(["git", "version"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return False
    found = re.match(r"git version (\d+)\.(\d+)", said)
    return found is not None and (int(found[1]), int(found[2])) >= (2, 32)


lists = pytest.mark.skipif(not _git_gives_the_list(), reason="git before 2.32.0 does not list every ignored folder")
posix = pytest.mark.skipif(sys.platform == "win32", reason="a shell script stands in for git")


def listed(root, **options) -> FileSet:
    return list_files(str(root), Settings(), **options)


def named(fileset: FileSet) -> tuple[tuple[str, ...], set[str]]:
    return fileset.dependency_dirs, set(fileset.partly_listed)


def paths(fileset: FileSet) -> list[str]:
    return [entry.path for entry in fileset.entries]


def codes(notices) -> list[str]:
    return [notice.code for notice in notices]


def the_rest(fileset: FileSet) -> dict:
    """Every field but the two this file is about."""
    return {name: value for name, value in vars(fileset).items() if name not in ("dependency_dirs", "partly_listed")}


def empty(root, *folders: str) -> None:
    for folder in folders:
        root.joinpath(*folder.split("/")).mkdir(parents=True)


@pytest.fixture
def calls(monkeypatch) -> list[tuple[str, ...]]:
    """The arguments of every git call of a listing."""
    seen: list[tuple[str, ...]] = []
    real = files._git

    def spy(executable, top, root, *args, **options):
        seen.append(args)
        return real(executable, top, root, *args, **options)

    monkeypatch.setattr(files, "_git", spy)
    return seen


def script(at, before: str) -> str:
    """A git that runs `before` for each argument `$a` and then hands the call to the real one."""
    at.write_text(f'#!/bin/sh\nfor a; do {before}; done\nexec "{files.find_git()}" "$@"\n', encoding="utf-8")
    at.chmod(0o755)
    return str(at)


def older(tmp_path) -> str:
    return script(tmp_path / "older", '[ "$a" = version ] && echo "git version 2.30.1" && exit 0')


def without_the_list(tmp_path) -> str:
    return script(tmp_path / "without", '[ "$a" = --ignored ] && exit 1')


def without_a_version(tmp_path) -> str:
    return script(tmp_path / "silent", '[ "$a" = version ] && exit 1')


STAND_INS = [older, without_the_list, without_a_version]


# --- outside git ---------------------------------------------------------------------------------------------------------

def test_a_plain_directory_names_the_folders_it_passes(tmp_path):
    write_tree(tmp_path, {"node_modules/x.js": "x", "node_modules/kit/node_modules/y.js": "y", "a/b/.venv/y.py": "y",
                          "Node_Modules2/x.js": "x", "f/venv": "a plain file", "real/z.js": "z"})
    empty(tmp_path, "c/venv", "d")
    _symlink(os.path.join("..", "real"), tmp_path / "d" / "node_modules")
    found = listed(tmp_path)
    assert named(found) == (("a/b/.venv", "c/venv", "d/node_modules", "node_modules"), set())
    assert found.skipped_dirs == found.dependency_dirs
    assert paths(found) == ["Node_Modules2/x.js", "f/venv", "real/z.js"] and found.links == ()


def test_a_name_in_other_letters_is_an_ordinary_folder(tmp_path):
    write_tree(tmp_path, {"Node_Modules/x.js": "x", "a/VENV/y.py": "y"})
    assert named(listed(tmp_path)) == ((), set())


def test_git_and_the_caches_of_python_are_never_named(tmp_path, make_repo):
    content = {"a.py": "a = 1\n", "s/.git/config": "", "__pycache__/x.txt": "x", "b/__pycache__/venv/y.py": "y"}
    plain = listed(write_tree(tmp_path / "plain", content))
    assert named(plain) == ((), set()) and plain.skipped_dirs == ("__pycache__", "b/__pycache__")
    repo = make_repo(tmp_path / "repo", {"a.py": "a = 1\n", ".gitignore": "__pycache__/\n"})
    write_tree(repo, {"__pycache__/x.txt": "x", "b/__pycache__/venv/y.py": "y", "b/c.py": "c = 1\n"})
    for root in (repo, repo / "b"):
        found = listed(root)
        assert named(found) == ((), set()) and found.skipped_dirs == () and found.git_listed


# --- a git work tree -----------------------------------------------------------------------------------------------------

@lists
@pytest.mark.parametrize("ignore, content, folders, expected", [
    ("node_modules/", {"node_modules/kit/a.js": "a", "node_modules/b.js": "b"}, (), "node_modules"),
    ("node_modules/*", {"node_modules/kit/a.js": "a", "node_modules/b.js": "b"}, (), "node_modules"),
    (".venv", {}, ("web/.venv",), "web/.venv"),
    ("node_modules/", {"pkg0/node_modules/kit/a.js": "a"}, (), "pkg0/node_modules"),
    ("venv/", {"a/b/c/venv/lib/a.py": "a"}, (), "a/b/c/venv"),
    ("node_modules", {"node_modules": "a plain file"}, (), None),
], ids=["ignored", "its content ignored", "empty", "parent untracked", "three parents untracked", "plain file"])
def test_a_git_work_tree_names_what_git_ignores(tmp_path, make_repo, ignore, content, folders, expected):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": ignore + "\n"})
    write_tree(repo, content)
    empty(repo, *folders)
    found = listed(repo)
    assert named(found) == ((expected,) if expected else (), set())
    assert paths(found) == [".gitignore", "a.md"]
    assert (found.skipped_dirs, found.links, found.notices, found.errors, found.deselected) == ((), (), (), (), ())


@lists
def test_a_git_work_tree_names_an_ignored_link_to_a_folder(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"real/a.js": "a", "b/a.md": "a", "c/a.md": "a", ".gitignore": "node_modules\n"})
    _symlink("real", repo / "node_modules")
    _symlink("nowhere", repo / "b" / "node_modules")
    _symlink("a.md", repo / "c" / "node_modules")
    assert named(listed(repo)) == (("node_modules",), set())


@lists
def test_a_folder_that_was_read_is_not_named(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"node_modules/kit/a.js": "a", "src/a.py": "a = 1\n",
                                         ".gitignore": "build/\n*.bin\n*.pyc\n"})
    write_tree(repo, {"build/node_modules/a.js": "a", "src/__pycache__/venv/x.bin": b"x"})
    empty(repo, "web/venv")
    found = listed(repo)
    assert named(found) == ((), set()) and "node_modules/kit/a.js" in paths(found)
    # a cache in a dependency folder is read by nobody, so the folder is named for it
    write_tree(repo, {"node_modules/kit/__pycache__/x.pyc": b"x"})
    assert named(listed(repo)) == (("node_modules",), {"node_modules"})


@lists
def test_a_folder_read_in_part_is_marked(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a/node_modules/kit/a.js": "a", ".gitignore": "dist/\nnode_modules/big/\nvenv/\n"})
    write_tree(repo, {"a/node_modules/kit/dist/b.js": "b", "a/node_modules/other/dist/c.js": "c", "a/node_modules/dist/d.js": "d",
                      "b/node_modules/new.js": "untracked and not ignored", "b/node_modules/dist/e.js": "e",
                      "c/node_modules/dist/f.js": "f", "venv/lib/g.py": "g"})
    found = listed(repo)
    assert named(found) == (("a/node_modules", "b/node_modules", "c/node_modules", "venv"), {"a/node_modules", "b/node_modules"})
    assert paths(found) == [".gitignore", "a/node_modules/kit/a.js", "b/node_modules/new.js"]


# --- the scan root in a dependency folder ----------------------------------------------------------------------------------

@lists
@pytest.mark.parametrize("ignore, root", [("node_modules/", "web/node_modules"), ("node_modules/", "web/node_modules/kit"),
                                          ("web/node_modules/*", "web/node_modules/kit"), ("node_modules/", ":(top)web/node_modules")])
def test_an_ignored_scan_root_names_itself_alone(tmp_path, make_repo, calls, ignore, root):
    if ":" in root and sys.platform == "win32":
        pytest.skip("the file system does not take such a name")
    repo = make_repo(tmp_path / "repo", {"web/a.md": "a", ".gitignore": ignore + "\n"})
    top = root.partition("node_modules")[0] + "node_modules"
    write_tree(repo, {f"{top}/kit/a.js": "a", f"{top}/kit/node_modules/b.js": "b", f"{top}/venv/c.py": "c"})
    found = listed(repo.joinpath(*root.split("/")))
    assert named(found) == ((".",), set()) and found.entries == () and found.skipped_dirs == () and found.errors == ()
    assert sum("check-ignore" in call for call in calls) == 1
    assert not [call for call in calls if "--ignored" in call or "version" in call]


@lists
def test_an_ignored_scan_root_is_known_whatever_the_user_says_of_pathspecs(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": "node_modules/\n"})
    write_tree(repo, {"node_modules/kit/a.js": "a"})
    monkeypatch.setenv("GIT_LITERAL_PATHSPECS", "1")
    assert named(listed(repo / "node_modules" / "kit")) == ((".",), set())


@lists
def test_a_scan_root_beside_ignored_packages(tmp_path, make_repo, calls):
    repo = make_repo(tmp_path / "repo", {"node_modules/kit/a.js": "a", "node_modules/kit/node_modules/dep/b.js": "b", "web/a.md": "a",
                                         ".gitignore": "node_modules/*\n!node_modules/kit\n!node_modules/new\ndist/\n.venv/\n"})
    write_tree(repo, {"node_modules/other/c.js": "c", "node_modules/new/d.js": "d", "node_modules/kit/.venv/e.py": "e",
                      "node_modules/kit/node_modules/dep/dist/f.js": "f", "web/.venv/g.py": "g"})
    # partly tracked
    assert named(listed(repo / "node_modules")) == (("kit/.venv", "kit/node_modules"), {"kit/node_modules"})
    # tracked, with folders of its own
    assert named(listed(repo / "node_modules" / "kit")) == ((".venv", "node_modules"), {"node_modules"})
    # neither tracked nor ignored: a pattern takes it back
    assert named(listed(repo / "node_modules" / "new")) == ((), set())
    assert named(listed(repo / "node_modules" / "other")) == ((".",), set())
    assert sum("check-ignore" in call for call in calls) == 4
    calls.clear()
    assert named(listed(repo / "web")) == ((".venv",), set())
    assert not [call for call in calls if "check-ignore" in call]


@lists
def test_a_scan_root_laid_out_like_a_repository_names_its_own_folders(tmp_path, make_repo, calls):
    """Git is started at the top of the work tree there and asked for the one folder."""
    layout = {f"web/{name}": "ref: refs/heads/main\n" for name in ("HEAD", "objects/keep", "refs/keep")}
    repo = make_repo(tmp_path / "repo", {"web/a.md": "a", ".gitignore": "node_modules/\n", **layout})
    write_tree(repo, {"node_modules/a.js": "a", "web/node_modules/a.js": "a", "web/app/node_modules/a.js": "a"})
    assert named(listed(repo / "web")) == (("app/node_modules", "node_modules"), set())
    assert [call for call in calls if "--ignored" in call][0][-2:] == ("--", "web")


# --- the commands --------------------------------------------------------------------------------------------------------

@lists
def test_the_commands_a_listing_makes(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "web/node_modules/a.js": "a", ".gitignore": "venv/\n"})
    write_tree(repo, {"venv/a.py": "a"})
    seen: list[tuple[list[str], dict]] = []
    real = subprocess.run

    def spy(command, *args, **options):
        seen.append((command, options["env"]))
        return real(command, *args, **options)

    monkeypatch.setattr(files.subprocess, "run", spy)
    assert named(listed(repo)) == (("venv",), set())
    untracked, = (one for one in seen if "--others" in one[0] and "--ignored" not in one[0])
    ignored, = (one for one in seen if "--ignored" in one[0])
    assert [part for part in ignored[0] if part not in ("--ignored", "--directory")] == untracked[0]
    assert {"-z", "--directory", "--exclude-standard", "--full-name"} <= set(ignored[0]) and ignored[1] == untracked[1]
    assert sum(command[-1] == "version" for command, _env in seen) == 1
    assert not [command for command, _env in seen if "check-ignore" in command]
    before = len(seen) - 2
    seen.clear()
    listed(repo / "web" / "node_modules")
    again = 0 if files._tells_case(str(repo)) else 1  # `_listed_elsewhere` reads the index once more, for a name in another case
    assert sum("check-ignore" in command for command, _env in seen) == 1 and len(seen) == before + 3 + again
    seen.clear()
    staged = StagedIndex(str(repo)).fileset(Settings())
    assert named(staged) == ((), set())
    assert not [command for command, _env in seen if {"version", "--ignored", "check-ignore"} & set(command)]


@pytest.mark.parametrize("answer, version", [
    (b"git version 2.43.0\n", (2, 43)), (b"git version 2.39.3 (Apple Git-146)\n", (2, 39)), (b"git version 2.32.0.rc1\n", (2, 32)),
    (b"git version 2.47.1.windows.1\r\n", (2, 47)), (b"git version 2.31.9\n", (2, 31)), (b"git version 1.9.5\n", (1, 9)),
    (b"git version 10.0\n", (10, 0)), (b"git version\n", None), (b"", None), (b"git version 2\n", None), (b"\xff\xfe\x00", None),
    (b"git version \xff.\xfe", None), (b"git version " + b"9" * 10_000 + b".1", None), (b"git version 2." + b"9" * 10_000, None),
])
def test_the_version_of_git_is_read_from_its_first_two_numbers(answer, version):
    assert files._git_version(answer) == version


# --- a git that does not give the list -------------------------------------------------------------------------------------

def _mixed(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "part/node_modules/a.js": "a", "whole/node_modules/a.js": "a",
                                         ".gitignore": "/node_modules/\nbuild/\ndist/\n__pycache__/\n"})
    write_tree(repo, {"node_modules/kit/node_modules/a.js": "a", "part/node_modules/dist/b.js": "b", "build/node_modules/a.js": "a",
                      "src/__pycache__/venv/x": "x", "src/a.py": "a = 1\n"})
    empty(repo, "empty/venv")
    return repo


@posix
@pytest.mark.parametrize("stand_in", STAND_INS)
def test_an_older_git_names_the_folders_of_a_walk(tmp_path, make_repo, stand_in):
    repo = _mixed(tmp_path, make_repo)
    nested(repo, "vendor/own", {"node_modules/a.js": "a", "b.js": "b"})
    nested(repo, "own/node_modules", {"a.js": "a"})
    _symlink("build", repo / "to_build")
    _symlink("build", repo / "venv")
    usual, found = listed(repo), listed(repo, git=stand_in(tmp_path))
    assert named(found) == (("build/node_modules", "empty/venv", "node_modules", "part/node_modules", "venv", "whole/node_modules"),
                            {"part/node_modules", "whole/node_modules"})
    assert the_rest(found) == the_rest(usual) and found.skipped_dirs == ()
    if _git_gives_the_list():
        assert named(usual) == (("node_modules", "part/node_modules"), {"part/node_modules"})


@posix
@pytest.mark.parametrize("stand_in", STAND_INS)
def test_a_git_that_does_not_give_the_list(tmp_path, make_repo, stand_in):
    """The scan root in a dependency folder: git is asked about it all the same, and the walk starts there."""
    repo = _mixed(tmp_path, make_repo)
    program = stand_in(tmp_path)
    assert named(listed(repo / "node_modules" / "kit", git=program)) == ((".",), set())
    write_tree(repo, {"whole/node_modules/venv/c.py": "c"})
    assert named(listed(repo / "whole" / "node_modules", git=program)) == (("venv",), {"venv"})


def _unlistable(monkeypatch) -> None:
    real = files._git

    def failing(executable, top, root, *args, **options):
        if "--others" in args and "--exclude-standard" in args:
            raise files._GitFailed("no")
        return real(executable, top, root, *args, **options)

    monkeypatch.setattr(files, "_git", failing)


def _said(found) -> list[str]:
    """The codes of the notices, without the one that Windows adds for every file that git does not track."""
    return [code for code in codes(found.notices) if code != "exec_bits_unknown"]


def test_a_git_that_cannot_list_the_untracked_files_walks_once(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "node_modules/a.js": "a", ".gitignore": ".venv/\n__pycache__/\n"})
    write_tree(repo, {".venv/a.py": "a", "__pycache__/a.txt": "a"})
    walks: list[str] = []
    real = os.walk
    monkeypatch.setattr(files.os, "walk", lambda top, *args, **options: walks.append(top) or real(top, *args, **options))
    without = listed(repo, git="")
    assert named(without) == ((".venv", "node_modules"), set()) and len(walks) == 1
    walks.clear()
    _unlistable(monkeypatch)
    found = listed(repo)
    assert named(found) == ((".venv", "node_modules"), {"node_modules"}) and len(walks) == 1
    assert found.skipped_dirs == without.skipped_dirs == (".venv", "__pycache__", "node_modules")
    assert _said(found) == ["git_unavailable"] and "node_modules/a.js" in paths(found)
    failed = listed(repo, git=str(tmp_path / "no-such-git"))
    assert named(failed) == ((".venv", "node_modules"), set()) and _said(failed) == ["git_unavailable"]


@pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a folder closed to the user")
@pytest.mark.parametrize("stand_in", [None, *STAND_INS])
def test_a_folder_git_cannot_open_has_one_error(tmp_path, make_repo, stand_in):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": "node_modules/\n"})
    write_tree(repo, {"v/w/b.md": "b", "v/c.md": "c", "node_modules/a.js": "a"})
    os.chmod(repo / "v" / "w", 0)
    try:
        found = listed(repo, git=stand_in(tmp_path) if stand_in else None)
    finally:
        os.chmod(repo / "v" / "w", 0o700)
    assert [(error.code, error.path) for error in found.errors] == [("unreadable", "v/w")] and found.notices == ()
    assert named(found) == (("node_modules",), set())


def test_folders_of_another_repository_are_not_named(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": "node_modules/\n"})
    held = {"SKILL.md": "s", ".gitignore": "node_modules/\n"}
    for place in (submodule(repo, "vendor/sub", held), nested(repo, "vendor/own", held)):
        write_tree(Path(place), {"node_modules/kit/a.js": "a"})
    git(repo, "worktree", "add", "-q", str(repo / "vendor" / "tree"))
    write_tree(repo, {"vendor/tree/node_modules/a.js": "a", "web/node_modules/a.js": "a"})
    programs = [None] if sys.platform == "win32" else [None, *(stand_in(tmp_path) for stand_in in STAND_INS)]
    for program in programs:
        found = listed(repo, git=program)
        assert named(found) == (("web/node_modules",), set())
        assert {one.path for one in found.repositories} == {"vendor/own", "vendor/sub", "vendor/tree"}


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="the file system does not take such a name")
def test_a_name_that_is_no_utf_8(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": "node_modules/\n"})
    folder = os.path.join(os.fsencode(repo), b"caf\xe9", b"node_modules")
    try:
        os.makedirs(folder)
    except OSError:
        pytest.skip("the file system refuses the name")
    with open(os.path.join(folder, b"a.js"), "wb") as handle:
        handle.write(b"a")
    for program in (None, older(tmp_path), str(tmp_path / "no-such-git")):
        found = listed(repo, git=program)
        assert named(found) == (("caf\\xe9/node_modules",), set()) and "non_utf8_path" not in codes(found.notices)


# --- what it costs -------------------------------------------------------------------------------------------------------

def test_no_dependency_folder_is_opened(tmp_path, make_repo, monkeypatch):
    content = {"node_modules/kit/a.js": "a", "web/.venv/lib/a.py": "a", "web/a.md": "a"}
    plain = write_tree(tmp_path / "plain", content)
    repo = write_tree(make_repo(tmp_path / "repo", {"tools/venv/a.py": "a", ".gitignore": "node_modules/\n.venv/\n"}), content)
    programs = [None] if sys.platform == "win32" else [None, *(stand_in(tmp_path) for stand_in in STAND_INS)]

    def guarded(real):
        def open_folder(path=".", *args):
            assert not NAMES & set(os.path.relpath(os.fspath(path), tmp_path).split(os.sep)), path
            return real(path, *args)
        return open_folder

    monkeypatch.setattr(os, "scandir", guarded(os.scandir))
    monkeypatch.setattr(os, "listdir", guarded(os.listdir))
    with pytest.raises(AssertionError):
        os.scandir(plain / "node_modules" / "kit")
    assert named(listed(plain)) == (("node_modules", "web/.venv"), set())
    for program in programs:
        assert {"node_modules", "web/.venv"} <= set(listed(repo, git=program).dependency_dirs)
    _unlistable(monkeypatch)
    assert named(listed(repo)) == (("node_modules", "tools/venv", "web/.venv"), {"tools/venv"})


def test_a_file_set_built_by_hand(tmp_path):
    fileset = FileSet(str(tmp_path), (), None, (), ())
    assert (fileset.dependency_dirs, fileset.partly_listed) == ((), frozenset())
    write_tree(tmp_path, {"venv/a.py": "a"})
    found = listed(tmp_path)
    assert found.joined({}).dependency_dirs == found.dependency_dirs == ("venv",)
    marked = FileSet(str(tmp_path), (), None, (), (), dependency_dirs=("venv",), partly_listed=frozenset({"venv"}))
    assert marked.joined({}).partly_listed == {"venv"}


def test_many_ignored_paths_take_linear_time(tmp_path):
    def answer(count: int) -> bytes:
        return b"".join(b"web/p%d/node_modules/kit%d/dist/\0web/build/%d/\0" % (number // 2, number, number)
                        for number in range(count // 2))

    def best(count: int) -> float:
        raw, times = answer(count), []
        for _attempt in range(3):
            started = time.perf_counter()
            found = files._ignored_folders(str(tmp_path), raw, b"web/")
            times.append(time.perf_counter() - started)
            assert len(found) == count // 4 and f"p{count // 4 - 1}/node_modules" in found
        return min(times)

    small, large = best(10_000), best(100_000)
    assert large < 2 * SPEED and large < 40 * small
