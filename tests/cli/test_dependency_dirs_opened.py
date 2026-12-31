"""With the setting `dependency_folders` the listing enters `node_modules`, `.venv` and `venv` as it enters any folder. What the
listing has without the setting stays as it is, and what the setting adds is marked: `added` on an entry or a link, `opened_dirs` for
the folders, and `added_unread` for the paths that the settings drop or that are too large."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest
from conftest import write_tree
from test_dependency_dirs_listing import empty, lists, older, posix
from test_discover import _case_sensitive
from test_files import _symlink
from test_nested_repositories import nested, submodule

from spellwarden_cli import files
from spellwarden_cli.files import FILE_MAX, SKIP_DIRS, FileEntry, FileSet, LinkEntry, StagedIndex, cache_listing, list_files
from spellwarden_cli.settings import Settings

links = pytest.mark.skipif(sys.platform == "win32", reason="making a link needs a right on Windows")
closed_to_the_user = pytest.mark.skipif(sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() == 0,
                                        reason="needs a folder closed to the user")
NOT_ENTERED = (".git", "__pycache__")


def both(root, *, include=(), exclude=(), **options) -> tuple[FileSet, FileSet]:
    """The listing without the setting and with it. The first is part of the second in every test of this file."""
    without, opened = (list_files(str(root), Settings(include=include, exclude=exclude, dependency_folders=on), **options)
                       for on in (False, True))
    assert_part_of(without, opened)
    return without, opened


def assert_part_of(without: FileSet, opened: FileSet) -> None:
    for name in ("entries", "links", "caches", "caches_too_large", "too_large", "deselected", "errors", "notices", "documents"):
        assert set(getattr(without, name)) <= set(getattr(opened, name)), name
    for name in ("skipped_dirs", "repositories", "repo_prefix", "git_listed", "installed"):
        assert getattr(without, name) == getattr(opened, name), name
    assert without.cache_targets.items() <= opened.cache_targets.items()
    for name in ("entries", "links", "caches"):
        kept = set(getattr(without, name))
        assert all(item.added != (item in kept) for item in getattr(opened, name)), name
        assert [item for item in getattr(opened, name) if not item.added] == list(getattr(without, name)), name
    for name in ("entries", "links"):
        assert paths(getattr(opened, name)) == sorted(paths(getattr(opened, name)))
    every = [*paths(opened.entries), *paths(opened.links), *opened.too_large, *opened.deselected, *paths(opened.caches)]
    assert len(every) == len(set(every))
    assert opened.added_unread == {*opened.deselected, *opened.too_large} - {*without.deselected, *without.too_large}
    assert len(set(opened.errors)) == len(opened.errors)


def paths(items) -> list[str]:
    return [item.path for item in items]


def added(fileset: FileSet) -> list[str]:
    return [item.path for item in (*fileset.entries, *fileset.links) if item.added]


def said(notices) -> list[tuple[str, str]]:
    """Without the notice that Windows adds for every file that git does not track."""
    return [(notice.code, notice.path) for notice in notices if notice.code != "exec_bits_unknown"]


# --- without the setting -------------------------------------------------------------------------------------------------

def test_without_the_option_nothing_is_marked(tmp_path, make_repo):
    content = {"a.py": "a = 1\n", "node_modules/kit/a.js": "a", "web/.venv/b.py": "b", "__pycache__/a.cpython-312.pyc": b"x"}
    plain = write_tree(tmp_path / "plain", content)
    repo = write_tree(make_repo(tmp_path / "repo", {".gitignore": "node_modules/\n.venv/\n__pycache__/\n"}), content)
    for root in (plain, repo):
        found = list_files(str(root), Settings())
        assert (found.reads_dependency_folders, found.opened_dirs, found.added_unread) == (False, (), frozenset())
        assert found.skip_names == SKIP_DIRS and found.left_out_dirs == found.skipped_dirs
        assert found.dependency_dirs == ("node_modules", "web/.venv") and added(found) == [] and len(found.caches) == 1
        assert not any(cache.added for cache in found.caches)
    by_hand = FileSet(str(tmp_path), (), None, (), ())
    assert (by_hand.reads_dependency_folders, by_hand.opened_dirs, by_hand.added_unread) == (False, (), frozenset())
    assert FileEntry("a", 1, False, True) == FileEntry("a", 1, False, True, False, False) and LinkEntry("a", True).added is False


# --- outside git ---------------------------------------------------------------------------------------------------------

def test_the_folders_of_a_plain_directory_are_entered_at_every_depth(tmp_path):
    write_tree(tmp_path, {"a.js": "a", "node_modules/kit/a.js": "abc", "node_modules/kit/node_modules/dep/b.js": "b",
                          "web/.venv/lib/venv/c.py": "c", "node_modules/kit/.git/config": "x", "node_modules/kit/m.py": "m = 1\n",
                          "node_modules/kit/__pycache__/m.cpython-312.pyc": b"x", "node_modules/kit/__pycache__/notes.txt": "x",
                          "node_modules/.git/HEAD": "x", "__pycache__/a.cpython-312.pyc": b"x"})
    empty(tmp_path, "empty/venv")
    tool = write_tree(tmp_path, {"node_modules/kit/tool.sh": "x"}) / "node_modules" / "kit" / "tool.sh"
    tool.chmod(0o755)
    without, opened = both(tmp_path)
    by_path = {entry.path: entry for entry in opened.entries}
    assert by_path["node_modules/kit/a.js"] == FileEntry("node_modules/kit/a.js", 3, False, False, added=True)
    assert by_path["node_modules/kit/tool.sh"].executable is (sys.platform != "win32")
    assert sorted(added(opened)) == ["node_modules/kit/a.js", "node_modules/kit/m.py", "node_modules/kit/node_modules/dep/b.js",
                                     "node_modules/kit/tool.sh", "web/.venv/lib/venv/c.py"]
    assert opened.opened_dirs == ("empty/venv", "node_modules", "node_modules/kit/node_modules", "web/.venv", "web/.venv/lib/venv")
    assert (opened.dependency_dirs, opened.partly_listed, opened.reads_dependency_folders) == ((), frozenset(), True)
    assert opened.skip_names == NOT_ENTERED
    assert opened.skipped_dirs == without.skipped_dirs == ("__pycache__", "empty/venv", "node_modules", "web/.venv")
    assert paths(opened.caches) == ["__pycache__/a.cpython-312.pyc", "node_modules/kit/__pycache__/m.cpython-312.pyc"]
    assert "node_modules/kit/.git" not in repr(opened) and opened.errors == ()


def test_a_directory_without_such_a_folder_still_says_that_the_option_was_on(tmp_path):
    without, opened = both(write_tree(tmp_path, {"a.js": "a"}))
    assert opened.reads_dependency_folders and opened.skip_names == NOT_ENTERED and opened.opened_dirs == ()
    assert opened.entries == without.entries


# --- links ---------------------------------------------------------------------------------------------------------------

@links
def test_links_are_listed_and_not_entered(tmp_path):
    write_tree(tmp_path, {"real/z.js": "z", "node_modules/kit/a.js": "a"})
    empty(tmp_path, "web")
    for target, place in (("a.js", "node_modules/kit/file"), ("../../real", "node_modules/kit/folder"), ("nowhere", "node_modules/kit/none"),
                          ("..", "node_modules/kit/loop"), ("../../real", "node_modules/kit/venv"), ("../real", "web/node_modules")):
        _symlink(target, tmp_path.joinpath(*place.split("/")))
    without, opened = both(tmp_path)
    assert without.dependency_dirs == ("node_modules", "web/node_modules")
    assert opened.links == tuple(LinkEntry(path, False, True) for path in (
        "node_modules/kit/file", "node_modules/kit/folder", "node_modules/kit/loop", "node_modules/kit/none", "node_modules/kit/venv",
        "web/node_modules"))
    assert paths(opened.entries) == ["node_modules/kit/a.js", "real/z.js"]
    assert (opened.opened_dirs, opened.dependency_dirs, opened.errors) == (("node_modules",), (), ())


@links
@lists
def test_an_ignored_link_with_such_a_name_is_a_link(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"real/a.js": "a", ".gitignore": "/node_modules\n"})
    _symlink("real", repo / "node_modules")
    _symlink("real", repo / "venv")  # git lists this one
    _without, opened = both(repo)
    assert opened.links == (LinkEntry("node_modules", False, True), LinkEntry("venv", False))
    assert (opened.opened_dirs, opened.dependency_dirs) == ((), ())


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has junctions")
def test_a_junction_to_its_own_parent_ends_the_walk(tmp_path):
    write_tree(tmp_path, {"node_modules/kit/a.js": "a", "web/b.js": "b"})
    for place, target in (("node_modules/kit/up", "node_modules"), ("web/venv", "web")):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path.joinpath(*place.split("/"))), str(tmp_path / target)],
                       capture_output=True, check=True)
    _without, opened = both(tmp_path)
    assert opened.links == (LinkEntry("node_modules/kit/up", False, True), LinkEntry("web/venv", False, True))
    assert paths(opened.entries) == ["node_modules/kit/a.js", "web/b.js"]
    assert (opened.opened_dirs, opened.dependency_dirs) == (("node_modules",), ())


def test_a_folder_that_leads_elsewhere_without_being_a_symbolic_link_is_a_link(tmp_path, monkeypatch):
    """A junction, as Windows has it: a folder for `os.walk` and `stat`, and a link for `dependency_folders.is_link`."""
    write_tree(tmp_path, {"node_modules/kit/a.js": "a", "node_modules/up/b.js": "b", "venv/c.py": "c"})
    junctions = {os.path.join(str(tmp_path), "node_modules", "up"), os.path.join(str(tmp_path), "venv")}
    monkeypatch.setattr(files.dependency_folders, "is_link", lambda place: os.path.normpath(place) in junctions)
    _without, opened = both(tmp_path)
    assert opened.links == (LinkEntry("node_modules/up", False, True), LinkEntry("venv", False, True))
    assert (paths(opened.entries), opened.opened_dirs, opened.dependency_dirs) == (["node_modules/kit/a.js"], ("node_modules",), ())


# --- a git work tree -----------------------------------------------------------------------------------------------------

@lists
def test_a_git_work_tree_adds_what_git_ignores_in_them_and_nothing_else(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "part/node_modules/kit/run.sh": "x", "part/node_modules/gone.js": "x"},
                     {"part/node_modules/kit/run.sh": "100755"})
    write_tree(repo, {".gitignore": "/node_modules/\nbuild/\ndist/\n", "node_modules/kit/a.js": "a", "build/node_modules/b.js": "b",
                      "part/node_modules/dist/c.js": "c", "part/node_modules/new.js": "listed by git", "part/dist/d.js": "d"})
    (repo / "part" / "node_modules" / "gone.js").unlink()
    submodule(repo, "part/node_modules/sub", {"s.js": "s"})
    nested(repo, "part/node_modules/own", {"o.js": "o"})
    without, opened = both(repo)
    assert added(opened) == ["node_modules/kit/a.js", "part/node_modules/dist/c.js"]
    assert opened.opened_dirs == ("node_modules", "part/node_modules") and opened.dependency_dirs == () == opened.skipped_dirs
    by_path = {entry.path: entry for entry in opened.entries}
    assert by_path["part/node_modules/kit/run.sh"] == FileEntry("part/node_modules/kit/run.sh", 1, True, True)
    assert by_path["part/node_modules/new.js"].added is False
    assert {one.path for one in opened.repositories} == {"part/node_modules/own", "part/node_modules/sub"}
    assert opened.notices == without.notices and ("file_missing", "part/node_modules/gone.js") in said(opened.notices)
    assert "build" not in repr(opened)


@lists
def test_a_repository_in_an_ignored_folder_is_read_like_its_neighbours(tmp_path, make_repo):
    """Git does not name it there, so no notice speaks for it."""
    repo = make_repo(tmp_path / "repo", {".gitignore": "node_modules/\n"})
    nested(repo, "node_modules/own", {"o.js": "o"})
    _without, opened = both(repo)
    assert added(opened) == ["node_modules/own/o.js"] and opened.repositories == ()


@lists
def test_an_ignored_scan_root_is_read_whole(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", ".gitignore": "node_modules/\n"})
    write_tree(repo, {"node_modules/kit/a.js": "a", "node_modules/kit/node_modules/b.js": "b", "node_modules/kit/lib/c.js": "c",
                      "node_modules/other/d.js": "d"})
    without, opened = both(repo / "node_modules" / "kit")
    assert without.entries == () and added(opened) == ["a.js", "lib/c.js", "node_modules/b.js"]
    assert (opened.opened_dirs, opened.dependency_dirs, opened.skipped_dirs) == ((".", "node_modules"), (), ())
    assert opened.left_out_dirs == () and opened.repo_prefix == "node_modules/kit/"
    # `exclude` for every file leaves the root itself out, and an `include` leaves out the folders it does not reach
    for pattern in ("**", "**/*"):
        _without, opened = both(repo / "node_modules" / "kit", exclude=(pattern,))
        assert (opened.opened_dirs, opened.dependency_dirs, opened.deselected) == ((), (".",), ())
    _without, opened = both(repo / "node_modules" / "kit", include=("lib/**",))
    assert (added(opened), opened.opened_dirs, opened.dependency_dirs) == (["lib/c.js"], (".",), ("node_modules",))
    assert opened.deselected == ("a.js",)

    # files of the root that the listing has already, compiled ones among them
    tracked = make_repo(tmp_path / "tracked", {"venv/lib/a.py": "a = 1\n"})
    write_tree(tracked, {".gitignore": "*.pyc\n", "venv/lib/a.pyc": b"x", "venv/lib/big.pyc": b"x" * (FILE_MAX + 1),
                         "venv/lib/__pycache__/a.cpython-312.pyc": b"x", "venv/lib/c/other.pyc": b"x"})
    monkeypatch.setattr(files, "_root_is_ignored", lambda *_args: True)
    without, opened = both(tracked / "venv" / "lib")
    assert paths(without.caches) == ["a.pyc", "__pycache__/a.cpython-312.pyc"] and without.caches_too_large == ("big.pyc",)
    assert opened.caches == without.caches and opened.caches_too_large == ("big.pyc",) and opened.too_large == ()
    assert added(opened) == ["c/other.pyc"] and opened.opened_dirs == (".",)


@links
@lists
def test_a_cache_behind_a_link_stays_as_it_is(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"venv/lib/a.py": "a = 1\n"})
    write_tree(repo, {".gitignore": "*.pyc\n__pycache__\n", "venv/lib/c/a.cpython-312.pyc": b"x"})
    _symlink("c", repo / "venv" / "lib" / "__pycache__")
    monkeypatch.setattr(files, "_root_is_ignored", lambda *_args: True)
    without, opened = both(repo / "venv" / "lib")
    assert without.cache_targets == opened.cache_targets == {"__pycache__/a.cpython-312.pyc": "c/a.cpython-312.pyc"}
    assert opened.caches == without.caches and added(opened) == ["c/a.cpython-312.pyc"]


@posix
def test_an_older_git_opens_what_the_walk_names(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "whole/node_modules/a.js": "a"})
    write_tree(repo, {".gitignore": "/node_modules/\nbuild/\n", "node_modules/b.js": "b", "build/node_modules/c.js": "c"})
    nested(repo, "own/node_modules", {"d.js": "d"})
    _symlink("a.md", repo / "x")
    _symlink("whole", repo / "venv")  # git lists it as a link, and the walk names it
    without, opened = both(repo, git=older(tmp_path))
    assert "venv" in without.dependency_dirs
    assert added(opened) == ["build/node_modules/c.js", "node_modules/b.js"]
    assert opened.opened_dirs == ("build/node_modules", "node_modules", "whole/node_modules") and opened.dependency_dirs == ()
    assert opened.links == (LinkEntry("venv", False), LinkEntry("x", False))


def test_a_git_that_cannot_list_the_untracked_files_opens_them_too(tmp_path, make_repo, monkeypatch):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "node_modules/a.js": "a", ".gitignore": ".venv/\n"})
    write_tree(repo, {".venv/b.py": "b", "node_modules/c.js": "c"})
    real = files._git

    def failing(executable, top, root, *args, **options):
        if "--others" in args:
            raise files._GitFailed("no")
        return real(executable, top, root, *args, **options)

    monkeypatch.setattr(files, "_git", failing)
    _without, opened = both(repo)
    assert added(opened) == [".venv/b.py", "node_modules/c.js"] and opened.skipped_dirs == (".venv", "node_modules")
    assert opened.opened_dirs == (".venv", "node_modules") and opened.git_listed
    assert said(opened.notices) == [("git_unavailable", "")]


# --- the settings, and what is too large ---------------------------------------------------------------------------------

def test_the_settings_decide_on_every_added_file(tmp_path):
    zipped = b"PK\x03\x04" + b"\0" * FILE_MAX
    write_tree(tmp_path, {"a.js": "a", "b.txt": "b", "node_modules/kit/a.js": "a", "node_modules/kit/b.txt": "b",
                          "node_modules/big/c.js": "c", "node_modules/big/deep/d.js": "d", "web/venv/e.py": "e",
                          "node_modules/kit/venv/f.py": "f", "node_modules/exact.bin": b"x" * FILE_MAX, "large.bin": b"x" * (FILE_MAX + 1),
                          "node_modules/large.bin": b"x" * (FILE_MAX + 1), "node_modules/book.docx": zipped})
    without, opened = both(tmp_path, exclude=("**/*.txt", "node_modules/big/**", "web/venv/**", "node_modules/kit/venv/**"))
    assert added(opened) == ["node_modules/book.docx", "node_modules/exact.bin", "node_modules/kit/a.js"]
    assert opened.documents == {"node_modules/book.docx"}
    assert opened.opened_dirs == ("node_modules",) and opened.dependency_dirs == ("node_modules/kit/venv", "web/venv")
    assert without.deselected == ("b.txt",) and opened.deselected == ("b.txt", "node_modules/big", "node_modules/kit/b.txt")
    assert without.too_large == ("large.bin",) and opened.too_large == ("large.bin", "node_modules/large.bin")
    assert opened.added_unread == {"node_modules/big", "node_modules/kit/b.txt", "node_modules/large.bin"}

    _without, opened = both(tmp_path, include=("node_modules/kit/*.js",))
    assert paths(opened.entries) == ["node_modules/kit/a.js"] and opened.dependency_dirs == ("node_modules/kit/venv", "web/venv")
    _without, opened = both(tmp_path, include=("*.js",))
    assert (added(opened), opened.opened_dirs, opened.dependency_dirs) == ([], (), ("node_modules", "web/venv"))


@lists
def test_what_the_settings_drop_without_the_option_is_not_marked(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"node_modules/big/a.js": "a", "node_modules/b.txt": "b"})
    write_tree(repo, {".gitignore": "dist/\n", "node_modules/big/dist/c.js": "c", "node_modules/dist/d.txt": "d"})
    without, opened = both(repo, exclude=("node_modules/big/**", "**/*.txt"))
    assert without.deselected == ("node_modules/b.txt", "node_modules/big/a.js")
    assert opened.added_unread == {"node_modules/big", "node_modules/dist/d.txt"}


@links
@lists
def test_a_folder_in_the_place_of_a_tracked_link_is_dropped_once(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"venv/a.py": "a"})
    _symlink("a.py", repo / "venv" / "big")
    subprocess.run(["git", "-C", str(repo), "add", "venv"], check=True)
    (repo / "venv" / "big").unlink()
    write_tree(repo, {".gitignore": "*.js\n", "venv/big/b.js": "b", "venv/c.js": "c"})
    without, opened = both(repo, exclude=("venv/big/**",))
    assert without.deselected == opened.deselected == ("venv/big",) and opened.added_unread == frozenset()
    assert added(opened) == ["venv/c.js"]


@links
def test_the_settings_decide_on_links_too(tmp_path):
    write_tree(tmp_path, {"real/a.js": "a", "node_modules/kit/a.js": "a"})
    _symlink("a.js", tmp_path / "node_modules" / "kit" / "drop")
    _symlink("real", tmp_path / "venv")
    _without, opened = both(tmp_path, exclude=("**/drop", "venv/**"))
    assert opened.links == () and opened.added_unread == {"node_modules/kit/drop", "venv"} == set(opened.deselected)
    assert opened.dependency_dirs == ()


# --- names that differ in case -------------------------------------------------------------------------------------------

def test_an_added_file_never_drops_a_listed_one(tmp_path, make_repo):
    if not _case_sensitive(tmp_path):
        pytest.skip("the file system folds case")
    plain = write_tree(tmp_path / "plain", {"Node_Modules/kit/a.js": "a", "node_modules/kit/A.js": "b", "node_modules/kit/x.js": "x",
                                            "node_modules/kit/X.js": "y", "node_modules/kit/ok.js": "ok"})
    _without, opened = both(plain)
    assert paths(opened.entries) == ["Node_Modules/kit/a.js", "node_modules/kit/ok.js"]
    assert said(opened.errors) == [("case_collision", path) for path in (
        "node_modules/kit/A.js", "node_modules/kit/X.js", "node_modules/kit/x.js")]

    repo = make_repo(tmp_path / "repo", {"node_modules/kit/a.js": "a", "node_modules/kit/caf\u00e9.js": "a"})
    write_tree(repo, {".gitignore": "A.js\ncafe*\n", "node_modules/kit/A.js": "b", "node_modules/kit/cafe\u0301.js": "b"})
    _without, opened = both(repo)
    assert paths(opened.entries) == [".gitignore", "node_modules/kit/a.js", "node_modules/kit/caf\u00e9.js"]
    assert said(opened.errors) == [("case_collision", "node_modules/kit/A.js"), ("case_collision", "node_modules/kit/cafe\u0301.js")]
    _without, opened = both(repo, twins=True)
    assert added(opened) == ["node_modules/kit/A.js", "node_modules/kit/cafe\u0301.js"] and opened.errors == ()
    # two names of one file (a hard link) on a file system that tells them apart are two files for whoever loads them
    os.unlink(repo / "node_modules" / "kit" / "A.js")
    os.link(repo / "node_modules" / "kit" / "a.js", repo / "node_modules" / "kit" / "A.js")
    _without, opened = both(repo)
    assert ("case_collision", "node_modules/kit/A.js") in said(opened.errors)


@lists
def test_a_listed_name_that_the_disk_spells_otherwise_is_the_same_file(tmp_path, make_repo, monkeypatch):
    """A file system that ignores case, where the index has a name in other letters: `os.path.samefile` says it is one file."""
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "Node_Modules/kit/a.js": "a", "Node_Modules/kit/b.js": "b"})
    if not _case_sensitive(tmp_path):
        pytest.skip("the file system folds case, and git decides what is listed")
    os.rename(repo / "Node_Modules", repo / "node_modules")
    write_tree(repo, {".gitignore": "node_modules/\n", "node_modules/kit/c.js": "c"})
    _without, opened = both(repo)
    assert said(opened.errors) == [("case_collision", "node_modules/kit/a.js"), ("case_collision", "node_modules/kit/b.js")]
    monkeypatch.setattr(files, "_same_file", lambda one, other: one.casefold() == other.casefold())
    _without, opened = both(repo)
    assert opened.errors == () and added(opened) == ["node_modules/kit/c.js"]


# --- what cannot be read -------------------------------------------------------------------------------------------------

@closed_to_the_user
def test_a_folder_that_cannot_be_opened_is_an_error(tmp_path, make_repo):
    content = {"a.md": "a", "node_modules/kit/a.js": "a", "node_modules/shut/b.js": "b", "venv/c.py": "c",
               "node_modules/kit/.venv/d.py": "d"}
    plain = write_tree(tmp_path / "plain", content)
    repo = write_tree(make_repo(tmp_path / "repo", {".gitignore": "node_modules/\nvenv/\n"}), content)
    for root in (plain, repo):
        shut = [root / "node_modules" / "shut", root / "venv", root / "node_modules" / "kit" / ".venv"]
        for folder in shut:
            os.chmod(folder, 0)
        try:
            without, opened = both(root)
            excluded = both(root, exclude=("venv/**", "node_modules/**"))[1]
        finally:
            for folder in shut:
                os.chmod(folder, 0o700)
        assert without.errors == () == excluded.errors
        assert said(opened.errors) == [("unreadable", path) for path in ("node_modules/kit/.venv", "node_modules/shut", "venv")]
        assert opened.errors[1] == files._unlisted("node_modules/shut", "Permission denied")
        assert opened.opened_dirs == ("node_modules",) and opened.dependency_dirs == ("node_modules/kit/.venv", "venv")
        assert added(opened) == ["node_modules/kit/a.js"]


@closed_to_the_user
@pytest.mark.parametrize("stand_in", [None, older])
def test_a_folder_that_git_could_not_open_either_has_one_error(tmp_path, make_repo, stand_in):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "node_modules/a.js": "a"})
    write_tree(repo, {".gitignore": "dist/\n", "node_modules/dist/b.js": "b", "node_modules/shut/c.js": "c", "venv/d.py": "d"})
    shut = [repo / "node_modules" / "shut", repo / "venv"]
    for folder in shut:
        os.chmod(folder, 0)
    try:
        without, opened = both(repo, git=stand_in(tmp_path) if stand_in else None)
    finally:
        for folder in shut:
            os.chmod(folder, 0o700)
    assert set(said(without.errors)) == {("unreadable", "node_modules/shut"), ("unreadable", "venv")} and opened.errors == without.errors
    assert added(opened) == ["node_modules/dist/b.js"] and opened.opened_dirs == ("node_modules",)


@pytest.mark.skipif(sys.platform in ("win32", "darwin"), reason="the file system does not take such a name")
def test_names_that_are_no_utf_8_are_said(tmp_path, make_repo):
    plain = write_tree(tmp_path / "plain", {"a.md": "a", "node_modules/a.js": "a"})
    repo = write_tree(make_repo(tmp_path / "repo", {"venv/a.py": "a"}), {".gitignore": "node_modules/\n", "node_modules/a.js": "a",
                                                                         "a.md": "a"})
    for root in (plain, repo):
        folder = os.path.join(os.fsencode(root), b"node_modules", b"caf\xe9", b"venv")
        try:
            os.makedirs(folder)
        except OSError:
            pytest.skip("the file system refuses the name")
        for place in (os.path.join(folder, b"b.js"), os.path.join(os.fsencode(root), b"node_modules", b"\xff.js")):
            with open(place, "wb") as handle:
                handle.write(b"b")
        without, opened = both(root)
        assert [notice for notice in opened.notices if notice not in without.notices] == [
            files.Notice("non_utf8_path", "node_modules/\\xff.js", "path is not valid UTF-8; skipped")]
        inner = os.fsdecode(b"node_modules/caf\xe9/venv")
        assert added(opened) == ["node_modules/a.js", inner + "/b.js"] and opened.read(inner + "/b.js") == b"b"
        assert opened.opened_dirs == ("node_modules", inner) and opened.left_out_dirs == ()
    # a tracked file with such a name, or in a folder with one, is said once and stays unread as in any folder
    os.mkdir(os.path.join(os.fsencode(repo), b"venv", b"\xfe"))
    for name in (b"\xfe.py", os.path.join(b"\xfe", b"d.py")):
        with open(os.path.join(os.fsencode(repo), b"venv", name), "wb") as handle:
            handle.write(b"b")
    subprocess.run(["git", "-C", str(repo), "add", "venv"], check=True)
    write_tree(repo, {".gitignore": "node_modules/\ndist/\n", "venv/dist/c.py": "c"})
    _without, opened = both(repo)
    assert [path for code, path in said(opened.notices) if code == "non_utf8_path" and path.startswith("venv")] == [
        "venv/\\xfe.py", "venv/\\xfe/d.py"]
    assert "venv/dist/c.py" in added(opened) and not [path for path in added(opened) if "\udcfe" in path]


def test_a_file_that_disappears_is_missing(tmp_path, monkeypatch):
    write_tree(tmp_path, {"node_modules/a.js": "a", "node_modules/b.js": "b"})
    real = os.lstat

    def lstat(place, *args, **options):
        if os.fspath(place).endswith("b.js"):
            raise FileNotFoundError(2, "gone")
        return real(place, *args, **options)

    monkeypatch.setattr(files.os, "lstat", lstat)
    without, opened = both(tmp_path)
    assert added(opened) == ["node_modules/a.js"] and opened.errors == ()
    assert said(opened.notices) == [*said(without.notices), ("file_missing", "node_modules/b.js")]


def test_windows_says_once_that_it_has_no_executable_bit(tmp_path, make_repo):
    content = {"node_modules/tool.sh": "x"}
    plain = write_tree(tmp_path / "plain", {"a.sh": "a", **content})
    repo = write_tree(make_repo(tmp_path / "repo", {".gitignore": "node_modules/\n"}), content)
    for root in (plain, repo):
        (root / "node_modules" / "tool.sh").chmod(0o755)
        opened = both(root, platform="win32")[1]
        assert [notice.code for notice in opened.notices].count("exec_bits_unknown") == 1
        assert not any(entry.executable for entry in opened.entries)


# --- what was left out, the staged index and the caches ------------------------------------------------------------------

def test_what_the_listing_left_out(tmp_path):
    write_tree(tmp_path, {"a.py": "a = 1\n", "__pycache__/x.txt": "x", "node_modules/a.js": "a", "web/venv/b.py": "b",
                          "node_modules/kit/.venv/c.py": "c", "node_modules/kit/__pycache__/y.txt": "y"})
    without, opened = both(tmp_path, exclude=("web/venv/**", "node_modules/kit/.venv/**"))
    assert without.left_out_dirs == without.skipped_dirs == ("__pycache__", "node_modules", "web/venv")
    assert opened.skipped_dirs == without.skipped_dirs
    assert opened.left_out_dirs == ("__pycache__", "node_modules/kit/.venv", "web/venv")
    assert (without.skip_names, opened.skip_names) == (SKIP_DIRS, NOT_ENTERED)


def test_a_staged_listing_has_no_such_folder(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"a.md": "a", "node_modules/a.js": "a", ".gitignore": "venv/\n"})
    write_tree(repo, {"venv/b.py": "b"})
    with StagedIndex(str(repo)) as index:
        without, opened = (index.fileset(Settings(dependency_folders=on)) for on in (False, True))
    assert opened == without and paths(opened.entries) == [".gitignore", "a.md", "node_modules/a.js"]
    assert (opened.opened_dirs, opened.added_unread, opened.reads_dependency_folders) == ((), frozenset(), False)
    assert opened.skip_names == SKIP_DIRS and added(opened) == []


@lists
def test_the_caches_beside_added_files(tmp_path, make_repo):
    repo = make_repo(tmp_path / "repo", {"src/a.py": "a = 1\n", "venv/lib/b.py": "b = 1\n"})
    write_tree(repo, {".gitignore": "__pycache__/\n*.pyc\nnode_modules/\n", "src/__pycache__/a.cpython-312.pyc": b"x",
                      "venv/lib/__pycache__/b.cpython-312.pyc": b"xy", "venv/lib/b.pyc": b"x",
                      "node_modules/kit/c.py": "c = 1\n", "node_modules/kit/__pycache__/c.cpython-312.pyc": b"x",
                      "node_modules/only/__pycache__/d.cpython-312.pyc": b"x",
                      "node_modules/kit/__pycache__/drop.cpython-312.pyc": b"x", "node_modules/kit/large.pyc": b"x" * (FILE_MAX + 1),
                      "node_modules/kit/__pycache__/large.cpython-312.pyc": b"x" * (FILE_MAX + 1)})
    without, opened = both(repo, exclude=("**/drop*",))
    assert paths(without.caches) == ["src/__pycache__/a.cpython-312.pyc"]
    assert opened.caches == (
        FileEntry("node_modules/kit/__pycache__/c.cpython-312.pyc", 1, False, False, added=True),
        FileEntry("node_modules/only/__pycache__/d.cpython-312.pyc", 1, False, False, added=True), without.caches[0],
        FileEntry("venv/lib/__pycache__/b.cpython-312.pyc", 2, False, False, added=True))
    assert added(opened) == ["node_modules/kit/c.py", "venv/lib/b.pyc"]
    assert opened.caches_too_large == ("node_modules/kit/__pycache__/large.cpython-312.pyc",)
    assert opened.too_large == ("node_modules/kit/large.pyc",) and opened.deselected == ()
    # the function by itself: today's answer for every caller, and with the names of the option the tracked ones too
    tracked = [entry for entry in without.entries if entry.path == "venv/lib/b.py"]
    assert cache_listing(str(repo), tracked, git=True).entries == ()
    assert paths(cache_listing(str(repo), tracked, git=True, skip=opened.skip_names).entries) == [
        "venv/lib/b.pyc", "venv/lib/__pycache__/b.cpython-312.pyc"]


@links
def test_a_linked_cache_folder_that_leaves_the_scan_root_is_refused(tmp_path):
    write_tree(tmp_path, {"out/c.cpython-312.pyc": b"x", "root/node_modules/kit/c.py": "c = 1\n"})
    _symlink("../../../out", tmp_path / "root" / "node_modules" / "kit" / "__pycache__")
    without, opened = both(tmp_path / "root")
    assert without.errors == () and said(opened.errors) == [("unreadable", "node_modules/kit/__pycache__")]
    assert both(tmp_path / "root", exclude=("node_modules/kit/__pycache__/**",))[1].errors == ()


# --- the two listings side by side ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("ignore", [None, "node_modules/\nvenv/\n__pycache__/\n", "dist/\n*.pyc\n"])
def test_the_listing_without_the_option_is_part_of_the_one_with_it(tmp_path, make_repo, ignore):
    """One tree with something of everything, outside git and with much or little of it ignored (`both` compares them)."""
    content = {"a.py": "a = 1\n", "b.txt": "b", "__pycache__/a.cpython-312.pyc": b"x", "node_modules/kit/a.js": "a",
               "node_modules/kit/dist/b.js": "b", "node_modules/kit/node_modules/c.js": "c", "node_modules/big/d.js": "d",
               "web/venv/lib/e.py": "e = 1\n", "web/venv/lib/__pycache__/e.cpython-312.pyc": b"x", "web/venv/f.txt": "f",
               "web/large.bin": b"x" * (FILE_MAX + 1), "web/venv/large.bin": b"x" * (FILE_MAX + 1)}
    root = write_tree(tmp_path / "root", content) if ignore is None else make_repo(tmp_path / "root", content)
    if ignore is not None:
        write_tree(root, {".gitignore": ignore, "node_modules/new.js": "n", "node_modules/kit/dist/new.js": "n"})
    if sys.platform != "win32":
        _symlink("../a.py", root / "web" / "link")
        _symlink("../../a.py", root / "node_modules" / "kit" / "link")
    for options in ({}, {"exclude": ("**/*.txt", "node_modules/big/**")}, {"include": ("web/**",)}, {"git": ""}):
        first, second = both(root, **options), both(root, **options)
        assert first == second and vars(first[1]) == vars(second[1])
        assert first[1].reads_dependency_folders
        if ignore is None and "include" not in options:
            assert {"node_modules/kit/a.js", "web/venv/lib/e.py"} <= set(added(first[1]))
