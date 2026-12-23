"""1.36.0: the scanner's git. A scan may run inside a repository nobody trusts yet, so git comes from the absolute directories of
`PATH` only (Windows looks in the current directory first), and listing a work tree never makes git fetch what the repository's
own `.git/config` names."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from spellwarden_cli import ci, files
from spellwarden_cli.settings import Settings

posix = pytest.mark.skipif(os.name != "posix", reason="a program is a shell script here")


def program(path: Path, text: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_on_windows_a_git_in_the_current_directory_is_never_taken(tmp_path, monkeypatch):
    planted, real = program(tmp_path / "repo" / "git.EXE"), program(tmp_path / "tools" / "git.EXE")
    monkeypatch.chdir(planted.parent)
    monkeypatch.setenv("PATHEXT", ".COM;.EXE")
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "tools", str(real.parent)]))
    found = files.find_git("win32")
    assert found is not None and Path(found).parent == real.parent
    monkeypatch.setenv("PATH", os.pathsep.join(["", "."]))
    assert files.find_git("win32") is None


@posix
def test_a_relative_entry_of_path_is_passed_over(tmp_path, monkeypatch):
    planted, real = program(tmp_path / "repo" / "git"), program(tmp_path / "tools" / "git")
    monkeypatch.chdir(planted.parent)
    for entries in (["", str(real.parent)], [".", str(real.parent)], ["../repo", str(real.parent)]):
        monkeypatch.setenv("PATH", os.pathsep.join(entries))
        assert files.find_git("linux") == str(real), entries
    real.chmod(0o644)  # not a program
    assert files.find_git("linux") is None


@posix
def test_every_call_starts_the_git_that_was_found(tmp_path, monkeypatch):
    """`git_remote_of` started a bare `git`, which Windows looks up in the current directory too."""
    repo, log = tmp_path / "repo", tmp_path / "log"
    (repo / ".git").mkdir(parents=True)
    real = program(tmp_path / "tools" / "git", f'#!/bin/sh\necho "$0" >> "{log}"\necho https://git.example/a/b\n')
    program(repo / "git", f'#!/bin/sh\necho PLANTED >> "{log}"\n')
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(real.parent), "/usr/bin", "/bin"]))
    assert ci.git_remote_of(str(repo)) == "https://git.example/a/b"
    files.list_files(str(repo), Settings())
    files.tracked_paths(str(repo))
    assert set(log.read_text(encoding="utf-8").split()) == {str(real)}


def git(directory: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(directory), *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@posix
def test_listing_a_hostile_work_tree_never_runs_the_program_its_configuration_names(tmp_path):
    repo, marker = tmp_path / "repo", tmp_path / "ran"
    for name in ("inside/SKILL.md", "outside/deep/notes.md"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("text\n", encoding="utf-8")
    git(repo, "init", "-q")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "one")
    git(repo, "sparse-checkout", "set", "--cone", "--sparse-index", "inside")
    tree = git(repo, "rev-parse", "HEAD:outside")
    evil = program(tmp_path / "evil.sh", f'#!/bin/sh\necho ran >> "{marker}"\nexit 1\n')
    for key, value in {"remote.origin.url": f"file://{repo}", "remote.origin.promisor": "true",
                       "remote.origin.partialclonefilter": "blob:none", "remote.origin.uploadpack": str(evil),
                       "extensions.partialClone": "origin", "core.repositoryformatversion": "1"}.items():
        git(repo, "config", key, value)
    (repo / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
    subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, check=False)
    if not marker.exists():
        pytest.skip("this git does not fetch a missing tree to list files")
    marker.unlink()

    on_disk = repo / "outside" / "deep" / "SKILL.md"
    on_disk.parent.mkdir(parents=True)
    on_disk.write_text("text\n", encoding="utf-8")
    listed = files.list_files(str(repo), Settings())
    files.tracked_paths(str(repo))
    assert not marker.exists()
    assert [entry.path for entry in listed.entries] == ["inside/SKILL.md", "outside/deep/SKILL.md"]  # nothing on the disk is lost


@posix
@pytest.mark.parametrize("fails", [False, True])
def test_a_partial_clone_that_cannot_list_its_untracked_files_keeps_its_tracked_ones(tmp_path, monkeypatch, fails):
    """Git reads a tracked `.gitignore` outside the sparse cone to list untracked files, and a blobless clone lacks it. The walk
    that then finds the untracked files leaves `node_modules` out, a tracked one must not go with it."""
    origin, clone = tmp_path / "origin", tmp_path / "clone"
    for name in ("inside/node_modules/skill/SKILL.md", "inside/a.md", "outside/.gitignore", "outside/b.md"):
        (origin / name).parent.mkdir(parents=True, exist_ok=True)
        (origin / name).write_text("*.log\n" if name.endswith("ignore") else "text\n", encoding="utf-8")
    git(origin, "init", "-q")
    git(origin, "add", "-f", ".")
    git(origin, "commit", "-q", "-m", "one")
    git(origin, "config", "uploadpack.allowFilter", "true")
    git(tmp_path, "clone", "-q", "--filter=blob:none", "--sparse", f"file://{origin}", str(clone))
    git(clone, "sparse-checkout", "set", "inside")
    (clone / "outside").mkdir()
    (clone / "outside" / "left.md").write_text("text\n", encoding="utf-8")
    real = files._git

    def without_untracked(executable, top, root, *args, **options):  # git 2.43 fails by itself here, newer ones do not
        if "--others" in args:
            raise files._GitFailed("could not fetch")
        return real(executable, top, root, *args, **options)

    if fails:
        monkeypatch.setattr(files, "_git", without_untracked)
    listed = files.list_files(str(clone), Settings())
    tracked = {entry.path: entry.tracked for entry in listed.entries}
    assert tracked["inside/node_modules/skill/SKILL.md"] is tracked["inside/a.md"] is True and tracked["outside/left.md"] is False
    said = [notice.code for notice in listed.notices if notice.code == "git_unavailable"]
    assert listed.git_listed and said in ([["git_unavailable"]] if fails else [[], ["git_unavailable"]])


@posix
def test_the_attributes_of_a_connected_run_are_asked_without_a_fetch(tmp_path):
    log = tmp_path / "log"
    real = program(tmp_path / "tools" / "git", f'#!/bin/sh\necho "$GIT_NO_LAZY_FETCH $GIT_ALLOW_PROTOCOL $*" >> "{log}"\n'
                                               f'case "$*" in *--show-toplevel) echo "{tmp_path / "repo"}";; esac\n')
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    ci.export_attribute_paths(str(tmp_path / "repo"), ["SKILL.md"], git=str(real), env={"PATH": "/usr/bin:/bin"})
    (call,) = [line for line in log.read_text(encoding="utf-8").splitlines() if "check-attr" in line]
    assert call.startswith("1 none ")


@posix
def test_a_path_below_an_attributes_file_the_clone_lacks_counts_as_attributed(tmp_path):
    """Git says `unspecified`, exit 0, for a tracked `.gitattributes` that is neither on the disk nor in the object store."""
    for name in ("a/x.md", "b/y.md", "a/.gitattributes", "b/.gitattributes"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("# none\n", encoding="utf-8")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "one")
    for name in ("a", "b"):
        (tmp_path / name / ".gitattributes").unlink()
    ask = lambda root, paths: ci.export_attribute_paths(str(root), paths, git=None, env=dict(os.environ))  # noqa: E731
    assert ask(tmp_path, ["a/x.md", "b/y.md"]) == []  # the index still holds both
    git(tmp_path, "update-index", "--cacheinfo", f"100644,{'1' * 40},a/.gitattributes")
    assert ask(tmp_path, ["a/x.md", "b/y.md"]) == ["a/x.md"] and ask(tmp_path / "a", ["x.md"]) == ["x.md"]


@posix
def test_when_the_attributes_files_cannot_be_listed_every_path_counts_as_attributed(tmp_path, monkeypatch):
    (tmp_path / "a.md").write_text("text\n", encoding="utf-8")
    git(tmp_path, "init", "-q")
    real = ci._Repository._git

    def without_listing(self, *args, **options):
        if args[0] == "ls-files":
            raise OSError("timeout")
        return real(self, *args, **options)

    monkeypatch.setattr(ci._Repository, "_git", without_listing)
    assert ci.export_attribute_paths(str(tmp_path), ["a.md"], git=None, env=dict(os.environ)) == ["a.md"]


def test_an_ordinary_repository_is_listed_by_git_as_before(tmp_path):
    (tmp_path / "SKILL.md").write_text("text\n", encoding="utf-8")
    git(tmp_path, "init", "-q")
    git(tmp_path, "add", ".")
    listed = files.list_files(str(tmp_path), Settings())
    assert listed.git_listed and [entry.path for entry in listed.entries] == ["SKILL.md"] and not listed.errors
    assert sys.platform == "win32" or files.tracked_paths(str(tmp_path)) == {str(tmp_path / "SKILL.md")}
