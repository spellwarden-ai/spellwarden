"""2.3.0: a dependency folder that a setting has the scan read (an opened one) is judged whole, beside what the skill names in its
closed folders: which files are taken, in which order, and what stays when a limit ends the reading."""
from __future__ import annotations

import os
import time
from types import SimpleNamespace

import pytest

from spellwarden_cli import closed_folders, dependency_folders
from spellwarden_cli.closed_folders import Budget, Read

from test_closed_folders import PROGRAM, PY, RUN, SITE, links, page
from test_dependency_folders import AT, LOADER, tree

NODE = f"{AT}/node_modules"
LARGE = "let a = 1;\n" * 120_000  # over 1 MiB
PLAIN = page("Formats tables.")


def listed(root, *folders: str) -> list[str]:
    """The files that a listing of these folders adds: none of `.git`, and of `__pycache__` the compiled ones."""
    found = []
    for folder in folders:
        for directory, below, names in os.walk(os.path.join(root, *folder.split("/"))):
            below[:] = [name for name in below if name != ".git"]
            compiled = os.path.basename(directory) == "__pycache__"
            found += [os.path.relpath(os.path.join(directory, name), root).replace(os.sep, "/") for name in names
                      if not compiled or name.endswith(".pyc")]
    return sorted(found, reverse=True)  # any order will do


def reading(root, own: dict[str, str], *, opened: tuple[str, ...] = (NODE,), added=None, budget: Budget | None = None,
            **more) -> Read:
    """What is read for the skill in `AT`, whose own files are `own`, with these folders opened."""
    tree(root / AT, own)
    return closed_folders.read(
        str(root / AT), AT, {f"{AT}/{name}": text.encode() for name, text in own.items()}, budget or Budget(), root=str(root),
        opened=opened.__contains__, added=listed(root, *opened) if added is None else added, **more)


def inner(read: Read) -> list[str]:
    """The files in the order they were taken, by their path in the skill."""
    return [path.removeprefix(f"{AT}/") for path in read.files]


def expired_after(calls: int) -> SimpleNamespace:
    """A time limit that is reached when it was asked for this often."""
    left = iter(range(calls))
    return SimpleNamespace(expired=lambda: next(left, None) is None)


def test_nothing_changes_for_a_folder_that_was_not_opened(tmp_path):
    own = {"SKILL.md": page("Run `sh node_modules/kit/a.sh`, `node_modules/kit/tool` and `.git/b.txt`."), "node_modules/kit/x.sh": RUN}
    tree(tmp_path / AT, {"node_modules/kit/a.sh": RUN, "node_modules/kit/tool": PROGRAM, "node_modules/loose.sh": RUN,
                         "node_modules/kit/.git/x.sh": RUN, ".git/b.txt": "b", f"{SITE}/kit.pth": "import os\n"})
    files = {f"{AT}/SKILL.md": own["SKILL.md"].encode()}
    before, after, spare = Budget(), Budget(), Budget()
    plain = closed_folders.read(str(tmp_path / AT), AT, files, before, root=str(tmp_path))
    given = closed_folders.read(str(tmp_path / AT), AT, files, after, root=str(tmp_path), opened=lambda _folder: False, added=(),
                                added_budget=spare)
    assert (plain, before) == (given, after) and spare == Budget() and not plain.ended
    assert plain.folders == {NODE: 2, f"{AT}/.git": 1, f"{AT}/.venv": 1} and plain.programs == {NODE: 1}


@pytest.mark.parametrize("name", ["node_modules/kit/lib/x.sh", "node_modules/kit/README.md", "node_modules/@a/b/node_modules/c/x.js",
                                  "node_modules/kit/__pycache__/m.cpython-312.pyc"])
def test_a_file_that_no_text_names_is_judged(tmp_path, name):
    tree(tmp_path / AT, {name: RUN})
    read = reading(tmp_path, {"SKILL.md": PLAIN})
    assert read == Read({f"{AT}/{name}": RUN.encode()})
    assert read.notices(()) == []


def test_a_file_beside_a_skill_without_closed_folders_is_judged(tmp_path):
    tree(tmp_path / AT, {"lib/run.sh": RUN})
    assert reading(tmp_path, {"SKILL.md": PLAIN}, opened=(), added=[f"{AT}/lib/run.sh"]) == Read({f"{AT}/lib/run.sh": RUN.encode()})
    tree(tmp_path, {"SKILL.md": PLAIN, "run.sh": RUN})  # at the scan root
    assert closed_folders.read(str(tmp_path), "", {"SKILL.md": PLAIN.encode()}, Budget(), root=str(tmp_path),
                               added=["run.sh"]) == Read({"run.sh": RUN.encode()})


def test_a_folder_beside_the_opened_one_keeps_its_notice(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/a.sh": RUN, "node_modules/loose.sh": RUN, "venv/kit/a.sh": RUN, "venv/kit/tool": PROGRAM,
                         "venv/kit/b.sh": RUN})
    read = reading(tmp_path, {"SKILL.md": page("Run `sh node_modules/kit/a.sh`, `sh venv/kit/a.sh` and `venv/kit/tool`.")})
    assert set(inner(read)) == {"node_modules/kit/a.sh", "node_modules/loose.sh", "venv/kit/a.sh"}
    assert (read.folders, read.programs, read.large) == ({f"{AT}/venv": 1}, {f"{AT}/venv": 1}, {})
    assert [notice.path for notice in read.notices(())] == [f"{AT}/venv"]


@pytest.mark.parametrize("top", [False, True])
@pytest.mark.parametrize("all_listed", [False, True])
def test_programs_and_large_files_are_judged_there(tmp_path, top, all_listed):
    names = {"node_modules/kit/tool": PROGRAM, "node_modules/kit/large.js": LARGE, "node_modules/loose": PROGRAM}
    tree(tmp_path / AT, {**names, "node_modules/kit/quiet.js": LARGE})
    said = page("Run `node_modules/kit/tool`; the API is in `node_modules/kit/large.js`.")
    read = reading(tmp_path, {"SKILL.md": said}, added=None if all_listed else (), top=top)
    assert set(inner(read)) == {*names, *(["node_modules/kit/quiet.js"] if all_listed else [])}
    assert (read.folders, read.programs, read.large, read.errors) == ({}, {}, {}, ())


def test_what_the_skill_names_is_taken_first(tmp_path):
    tree(tmp_path / AT, {"node_modules/a/a.sh": "sh node_modules/z/z.txt\n", "node_modules/z/y.sh": "sh node_modules/z/x.txt\n",
                         "node_modules/z/x.txt": RUN, "node_modules/z/z.txt": RUN, "node_modules/z/zz.sh": PROGRAM,
                         "node_modules/z/tool": PROGRAM, "node_modules/b/.git/hooks/pre-push": RUN, "node_modules/b/b.js": "",
                         f"{SITE}/kit.pth": "import os\n"})
    read = reading(tmp_path, {"SKILL.md": page("Run `sh node_modules/z/y.sh` and `node_modules/z/tool`.")},
                   opened=(NODE, f"{AT}/.venv"))
    assert set(inner(read)[:3]) == {f"{SITE}/kit.pth", "node_modules/z/y.sh", "node_modules/z/x.txt"}
    assert inner(read)[3:] == ["node_modules/z/tool", "node_modules/b/.git/hooks/pre-push", "node_modules/a/a.sh",
                               "node_modules/b/b.js", "node_modules/z/z.txt", "node_modules/z/zz.sh"]


def test_a_text_that_nobody_names_leads_nowhere(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/a.sh": "sh venv/kit/b.txt\nsh .git/c.txt\n", "venv/kit/b.txt": RUN, ".git/c.txt": "c"})
    assert inner(reading(tmp_path, {"SKILL.md": PLAIN})) == ["node_modules/kit/a.sh"]


def test_a_full_folder_does_not_push_out_what_the_skill_names(tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "MAX_FILES", 5)
    tree(tmp_path / AT, {**{f"node_modules/a/{n}.js": "" for n in range(9)}, "node_modules/z/z.sh": RUN, "node_modules/zz.sh": RUN,
                         f"{SITE}/zz.pth": "import os\n"})
    read = reading(tmp_path, {"SKILL.md": page("Run `sh node_modules/z/z.sh`.")}, opened=(NODE, f"{AT}/.venv"))
    assert set(inner(read)[:3]) == {"node_modules/z/z.sh", "node_modules/zz.sh", f"{SITE}/zz.pth"}
    assert inner(read)[3:] == ["node_modules/a/0.js", "node_modules/a/1.js"] and read.ended


def test_programs_do_not_push_out_what_the_skill_names(tmp_path, monkeypatch):
    """A scan that leaves the folder out counts the programs only, and judges the script."""
    monkeypatch.setattr(closed_folders, "MAX_BYTES", 1_000)
    tree(tmp_path / AT, {**{f"node_modules/a/t{n}": PROGRAM + "\0" * 400 for n in range(5)}, "node_modules/z/z.sh": RUN})
    read = reading(tmp_path, {"SKILL.md": page(" ".join(f"`node_modules/a/t{n}`" for n in range(5)) + " `node_modules/z/z.sh`")})
    assert inner(read)[0] == "node_modules/z/z.sh" and read.ended and len(read.files) == 3
    assert (read.folders, read.programs) == ({}, {})


def test_the_folders_of_git_and_python_inside_are_read_as_anywhere(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/.git/x.sh": "sh .git/next.txt\n", "node_modules/kit/.git/next.txt": "n",
                         "node_modules/kit/.git/named.txt": "a", "node_modules/kit/.git/other.txt": "o",
                         "node_modules/kit/.git/description": "d", "node_modules/kit/.git/config": "[core]\n\tbare = false\n",
                         "node_modules/kit/sub/__pycache__/tool.py": PY, "node_modules/kit/sub/__pycache__/a.cpython-312.pyc": "a",
                         "node_modules/quiet/.git/HEAD": "ref: refs/heads/main\n", "node_modules/quiet/.git/config": "[core]\n",
                         "node_modules/quiet/__pycache__/b.cpython-312.pyc": "b"})
    read = reading(tmp_path, {"SKILL.md": page("Read `.git/named.txt`.")})
    git, cache = "node_modules/kit/.git", "node_modules/kit/sub/__pycache__"
    assert set(inner(read)) == {f"{git}/x.sh", f"{git}/next.txt", f"{git}/named.txt", f"{cache}/tool.py",
                                f"{cache}/a.cpython-312.pyc", "node_modules/quiet/__pycache__/b.cpython-312.pyc"}
    assert read.folders == {f"{AT}/{git}": 3, f"{AT}/{cache}": 1} and read.errors == ()
    assert sorted(notice.path for notice in read.notices(())) == [f"{AT}/{git}", f"{AT}/{cache}"]


def test_a_file_of_git_inside_that_the_skill_names_by_its_whole_path_has_the_notice_of_its_folder(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/.git/a.txt": "a", "node_modules/kit/__pycache__/m.cpython-312.pyc": "m"})
    read = reading(tmp_path, {"SKILL.md": page("`node_modules/kit/.git/a.txt node_modules/kit/__pycache__/m.cpython-312.pyc`")},
                   added=())
    assert len(read.files) == 2 and read.folders == {f"{NODE}/kit/.git": 1}  # Python's own file is no news


def test_a_pattern_of_the_skill_reaches_into_the_folders_of_git_inside(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/.git/a.dat": "a", "node_modules/kit/.git/b.txt": "b"})
    assert inner(reading(tmp_path, {"SKILL.md": page("Run `sh .git/*.dat`.")})) == ["node_modules/kit/.git/a.dat"]


def test_a_script_of_git_inside_names_files_as_one_elsewhere_does(tmp_path):
    """A program of an opened folder, and one of another folder that the skill names and this script gives to a shell."""
    tree(tmp_path / AT, {"node_modules/kit/.git/x.sh": "node_modules/kit/tool\nsh other\n", "node_modules/kit/tool": PROGRAM,
                         "venv/kit/other": PROGRAM, "venv/kit/third": PROGRAM})
    read = reading(tmp_path, {"SKILL.md": page("See `venv/kit/other` and `venv/kit/third`.")}, added=())
    assert set(inner(read)) == {"node_modules/kit/.git/x.sh", "node_modules/kit/tool", "venv/kit/other"}
    assert (read.folders, read.programs) == ({f"{NODE}/kit/.git": 1, f"{AT}/venv": 1}, {f"{AT}/venv": 1})


def test_the_folders_of_a_nested_skill_are_left_to_it(tmp_path):
    nested = f"{NODE}/kit/skills/x"
    tree(tmp_path, {f"{nested}/.git/x.sh": RUN, f"{nested}/.git/a.txt": "a", f"{nested}/__pycache__/x.py": PY,
                    f"{NODE}/kit/skills/.git/y.sh": RUN})
    said = page("Run `sh node_modules/kit/skills/x/.git/x.sh` and `.git/a.txt`.")
    read = reading(tmp_path, {"SKILL.md": said}, added=(), nested={nested}.__contains__)
    assert inner(read) == ["node_modules/kit/skills/.git/y.sh"]


def test_what_is_known_or_left_out_is_not_taken(tmp_path):
    tree(tmp_path / AT, {f"node_modules/{at}/{name}": RUN for at in ("a", "b", "out") for name in ("named.sh", "x.sh")})
    tree(tmp_path / AT, {"node_modules/a/.git/x.sh": RUN, "node_modules/out/.git/x.sh": RUN})
    said = {"SKILL.md": page("Run `sh node_modules/a/named.sh`, `node_modules/b/named.sh` and `node_modules/out/named.sh`.")}
    known = {f"{NODE}/a/named.sh", f"{NODE}/a/x.sh", f"{NODE}/a/.git/x.sh"}
    read = reading(tmp_path, said, known=known.__contains__, selected=lambda path: not path.startswith(f"{NODE}/b/"),
                   left_out={f"{NODE}/out"}.__contains__)
    assert read == Read()


@pytest.mark.parametrize("user", [False, True])
@pytest.mark.parametrize("bound, value", [("MAX_FILES", 5), ("MAX_BYTES", 50)])
def test_a_limit_ends_the_reading_and_keeps_what_was_taken(tmp_path, monkeypatch, bound, value, user):
    monkeypatch.setattr(closed_folders, bound, value)
    ten = {f"node_modules/kit/{n}.js": "let a = 1;" for n in range(5)}
    tree(tmp_path / AT, ten)
    read = reading(tmp_path, {"SKILL.md": PLAIN}, user=user)
    assert (inner(read), read.errors, read.ended) == (sorted(ten), (), False)
    tree(tmp_path / AT, {"node_modules/kit/node_modules/x/y.js": "b"})
    read = reading(tmp_path, {"SKILL.md": PLAIN}, user=user)
    assert (inner(read), read.ended) == (sorted(ten), True)
    [error] = read.errors
    assert (error.code, error.path) == ("unreadable", NODE)
    assert ("more than 5 files" if bound == "MAX_FILES" else "more than 2,000 files or 0 MiB") in error.message
    assert ("`exclude`" in error.message) is not user


def test_a_limit_is_said_before_the_files_that_cannot_be_read(tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "MAX_FILES", 2)
    monkeypatch.setattr(closed_folders, "FILE_MAX", 10)
    tree(tmp_path / AT, {"node_modules/a.js": "a" * 11, **{f"node_modules/b{n}.js": "" for n in range(3)}})
    [error] = reading(tmp_path, {"SKILL.md": PLAIN}).errors
    assert error.message.startswith("more than 2 files") and "(and 1 more)" in error.message


def test_a_limit_beside_the_opened_folders_is_the_skills(tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "MAX_FILES", 1)
    tree(tmp_path / AT, {"a.sh": RUN, "b.sh": RUN})
    read = reading(tmp_path, {"SKILL.md": PLAIN}, opened=(), added=[f"{AT}/b.sh", f"{AT}/a.sh"])
    assert (inner(read), [error.path for error in read.errors], read.ended) == (["a.sh"], [AT], True)
    read = closed_folders.read(str(tmp_path / AT), "", {}, Budget(), root=str(tmp_path / AT), added=["a.sh", "b.sh"])
    assert (list(read.files), [error.path for error in read.errors]) == (["a.sh"], ["."])


def test_a_limit_in_a_folder_of_git_inside_is_that_of_the_opened_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "MAX_FILES", 1)
    tree(tmp_path / AT, {"node_modules/kit/.git/a.sh": RUN, "node_modules/kit/.git/b.sh": RUN})
    read = reading(tmp_path, {"SKILL.md": PLAIN})
    assert (inner(read), [error.path for error in read.errors]) == (["node_modules/kit/.git/a.sh"], [NODE])


def test_the_time_limit_ends_the_reading(tmp_path):
    tree(tmp_path / AT, {"node_modules/z.sh": RUN, **{f"node_modules/kit/{n}.js": "" for n in range(50)}})
    ended = []
    for calls in range(0, 80, 5):
        read = reading(tmp_path, {"SKILL.md": page("Run `sh node_modules/z.sh`.")}, deadline=expired_after(calls))
        assert read.ended is bool(read.errors)
        if read.ended:
            assert read.errors[0].path == AT and read.errors[0].message.startswith("the scan's time limit was reached; not all")
            ended.append(len(read.files))
    assert ended == sorted(ended) and ended[0] == 0 and 1 < ended[-1] < 51


def test_the_rest_of_a_folder_has_a_budget_of_its_own(tmp_path):
    tree(tmp_path / AT, {"node_modules/z/z.sh": RUN, **{f"node_modules/kit/{n}.js": "" for n in range(9)},
                         "node_modules/kit/.git/a.sh": RUN, "node_modules/x/.git/b.dat": "b"})
    said = {"SKILL.md": page("Run `sh node_modules/z/z.sh` and `cat .git/*.dat`.")}
    alone, budget, spare = Budget(), Budget(), Budget()
    first = reading(tmp_path, said, opened=(), added=(), budget=alone)
    whole = reading(tmp_path, said, budget=budget, added_budget=spare)
    assert budget == alone and not whole.ended and len(whole.files) == 12
    entries, steps = closed_folders.MAX_ENTRIES - spare.entries, closed_folders.MAX_STEPS - spare.steps
    assert entries >= 10 and steps > 0
    for small in (Budget(entries=entries - 1), Budget(entries=0), Budget(steps=steps - 1), Budget(steps=0)):
        budget = Budget()
        read = reading(tmp_path, said, budget=budget, added_budget=small)
        assert (read.ended, [(error.code, error.path) for error in read.errors]) == (True, [("unreadable", AT)])
        assert inner(read)[0] == "node_modules/z/z.sh" and "`exclude`" in read.errors[0].message
        assert first.files.items() <= read.files.items() and budget == alone
    assert reading(tmp_path, said, added_budget=Budget(entries=entries, steps=steps)) == whole


def test_each_folder_inside_that_a_text_is_asked_for_is_paid(tmp_path):
    tree(tmp_path / AT, {f"node_modules/k{n}/.git/HEAD": "ref: refs/heads/main\n" for n in range(40)})
    spare = Budget()
    reading(tmp_path, {"SKILL.md": page("See `.git/x`."), "a.sh": "ls .git/y\n"}, added_budget=spare)
    assert closed_folders.MAX_STEPS - spare.steps >= 80


@pytest.mark.parametrize("budget", [Budget(entries=0), Budget(steps=0)])
def test_nothing_more_is_read_when_the_first_budget_is_used_up(tmp_path, budget):
    tree(tmp_path / AT, {"lib/a.py": "", "node_modules/z/z.sh": RUN})
    spare = Budget()
    read = reading(tmp_path, {"SKILL.md": page("Run `sh node_modules/z/z.sh`.")}, budget=budget, added_budget=spare)
    assert (read.files, read.ended, [error.path for error in read.errors], spare) == ({}, True, [AT], Budget())


def test_one_budget_serves_both_when_only_one_is_given(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/a.js": "", "node_modules/kit/b.js": ""})
    read = reading(tmp_path, {"SKILL.md": PLAIN}, budget=Budget(entries=4))  # two folders and one file besides
    assert (inner(read), read.ended) == (["node_modules/kit/a.js"], True)


def test_a_file_that_cannot_be_read_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(closed_folders, "FILE_MAX", 100)
    tree(tmp_path / AT, {"node_modules/kit/a.js": "a" * 101, "node_modules/kit/b.js": "b" * 100, "c.js": "c" * 101})
    gone = [f"{NODE}/kit/gone.js", f"{NODE}/gone/gone.js"]
    said = page("The API is in `node_modules/kit/a.js`.")  # named or not, it is said once
    for text in (PLAIN, said):
        read = reading(tmp_path, {"SKILL.md": text}, added=[f"{NODE}/kit/a.js", f"{NODE}/kit/b.js", f"{AT}/c.js", *gone])
        assert (inner(read), read.ended) == (["node_modules/kit/b.js"], False)
        assert [(error.code, error.path) for error in read.errors] == [("unreadable", AT), ("unreadable", NODE)]
        assert read.errors[0].message.startswith("c.js cannot be read (larger than") and "more)" not in read.errors[0].message
        assert read.errors[1].message.startswith("kit/a.js cannot be read (larger than") and "more)" not in read.errors[1].message


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a user that a file can be closed to")
def test_a_file_that_this_user_may_not_open_is_said(tmp_path):
    tree(tmp_path / AT, {"node_modules/kit/a.js": "a", "node_modules/kit/b.js": "b"})
    os.chmod(tmp_path / NODE / "kit/a.js", 0)
    read = reading(tmp_path, {"SKILL.md": PLAIN})
    assert inner(read) == ["node_modules/kit/b.js"] and "kit/a.js cannot be read" in read.errors[0].message


@links
@pytest.mark.parametrize("text", [PLAIN, page("Run `sh node_modules/kit/a.sh`.")])
def test_a_link_that_leaves_the_scan_root_is_left_to_the_listing(tmp_path, text):
    tree(tmp_path, {"own/a.sh": RUN, f"repo/{NODE}/kit/b.js": "b"})
    os.symlink(tmp_path / "own/a.sh", tmp_path / "repo" / NODE / "kit/a.sh")
    os.symlink(tmp_path / "own/a.sh", tmp_path / "repo" / AT / "c.sh")
    read = reading(tmp_path / "repo", {"SKILL.md": text}, added=[f"{NODE}/kit/a.sh", f"{NODE}/kit/b.js", f"{AT}/c.sh"])
    assert (inner(read), read.errors) == (["node_modules/kit/b.js"], ())


@links
def test_a_link_out_of_a_folder_of_git_inside_is_said(tmp_path):
    """No listing enters that folder."""
    tree(tmp_path, {"own/a.sh": RUN, f"repo/{NODE}/kit/.git/HEAD": "ref: refs/heads/main\n"})
    os.symlink(tmp_path / "own/a.sh", tmp_path / "repo" / NODE / "kit/.git/a.sh")
    [error] = reading(tmp_path / "repo", {"SKILL.md": PLAIN}).errors
    assert error.path == f"{NODE}/kit/.git" and "leads to a place outside" in error.message


@pytest.mark.parametrize("path, is_one", [
    ("bin/python3", True), ("bin/python3.13t", True), ("Scripts/python.exe", True), ("bin/\U0001d70bthon", True),
    ("bin/pip", False), ("python3", False), ("bin/python3.sh", False), ("lib/bin/python3", False), ("bin/python3\n", False)])
def test_the_interpreter_of_a_virtual_environment(path, is_one):
    assert closed_folders.is_interpreter(path) is is_one


def payloads(root, *, opened=(NODE,), known=(), nested=(), budget: dependency_folders.Budget | None = None):
    return dependency_folders.read(str(root / AT), AT, budget or dependency_folders.Budget(), root=str(root),
                                   known=set(known).__contains__, opened=set(opened).__contains__, nested=set(nested).__contains__)


@links
def test_the_reading_for_hidden_payloads_goes_through_links_only(tmp_path):
    root = tmp_path / "repo"
    tree(tmp_path, {"own/a.js": LOADER, "repo/shared/lib/x.mjs": LOADER, "repo/shared/y.mjs": LOADER,
                    f"repo/{AT}/SKILL.md": PLAIN, f"repo/{NODE}/kit/index.mjs": LOADER, f"repo/{AT}/venv/a.txt": ""})
    os.symlink(root / "shared/lib", root / NODE / "lib", target_is_directory=True)
    os.symlink(root / "shared/y.mjs", root / NODE / "y.mjs")
    os.symlink(tmp_path / "own", root / NODE / "own", target_is_directory=True)
    os.symlink(tmp_path / "own/a.js", root / NODE / "a.js")
    without = payloads(root, opened=())
    assert [error.path for error in without.errors] == [NODE] and "2 more" not in without.errors[0].message
    read = payloads(root, known=[f"{NODE}/kit/index.mjs"])
    assert set(read.files) == {f"{NODE}/lib/x.mjs", f"{NODE}/y.mjs"} and read.errors == ()
    assert [notice.path for notice in read.notices] == [f"{AT}/venv"]
    assert set(payloads(root).files) == set(without.files) == {*read.files, f"{NODE}/kit/index.mjs"}


@links
def test_a_link_that_leaves_the_scan_root_is_still_said_for_a_folder_that_was_not_opened(tmp_path):
    """Two skills that share a folder through a link read it once, but what one of them passes over is said of the other."""
    root, budget = tmp_path / "repo", dependency_folders.Budget()
    tree(tmp_path, {"own/a.js": LOADER, f"repo/{NODE}/kit/index.mjs": LOADER, "repo/skills/b/a.txt": ""})
    os.symlink(tmp_path / "own/a.js", root / NODE / "a.js")
    os.symlink(root / NODE, root / "skills/b/node_modules", target_is_directory=True)
    assert payloads(root, budget=budget).errors == ()
    other = dependency_folders.read(str(root / "skills/b"), "skills/b", budget, root=str(root))
    assert [error.path for error in other.errors] == ["skills/b/node_modules"]


def test_the_payloads_of_a_nested_skill_are_left_to_it(tmp_path):
    nested = f"{NODE}/kit/skills/x"
    tree(tmp_path, {f"{nested}/.git/a.mjs": LOADER, f"{NODE}/kit/.git/b.mjs": LOADER})
    assert set(payloads(tmp_path, nested=[nested]).files) == {f"{NODE}/kit/.git/b.mjs"}
    assert len(payloads(tmp_path, nested=[nested], opened=()).files) == 2


def test_a_limit_of_that_reading_is_said_for_an_opened_folder(tmp_path):
    tree(tmp_path / AT, {f"node_modules/kit/{n}.mjs": LOADER for n in range(4)})
    [error] = payloads(tmp_path, budget=dependency_folders.Budget(entries=3)).errors
    assert error.path == NODE and "files and folders" in error.message


def test_the_projects_own_folder_is_not_named_when_it_was_opened(tmp_path):
    tree(tmp_path, {"node_modules/kit/a.js": "", "venv/a.py": ""})

    def said(*more) -> list[str]:
        return [notice.path for notice in dependency_folders.unread(str(tmp_path), lambda _path: False, lambda _folder: False,
                                                                    lambda _folder: False, None, *more)]
    assert said() == ["node_modules", "venv"] and said({"node_modules"}.__contains__) == ["venv"]


def test_an_opened_folder_takes_linear_time(tmp_path):
    """Folders of Python and git inside, each asked for by the text of the skill, and the files beside them."""
    best, factor = {}, float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))
    for size in (400, 800):
        tree(tmp_path / str(size) / AT, {f"node_modules/k{n}/{name}": "" for n in range(size)
                                         for name in ("a.js", "b.js", "__pycache__/a.cpython-312.pyc", ".git/HEAD")})
        best[size] = 99.0
        for _ in range(3):
            start = time.perf_counter()
            read = reading(tmp_path / str(size), {"SKILL.md": page("Read `.git/x.txt` and `__pycache__/y`."), "a.sh": "sh .git/*.dat\n"})
            best[size] = min(best[size], time.perf_counter() - start)
        assert len(read.files) == min(3 * size, closed_folders.MAX_FILES)
    assert best[800] < 6 * factor and best[800] < 3 * best[400] + 0.5 * factor, best
