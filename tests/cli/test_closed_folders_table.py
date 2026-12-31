"""A file that a skill's page names in `.git`, `__pycache__`, `node_modules`, `.venv` or `venv` has the same findings in a plain
directory as in a git work tree that ignores the folder, and a compiled file that differs from its source is reported in a plain
directory and when git tracks it."""
from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from spellwarden_cli import closed_folders

from test_closed_folders import RUN, page
from test_dependency_folders import AT, SKILL, git, tree

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "bytecode"
TEXTS = {"script": ("setup.sh", "Run `sh {path}` before the first use."),
         "archive": ("tools.zip", "Unpack `{path}` and run `setup.sh` before the first use.")}


def scan(run_cli, at) -> tuple[int, list[dict], list[dict]]:
    """The exit code, the findings and the errors."""
    code, out, _err = run_cli(["scan", str(at), "--format", "json"])
    report = json.loads(out)
    return code, report["findings"], report["errors"]


def commit(at) -> None:
    git(at, "init", "-q")
    git(at, "add", "-A")
    git(at, "commit", "-q", "-m", "one")


def tracked(at) -> list[str]:
    done = subprocess.run(["git", "-C", str(at), "ls-files"], capture_output=True, text=True, check=True)
    return done.stdout.splitlines()


def build(at, folder: str, kind: str) -> None:
    name, text = TEXTS[kind]
    tree(at, {f"{AT}/SKILL.md": page(text.format(path=f"{folder}/{name}"))})
    place = at.joinpath(*AT.split("/"), folder, name)
    place.parent.mkdir(parents=True, exist_ok=True)
    if kind == "script":
        place.write_bytes(RUN.encode("utf-8"))
        return
    member = zipfile.ZipInfo("setup.sh", date_time=(2020, 1, 1, 0, 0, 0))
    member.create_system = 3
    with zipfile.ZipFile(place, "w") as archive:
        archive.writestr(member, RUN)


@pytest.mark.parametrize("kind", list(TEXTS))
@pytest.mark.parametrize("folder", closed_folders.NAMES)
def test_a_named_file_gives_the_same_findings_in_and_outside_git(run_cli, tmp_path, folder, kind):
    plain, ignored = tmp_path / "plain", tmp_path / "ignored"
    for repo in (plain, ignored):
        build(repo, folder, kind)
    tree(ignored, {".gitignore": f"{folder}\n"})
    commit(ignored)
    assert not [path for path in tracked(ignored) if folder in path.split("/")]
    found = []
    for repo in (plain, ignored):
        code, findings, errors = scan(run_cli, repo)
        assert (code, errors) == (1, [])
        found.append({(f["rule_id"], f["severity"]) for f in findings if f["location"]["path"].startswith(f"{AT}/{folder}/")})
    assert found[0] and found[0] == found[1]


@pytest.mark.parametrize("in_git", [False, True], ids=["plain", "tracked"])
def test_a_compiled_file_that_differs_from_its_source_is_reported(run_cli, tmp_path, in_git):
    compiled = f"{AT}/scripts/__pycache__/util.cpython-312.pyc"
    tree(tmp_path, {f"{AT}/SKILL.md": SKILL + "\nRun `python scripts/util.py FILE`.\n"})
    for name, source in ((f"{AT}/scripts/util.py", FIXTURE / "source" / "util.py"),
                         (compiled, FIXTURE / "3.12" / "util_extra.flags1.pyc")):
        place = tmp_path.joinpath(*name.split("/"))
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(source.read_bytes())
    if in_git:
        commit(tmp_path)
        assert compiled in tracked(tmp_path)
    code, findings, errors = scan(run_cli, tmp_path)
    assert (code, errors) == (1, [])
    assert [f["location"]["path"] for f in findings if f["rule_id"] == "SW-SKL-041"] == [compiled]
