"""`spellwarden hash PATH` (1.37.0): the hash of a folder, of its zip and of a scan are one value; without a hash the command says why
and exits 2."""
from __future__ import annotations

import io
import json
import os
import zipfile

import pytest
from advisory_repo import FILES
from test_advisories_scan import folder_hash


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
    for path in (repo / "skills" / "report", tmp_path / "flat.zip", tmp_path / "top.zip"):
        code, out, err = run_cli(["hash", str(path)])
        assert (code, out.split(), err) == (0, [expected], ""), path
        code, out, _ = run_cli(["hash", "--json", str(path)])
        assert (code, json.loads(out)) == (0, {"path": str(path), "package_sha256": expected, "reason": None})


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
    assert code == 2 and answer["package_sha256"] is None and answer["reason"]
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
