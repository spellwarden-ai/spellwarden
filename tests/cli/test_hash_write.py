"""`spellwarden hash PATH --write FILE` (1.43.0): the file holds the bytes whose SHA-256 is the hash the command prints and the
digest a scan's attestation gives the same folder; no hash, no file."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest
from conftest import write_tree

SKILL = "---\nname: x\ndescription: Does x.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
REFS = {"skills/x/refs/c.md": "See the plan.\n"}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def printed(run_cli, *args: str) -> tuple[int, str, str]:
    code, out, err = run_cli(["hash", *args])
    return code, out.strip(), err


def statement_of(run_cli, repo, tmp_path) -> dict:
    target = tmp_path / "statement.json"
    code, _out, err = run_cli(["scan", str(repo), "--format", "attestation", "--output", str(target), "--no-telemetry"])
    assert code == 0, err
    return json.loads(target.read_bytes())


def test_the_file_of_a_skill_folder_has_the_hash_it_prints_and_the_digest_a_statement_gives(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL, "skills/x/refs/a.md": "See the plan.\n"})
    target = tmp_path / "out" / "x.bin"
    code, digest, err = printed(run_cli, str(repo / "skills" / "x"), "--write", str(target))
    assert code == 0, err
    assert sha(target.read_bytes()) == digest
    item = statement_of(run_cli, repo, tmp_path)["predicate"]["items"][0]
    assert (item["subject"], item["digest_form"]) == ("skill:skills/x", "spellwarden-package-v1")
    assert [s["digest"]["sha256"] for s in statement_of(run_cli, repo, tmp_path)["subject"]] == [digest]
    assert [path for path in (tmp_path / "out").iterdir()] == [target]  # no temporary file is left behind


def test_the_file_of_a_skill_with_an_accepted_directory_link_is_the_links_form(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL, **REFS})
    link = repo / "skills" / "x" / ".agents" / "skills"
    link.parent.mkdir()
    try:
        link.symlink_to("../refs", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")
    target = tmp_path / "x.bin"
    code, digest, err = printed(run_cli, str(repo / "skills" / "x"), "--write", str(target))
    assert code == 0, err
    assert sha(target.read_bytes()) == digest
    statement = statement_of(run_cli, repo, tmp_path)
    (item,) = [row for row in statement["predicate"]["items"] if row["subject"] == "skill:skills/x"]
    assert item["digest_form"] == "spellwarden-package-links-v1"
    assert {subject["name"]: subject["digest"]["sha256"] for subject in statement["subject"]}["skill:skills/x"] == digest
    # 1.43.1: the folded link is covered, so the hash does not name it as left out
    code, out, err = run_cli(["hash", str(repo / "skills" / "x"), "--json"])
    assert code == 0, err
    assert ".agents/" not in json.loads(out)["left_out"] and ".agents/skills/" not in json.loads(out)["left_out"]


def test_the_file_of_a_folder_that_is_no_skill_and_of_a_zip_have_their_hashes(run_cli, tmp_path):
    folder = write_tree(tmp_path / "plugin", {"plugin.json": '{"name": "p"}\n', "commands/run.md": "Run.\n"})
    code, digest, err = printed(run_cli, str(folder), "--write", str(tmp_path / "plugin.bin"))
    assert code == 0, err
    assert sha((tmp_path / "plugin.bin").read_bytes()) == digest
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("SKILL.md", SKILL)
        handle.writestr("notes/a.md", "A note.\n")
    (tmp_path / "x.zip").write_bytes(archive.getvalue())
    code, digest, err = printed(run_cli, str(tmp_path / "x.zip"), "--write", str(tmp_path / "zip.bin"))
    assert code == 0, err
    assert sha((tmp_path / "zip.bin").read_bytes()) == digest


def test_without_a_hash_no_file_is_written_and_the_exit_code_is_2(run_cli, tmp_path):
    (tmp_path / "empty").mkdir()
    code, out, err = printed(run_cli, str(tmp_path / "empty"), "--write", str(tmp_path / "empty.bin"))
    assert (code, out) == (2, "") and "no package hash" in err
    assert not (tmp_path / "empty.bin").exists()


def test_a_file_inside_the_folder_it_describes_is_refused(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL})
    code, out, err = printed(run_cli, str(repo / "skills" / "x"), "--write", str(repo / "skills" / "x" / "x.bin"))
    assert (code, out) == (2, "") and "lies inside" in err
    assert not (repo / "skills" / "x" / "x.bin").exists()


def test_an_agent_cards_digest_is_the_sha256_of_its_file(make_repo, run_cli, tmp_path):
    from a2a_cards import card_bytes, clean_card

    body = card_bytes(clean_card())
    repo = make_repo(tmp_path / "repo", {".well-known/agent-card.json": body})
    statement = statement_of(run_cli, repo, tmp_path)
    (subject,) = statement["subject"]
    assert subject["name"] == "agent-card:.well-known/agent-card.json" and subject["digest"]["sha256"] == sha(body)
    assert statement["predicate"]["items"][0]["digest_form"] == "file-sha256-v1"
