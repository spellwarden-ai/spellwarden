"""Engine 1.45.1: the files a run writes have the permissions of an ordinary file. In a pipeline the next job often runs as another
user (the image that signs a scan's statement in GitLab does), and until then only their owner could read them."""
from __future__ import annotations

import os
import stat
import sys

import pytest

from spellwarden_cli import save_attestations

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such permissions")

SKILL = "---\nname: x\ndescription: Does x.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
FORMATS = ("json", "sarif", "markdown", "html", "attestation", "attestation-predicate", "attestation-type", "attestation-subjects")


@pytest.fixture(params=[(0o022, 0o644), (0o002, 0o644), (0o000, 0o644), (0o027, 0o640), (0o077, 0o600)], ids=lambda pair: f"umask-{pair[0]:03o}")
def expected(request):
    """The mode a new file has under a umask: the umask decides who may read it, and only its owner may write it."""
    mask, mode = request.param
    before = os.umask(mask)
    yield mode
    assert os.umask(before) == mask  # the run left the umask as it was


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_every_report_file_can_be_read_by_the_next_job(make_repo, run_cli, tmp_path, expected):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL})
    out = tmp_path / "out"
    args = [word for name in FORMATS for word in ("--format", name, "--output", str(out / name))]
    code, _out, err = run_cli(["scan", str(repo), *args, "--no-telemetry"])
    assert code == 0, err
    assert {name: mode(out / name) for name in FORMATS} == dict.fromkeys(FORMATS, expected)


def test_a_report_that_replaces_a_file_has_them_too(make_repo, run_cli, tmp_path):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL})
    target = tmp_path / "report.json"
    target.write_text("earlier")
    target.chmod(0o666)
    before = os.umask(0o022)
    try:
        code, _out, err = run_cli(["scan", str(repo), "--format", "json", "--output", str(target), "--no-telemetry"])
    finally:
        os.umask(before)
    assert code == 0, err
    assert mode(target) == 0o644


def test_the_file_of_hash_write(make_repo, run_cli, tmp_path, expected):
    repo = make_repo(tmp_path / "repo", {"skills/x/SKILL.md": SKILL})
    code, _out, err = run_cli(["hash", str(repo / "skills" / "x"), "--write", str(tmp_path / "x.bin")])
    assert code == 0, err
    assert mode(tmp_path / "x.bin") == expected


@pytest.mark.parametrize("links", [True, False], ids=["hard-links", "no-hard-links"])
def test_a_saved_statement(tmp_path, monkeypatch, expected, links):
    if not links:
        def refuse(*_args, **_kwargs):
            raise PermissionError("no hard links here")
        monkeypatch.setattr(save_attestations.os, "link", refuse)
    assert save_attestations._create(str(tmp_path / "saved"), "one.sigstore.json", b"{}\n")
    assert mode(tmp_path / "saved" / "one.sigstore.json") == expected
