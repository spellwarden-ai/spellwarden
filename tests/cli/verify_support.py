"""Shared by the command tests of `spellwarden verify`: a repository with a skill, the statement a scan writes for it, that
statement as Spellwarden would sign it, and the command line that checks it with a key of the test's own."""
from __future__ import annotations

import json
from pathlib import Path

from attestation_support import TestKey, key_list_bytes, signed_bundle


SKILL = "---\nname: {name}\ndescription: Does {name}.\nversion: 1.0.0\nlicense: Apache-2.0\n---\n\nRun it.\n"
AS_OF = "2026-12-21"
MADE = "2026-12-20T10:00:00Z"
HOSTED_ID = "att_k7q2m4x5c3v6b2n5r6t2w3y4za"


def skill_files(*names: str) -> dict[str, str]:
    return {f"skills/{name}/SKILL.md": SKILL.format(name=name) for name in names}


def scan_statement(run_cli, repo: Path, scratch: Path, *args: str) -> dict:
    """The statement `spellwarden scan --format attestation` writes for `repo`, its scan time set to a fixed day."""
    target = scratch / "scan-statement.json"
    target.unlink(missing_ok=True)
    run_cli(["scan", str(repo), "--format", "attestation", "--output", str(target), "--no-telemetry", "--as-of", AS_OF, *args])
    statement = json.loads(target.read_text(encoding="utf-8"))
    statement["predicate"]["scanned_at"] = MADE
    return statement


def hosted(statement: dict) -> dict:
    """`statement` as Spellwarden's own signer would make it: the same scan, `signer` spellwarden and a statement id."""
    statement["predicate"]["signer"] = "spellwarden"
    statement["predicate"]["statement_id"] = HOSTED_ID
    return statement


def write_signed(directory: Path, statement: dict, key: TestKey, name: str = "scan.sigstore.json") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / name
    target.write_bytes(signed_bundle(statement, key))
    return target


def key_file(scratch: Path, key: TestKey, status: str = "active") -> Path:
    target = scratch / "keys.json"
    target.write_bytes(key_list_bytes(key.entry(status)))
    return target


def world_of(tmp_path: Path, make_repo, run_cli, key: TestKey) -> tuple[Path, Path, Path, dict]:
    """A repository with two skills, the statement a scan wrote for it signed as Spellwarden would, and a key list that trusts the
    key: `(repository, attestations directory, key list, statement)`."""
    repo = make_repo(tmp_path / "repo", skill_files("deploy", "notes"))
    statement = hosted(scan_statement(run_cli, repo, tmp_path))
    directory = tmp_path / "attestations"
    write_signed(directory, statement, key)
    return repo, directory, key_file(tmp_path, key), statement


def verify(run_cli, repo: Path, directory: Path, keys: Path, *args: str, env=None) -> tuple[int, dict]:
    """`(exit code, JSON report)` of `spellwarden verify REPO --attestations DIRECTORY --keys KEYS --as-of 2026-12-21`."""
    code, out, err = run_cli(["verify", str(repo), "--attestations", str(directory), "--keys", str(keys), "--as-of", AS_OF,
                              "--format", "json", *args], env=env)
    assert out.startswith("{"), err
    return code, json.loads(out)


def statuses(report: dict) -> dict[str, str]:
    return {item["path"]: item["status"] for item in report["items"]}


def notice_codes(report: dict, path: str | None = None) -> list[str]:
    if path is None:
        return [notice["code"] for notice in report["notices"]]
    return [notice["code"] for item in report["items"] if item["path"] == path for notice in item["notices"]]
