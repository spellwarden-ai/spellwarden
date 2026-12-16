"""Engine 1.31.0 (spec 5.1, 5.2, 7, 8.3; claims A9 and A11 in part): the flags, variables and settings key of the dependency
lookup, their usage errors, and the manifests discovery reads only when a lookup option is in effect: by name, never below a
vendored directory (git lists tracked files there), `pyproject.toml` only without a lock beside it, a `package.json` without a lock
named, an oversize manifest an error, and the cap of 1,000 manifests."""
from __future__ import annotations

import json

import pytest
from conftest import write_tree

from spellwarden_cli import discover, files, manifest_files
from spellwarden_cli.settings import Flags, Settings, SettingsError, load_settings


def settings(root, *, flags: Flags | None = None, env=None, config: str | None = None) -> Settings:
    if config is not None:
        write_tree(root, {".spellwarden/config.yml": config})
    return load_settings(str(root), config=None, flags=flags or Flags(), env=env or {})


def test_osv_is_off_by_default_and_flag_beats_environment_beats_file(tmp_path):
    assert (settings(tmp_path).osv, settings(tmp_path).osv_db) == (None, None)  # 1.34.0: three-valued, None when nothing says
    assert settings(tmp_path, config="version: 1\nosv: true\n").osv is True
    assert settings(tmp_path, env={"SPELLWARDEN_OSV": "false"}).osv is False
    assert settings(tmp_path, flags=Flags(osv=False), env={"SPELLWARDEN_OSV": "true"}).osv is False
    assert settings(tmp_path, flags=Flags(osv=True)).osv is True
    with pytest.raises(SettingsError, match="SPELLWARDEN_OSV"):
        settings(tmp_path, env={"SPELLWARDEN_OSV": "maybe"})


def test_the_database_directory_comes_from_the_flag_or_the_environment_never_the_file(tmp_path):
    assert settings(tmp_path, env={"SPELLWARDEN_OSV_DB": "/srv/osv"}).osv_db == "/srv/osv"
    assert settings(tmp_path, flags=Flags(osv_db="db"), env={"SPELLWARDEN_OSV_DB": "/srv/osv"}).osv_db == "db"
    with pytest.raises(SettingsError, match="unknown key 'osv-db'"):
        settings(tmp_path / "a", config="version: 1\nosv-db: /tmp/x\n")
    with pytest.raises(SettingsError, match="`osv` must be true or false"):
        settings(tmp_path / "b", config="version: 1\nosv: yes please\n")


@pytest.mark.parametrize("args, message", [
    (["--osv-cache", "c"], "--osv-cache needs --osv"),
    (["--osv-db", "d", "--osv-cache", "c"], "--osv-cache needs --osv"),
    (["--user", "--osv"], "--user scans the home directory and cannot be used with --osv"),
    (["--user", "--osv-db", "d"], "--user scans the home directory and cannot be used with --osv-db"),
])
def test_usage_errors(run_cli, tmp_path, args, message):
    code, out, err = run_cli(["scan", *([] if "--user" in args else [str(tmp_path)]), *args])
    assert code == 2 and out == "" and message in err


def found(root, *, dependencies=True):
    return discover.discover(files.list_files(str(root), Settings(), env={}), dependencies=dependencies)


LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {}}}) + "\n"


def test_discovery_reads_the_manifests_only_with_an_option(make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {
        "package-lock.json": LOCK, "web/yarn.lock": "", "web/package.json": "{}", "app/package.json": "{}",
        "py/requirements-dev.txt": "x==1\n", "py/pyproject.toml": "[project]\n", "uvapp/pyproject.toml": "[project]\n",
        "uvapp/uv.lock": "version = 1\n", "node_modules/sw-fixture-x/package-lock.json": LOCK, ".venv/requirements.txt": "x==1\n",
        "lib/__pycache__/requirements.txt": "x==1\n", "constraints.txt": "x==1\n", "README.md": "readme\n"})
    with_option = found(repo)
    # review osv M5: a pyproject.toml with a lock beside it, and a package.json a lock covers, are read for their direct names
    assert [(m.path, m.locks, m.format) for m in with_option.manifests] == [
        ("package-lock.json", (), None), ("py/pyproject.toml", (), None), ("py/requirements-dev.txt", (), None),
        ("uvapp/pyproject.toml", ("uvapp/uv.lock",), None), ("uvapp/uv.lock", (), None),
        ("web/package.json", ("web/yarn.lock",), "package-json"), ("web/yarn.lock", (), None)]
    assert with_option.package_json_without_lock == ("app/package.json",)
    assert with_option.manifests[0].content == LOCK.encode() and with_option.manifests_unread == 0
    without = found(repo, dependencies=False)
    assert without.manifests == () and without.package_json_without_lock == ()


def test_an_oversize_manifest_is_an_error_only_with_an_option(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "FILE_MAX", 64)
    root = write_tree(tmp_path / "repo", {"requirements.txt": "x==1.0\n" * 20})
    with_option = found(root)
    assert [(e.code, e.path) for e in with_option.errors] == [("unreadable", "requirements.txt")]
    assert with_option.manifests == () and with_option.manifests_unread == 1  # so the lookup is never "complete" (Task 11)
    without = found(root, dependencies=False)
    assert without.errors == () and [(n.code, n.path) for n in without.notices if n.code == "file_too_large"] == [
        ("file_too_large", "requirements.txt")]


def test_more_manifests_than_the_cap_read_none(tmp_path, monkeypatch):
    monkeypatch.setattr(manifest_files, "MAX_MANIFESTS", 2)
    root = write_tree(tmp_path / "repo", {"a/requirements.txt": "", "b/requirements.txt": "", "c/requirements.txt": ""})
    result = found(root)
    assert result.manifests == () and [e.code for e in result.errors] == ["dependencies_limit"] and result.manifests_unread == 3
    assert result.errors[0].message.startswith("3 dependency manifests, more than the 2 a scan reads; none was looked up")


def test_the_segment_test_and_the_locks_beside_a_pyproject():
    assert manifest_files.vendored("a/node_modules/b/package-lock.json") and manifest_files.vendored("venv/requirements.txt")
    assert not manifest_files.vendored("node_modules.txt") and not manifest_files.vendored("requirements.txt")
    assert manifest_files.is_manifest("app/pyproject.toml") and not manifest_files.is_manifest("app/package.json")
    assert manifest_files.python_locks("app/pyproject.toml", {"app/pyproject.toml", "app/poetry.lock"}) == ("app/poetry.lock",)
    assert manifest_files.python_locks("app/pyproject.toml", {"app/pyproject.toml", "poetry.lock"}) == ()
