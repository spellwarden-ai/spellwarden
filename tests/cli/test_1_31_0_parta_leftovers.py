"""Engine 1.31.0 Part A (P6-8) leftovers of the final review, in the command: what a pyproject.toml holds for Poetry or PDM without
their lock is a source not read (r0:F2), a workspace member's package.json is covered by the workspace's lock (r1:F2), and the
baseline commands judge each SW-DEP entry on its own file (r1:F1). Every record and package is fictitious."""
from __future__ import annotations

import json

import pytest
from conftest import write_tree
from fake_osv import Downloads, goog_hash, osv_zip
from osv_records import EVIL, LEFT

from spellwarden_cli import osv_db


@pytest.fixture
def database(tmp_path, monkeypatch):
    body = osv_zip(LEFT, EVIL)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body),
                                                               "PyPI": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm", "PyPI"])
    return tmp_path / "db"


def scan(run_cli, root, *args):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03", *args])
    return code, (json.loads(out) if out.startswith("{") else None), err


def not_looked_up(report) -> list[tuple[str, str]]:
    return [(n["path"], n["message"]) for n in report["notices"] if n["code"] == "osv_not_looked_up"]


# --- r0:F2 -----------------------------------------------------------------------------------------------------------------------

def test_a_poetry_only_pyproject_without_its_lock_is_never_no_known_vulnerabilities(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"pyproject.toml": '[tool.poetry]\nname = "x"\n\n[tool.poetry.dependencies]\n'
                                                            'python = "^3.11"\nsw-fixture-py = "1.0"\n'})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert not_looked_up(report) == [("pyproject.toml", "dependencies in [tool.poetry.dependencies] are not read: Poetry's "
                                      "versions are known only from a poetry.lock beside the file; not looked up")]
    assert report["dependencies"]["complete"] is False


def test_pdm_development_dependencies_are_named_as_not_read(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"pyproject.toml": '[tool.pdm.dev-dependencies]\nlint = ["sw-fixture-py==1.0"]\n',
                                          "pdm.lock": "# pdm.lock is not read\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert not_looked_up(report) == [("pyproject.toml", "dependencies in [tool.pdm.dev-dependencies] are not read: the scanner "
                                      "reads neither PDM's tables nor pdm.lock; not looked up")]
    assert report["dependencies"]["complete"] is False


# --- security flag 3 -------------------------------------------------------------------------------------------------------------

def test_a_reader_fault_is_the_error_unreadable_and_exit_2(tmp_path, run_cli, database, monkeypatch):
    from spellwarden_scan import manifests

    def broken(_path, _text):
        raise OverflowError("an internal fault")

    monkeypatch.setattr(manifests, "_pnpm", broken)
    root = write_tree(tmp_path / "repo", {"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages: {}\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    (error,) = report["errors"]
    assert code == 2 and error["code"] == "unreadable" and error["path"] == "pnpm-lock.yaml"
    assert "the scanner's reader failed on it" in error["message"] and report["dependencies"]["complete"] is False


# --- r1:F2: workspace members ----------------------------------------------------------------------------------------------------

NPM_LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/*", "apps/**"]},
                                                          "node_modules/sw-fixture-left": {"version": "1.2.1"}}}) + "\n"


def lockless(tree: dict[str, str]) -> tuple[str, ...]:
    from spellwarden_cli import manifest_files

    contents = {path: text.encode() for path, text in tree.items()}
    return manifest_files.collect(list(contents), contents.get, ()).lockless


def test_an_npm_workspace_member_is_covered_by_the_lock_at_the_workspace_root():
    tree = {"package.json": '{"name": "root", "workspaces": ["packages/*", "apps/**", "!apps/legacy"]}',
            "package-lock.json": NPM_LOCK, "packages/a/package.json": "{}", "apps/web/site/package.json": "{}",
            "packages/a/deep/package.json": "{}", "apps/legacy/package.json": "{}", "examples/demo/package.json": "{}"}
    assert lockless(tree) == ("apps/legacy/package.json", "examples/demo/package.json", "packages/a/deep/package.json")


def test_yarn_workspaces_in_the_object_form_are_covered_by_yarn_lock():
    tree = {"package.json": '{"workspaces": {"packages": ["./libs/*/"]}}', "yarn.lock": "", "libs/x/package.json": "{}"}
    assert lockless(tree) == ()


def test_a_pnpm_workspace_member_is_covered_by_pnpm_lock_and_pnpm_workspace_yaml():
    tree = {"pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n  - '!packages/private'\n", "pnpm-lock.yaml": "",
            "package.json": "{}", "packages/a/package.json": "{}", "packages/private/package.json": "{}"}
    assert lockless(tree) == ("packages/private/package.json",)


@pytest.mark.parametrize("tree", [
    {"package.json": '{"workspaces": ["packages/*"]}', "packages/a/package.json": "{}"},  # no lock at the root
    {"package.json": '{"workspaces": ["packages/*"]}', "pnpm-lock.yaml": "", "packages/a/package.json": "{}"},  # pnpm ignores it
    {"pnpm-workspace.yaml": "packages: ['packages/*']\n", "package-lock.json": NPM_LOCK, "packages/a/package.json": "{}"},
    {"package.json": "{not json", "package-lock.json": NPM_LOCK, "packages/a/package.json": "{}"},  # unreadable: never covered
    {"package.json": '{"workspaces": "packages/*"}', "package-lock.json": NPM_LOCK, "packages/a/package.json": "{}"},
])
def test_a_member_without_a_matching_workspace_and_lock_stays_without_a_lock(tree):
    assert "packages/a/package.json" in lockless(tree)


def test_a_scanned_npm_workspace_reads_as_a_complete_lookup(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"package.json": '{"workspaces": ["packages/*"]}', "package-lock.json": NPM_LOCK,
                                          "packages/a/package.json": "{}", "packages/b/package.json": "{}"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert not_looked_up(report) == [] and report["dependencies"]["complete"] is True


def test_an_oversize_workspace_file_covers_nothing_and_is_not_read():
    from spellwarden_cli import manifest_files

    contents = {"package-lock.json": NPM_LOCK.encode(), "packages/a/package.json": b"{}"}
    reads: list[str] = []
    result = manifest_files.collect(list(contents), lambda path: reads.append(path) or contents.get(path), ["package.json"])
    assert result.lockless == ("packages/a/package.json",) and "package.json" not in reads
