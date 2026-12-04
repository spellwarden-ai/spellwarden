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


# --- r1:F1: each SW-DEP baseline entry is judged on its own file -----------------------------------------------------------------

FIXED_LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-left": {"version": "1.2.1"}}},
                        indent=2) + "\n"
DOCKER = json.dumps({"mcpServers": {"d": {"command": "docker", "args": ["run", "-i", "--rm", "sw-fixture/image:1"]}}}, indent=2)


def accept(run_cli, repo, fingerprint: str, path: str) -> None:
    code, _out, err = run_cli(["baseline", "add", str(repo), "--fingerprint", fingerprint, "--rule", "SW-DEP-001",
                               "--finding-path", path, "--reason", "Accepted from the CI report.", "--as-of", "2026-12-03"])
    assert (code, err) == (0, "")


def states(run_cli, repo, *args) -> dict[str, str]:
    code, out, _err = run_cli(["baseline", "list", str(repo), "--as-of", "2026-12-03", *args])
    assert code == 0
    return {line.split()[4]: line.split()[0] for line in out.splitlines()}


def test_a_docker_launch_beside_a_fully_checked_lock_leaves_the_lock_entry_judged(make_repo, run_cli, tmp_path, database):
    repo = make_repo(tmp_path / "repo", {"package-lock.json": FIXED_LOCK, ".mcp.json": DOCKER})
    accept(run_cli, repo, "ab" * 32, "package-lock.json")
    accept(run_cli, repo, "cd" * 32, ".mcp.json")
    assert states(run_cli, repo, "--osv-db", str(database)) == {"package-lock.json": "unmatched", ".mcp.json": "lookup"}
    assert states(run_cli, repo) == {"package-lock.json": "lookup", ".mcp.json": "lookup"}
    code, out, _err = run_cli(["baseline", "prune", str(repo), "--as-of", "2026-12-03", "--osv-db", str(database)])
    assert code == 0 and out.splitlines() == ["Removed 1 entry from .spellwarden/baseline.yml."]  # `\r\n` on Windows
    assert states(run_cli, repo, "--osv-db", str(database)) == {".mcp.json": "lookup"}


def test_a_requirements_file_with_an_unread_include_is_not_judged_and_its_neighbours_are(make_repo, run_cli, tmp_path, database):
    repo = make_repo(tmp_path / "repo", {"package-lock.json": FIXED_LOCK, "requirements.txt": "-r base.txt\nsw-fixture-py==1.0\n",
                                         "app/requirements.txt": "-r extra.txt\n", "app/extra.txt": "-r missing.txt\n",
                                         "web/requirements.txt": "sw-fixture-py==1.0\n", "web/pyproject.toml":
                                         '[tool.poetry.dependencies]\nsw-fixture-py = "1.0"\n'})
    for index, path in enumerate(["package-lock.json", "requirements.txt", "app/requirements.txt", "app/extra.txt",
                                  "web/requirements.txt", "web/pyproject.toml"]):
        accept(run_cli, repo, f"{index:02x}" * 32, path)
    assert states(run_cli, repo, "--osv-db", str(database)) == {
        "package-lock.json": "unmatched", "requirements.txt": "lookup", "app/requirements.txt": "lookup",
        "app/extra.txt": "lookup", "web/requirements.txt": "unmatched", "web/pyproject.toml": "lookup"}


def test_a_package_of_an_included_file_that_was_not_looked_up_leaves_its_includer_unjudged(make_repo, run_cli, tmp_path,
                                                                                            monkeypatch):
    # The database holds npm only: the PyPI pin of base.txt is not looked up, so requirements.txt, which names it, is not judged.
    body = osv_zip(LEFT, EVIL)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "npm-db", ["npm"])
    repo = make_repo(tmp_path / "repo", {"requirements.txt": "-r base.txt\n", "base.txt": "sw-fixture-py==1.0\n",
                                         "package-lock.json": FIXED_LOCK})
    accept(run_cli, repo, "ab" * 32, "requirements.txt")
    accept(run_cli, repo, "cd" * 32, "package-lock.json")
    assert states(run_cli, repo, "--osv-db", str(tmp_path / "npm-db")) == {"requirements.txt": "lookup",
                                                                            "package-lock.json": "unmatched"}
