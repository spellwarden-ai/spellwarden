"""Engine 1.31.0 Part A (P6-8) leftovers of the final review and the security hook, in the readers of `spellwarden_scan.manifests`:
workspace members of a package-lock or a uv.lock are the project's own code (r0:F3), Poetry and PDM tables a pyproject.toml holds
without their lock are named as not read (r0:F2), and the readers stay linear and never raise (security flags 1-4). Fictitious
package names only."""
from __future__ import annotations

import json

from spellwarden_scan.manifests import read_manifest


def deps(result) -> list[tuple[str, str | None, int | None]]:
    return [(d.name, d.version, d.line) for d in result.dependencies]


# --- r0:F3: workspace members --------------------------------------------------------------------------------------------------

def _lock(packages: dict) -> bytes:
    return json.dumps({"name": "sw-fixture-root", "lockfileVersion": 3, "packages": {"": {"workspaces": ["packages/*"]},
                                                                                       **packages}}, indent=2).encode()


def test_a_package_lock_workspace_member_link_is_skipped_silently():
    result = read_manifest("package-lock.json", _lock({
        "node_modules/sw-fixture-member": {"link": True, "resolved": "packages/member"},
        "packages/member": {"name": "sw-fixture-member", "version": "0.1.0"},
        "node_modules/sw-fixture-left": {"version": "1.2.0"}}))
    assert deps(result) == [("sw-fixture-left", "1.2.0", 18)] and result.not_registry == 0


def test_a_package_lock_link_outside_the_workspace_still_counts_as_not_checked():
    result = read_manifest("package-lock.json", _lock({
        "node_modules/sw-fixture-outside": {"link": True, "resolved": "../outside"},
        "../outside": {"name": "sw-fixture-outside", "version": "0.1.0"},
        "node_modules/sw-fixture-nowhere": {"link": True, "resolved": "packages/absent"},
        "node_modules/sw-fixture-vendored": {"link": True, "resolved": "node_modules/x/node_modules/y"},
        "node_modules/x/node_modules/y": {"version": "1.0.0"}}))
    assert result.not_registry == 3


UV_WORKSPACE = """version = 1
requires-python = ">=3.11"

[manifest]
members = ["sw-fixture-root", "sw-fixture-member", "Sw_Fixture.Virtual"]

[[package]]
name = "sw-fixture-root"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "sw-fixture-member"
version = "0.1.0"
source = { editable = "packages/member" }

[[package]]
name = "sw-fixture-virtual"
version = "0.1.0"
source = { virtual = "packages/virtual" }

[[package]]
name = "sw-fixture-path"
version = "0.1.0"
source = { editable = "../elsewhere" }

[[package]]
name = "sw-fixture-left"
version = "1.2.0"
source = { registry = "https://pypi.org/simple" }
"""


def test_uv_lock_workspace_members_are_skipped_and_other_editables_still_count():
    result = read_manifest("uv.lock", UV_WORKSPACE.encode())
    assert deps(result) == [("sw-fixture-left", "1.2.0", 27)] and result.not_registry == 1


# --- r0:F2: Poetry and PDM tables without their lock ------------------------------------------------------------------------------

POETRY_ONLY = """[tool.poetry]
name = "sw-fixture-app"

[tool.poetry.dependencies]
python = "^3.11"
sw-fixture-left = "1.2.0"

[tool.poetry.group.test.dependencies]
sw-fixture-dev = "^0.1"

[tool.poetry.group.empty.dependencies]

[tool.pdm.dev-dependencies]
lint = ["sw-fixture-lint==1.0.0"]
"""


def test_a_pyproject_names_the_poetry_and_pdm_tables_it_does_not_read():
    result = read_manifest("pyproject.toml", POETRY_ONLY.encode())
    assert result.error is None and result.dependencies == ()
    assert result.not_read == ("[tool.poetry.dependencies]", "[tool.poetry.group.test.dependencies]",
                               "[tool.pdm.dev-dependencies]")


def test_a_poetry_table_with_python_only_or_none_is_nothing_left_unread():
    text = '[project]\nname = "x"\ndependencies = ["sw-fixture-left==1.2.0"]\n[tool.poetry.dependencies]\npython = "^3.11"\n'
    result = read_manifest("pyproject.toml", text.encode())
    assert deps(result) == [("sw-fixture-left", "1.2.0", 3)] and result.not_read == ()
    assert read_manifest("pyproject.toml", b'[tool.pdm]\ndistribution = true\n').not_read == ()
