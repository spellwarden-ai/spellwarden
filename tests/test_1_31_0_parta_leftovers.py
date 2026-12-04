"""Engine 1.31.0 Part A (P6-8) leftovers of the final review and the security hook, in the readers of `spellwarden_scan.manifests`:
workspace members of a package-lock or a uv.lock are the project's own code (r0:F3), Poetry and PDM tables a pyproject.toml holds
without their lock are named as not read (r0:F2), and the readers stay linear and never raise (security flags 1-4). Fictitious
package names only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import pytest
import yaml

from spellwarden_scan import manifests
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


# --- security flags 1-4 ----------------------------------------------------------------------------------------------------------

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


@pytest.mark.parametrize("name, head", [("poetry.lock", ""), ("uv.lock", "version = 1\n\n")])
def test_flag_1_a_lock_of_49000_packages_numbers_its_headers_in_linear_time(name, head):
    """Each `[[package]]` header counted the newlines from the start of the file: 49,000 packages (3 MB) took 20 seconds here;
    one running count takes well under one."""
    source = "" if name == "poetry.lock" else 'source = { registry = "https://pypi.org/simple" }\n'
    text = head + "".join(f'[[package]]\nname = "sw-fixture-p{i}"\nversion = "1.0.{i}"\n{source}\n' for i in range(49_000))
    started = time.perf_counter()
    result = read_manifest(name, text.encode())
    assert time.perf_counter() - started < 3.0 * SPEED_FACTOR
    assert len(result.dependencies) == 49_000 and result.dependencies[-1].line == text.count("\n") - 3 - bool(source)


def test_flag_1_more_package_headers_than_the_cap_are_refused():
    text = "".join(f'[[package]]\nname = "p{i}"\nversion = "1"\n' for i in range(manifests.MAX_ENTRIES + 1))
    assert read_manifest("poetry.lock", text.encode()).error == "too_many_entries"


def test_flag_2_requirements_written_with_escapes_are_placed_in_linear_time():
    """An item the text search cannot find (written with a TOML escape) scanned from its table to the end of the file, and the
    cursor moved only on a hit: 40,000 such items took many seconds. The strings are now indexed once by their decoded value."""
    items = ",\n".join(f'  "sw-fixture-p\\u0030{i}==1.0"' for i in range(40_000))
    text = f'[project]\nname = "x"\ndependencies = [\n{items},\n  "sw-fixture-last==2.0",\n]\n'
    started = time.perf_counter()
    result = read_manifest("pyproject.toml", text.encode())
    assert time.perf_counter() - started < 3.0 * SPEED_FACTOR
    assert len(result.dependencies) == 40_001 and result.dependencies[0].line == 4
    assert result.dependencies[-1].line == 40_004 and result.dependencies[-1].name == "sw-fixture-last"


def test_flag_2_a_requirement_is_placed_at_its_string_never_in_a_comment_or_inside_a_longer_string():
    text = ('[project]\nname = "x"\ndescription = "pins sw-fixture-left==1.0"\n# sw-fixture-left==1.0 is pinned below\n'
            'dependencies = [\n  \'sw-fixture-left==1.0\',\n]\n')
    assert deps(read_manifest("pyproject.toml", text.encode())) == [("sw-fixture-left", "1.0", 6)]


@pytest.mark.parametrize("version", ["inf", "-inf", "1e999", "nan", "6.0.1", "'6.0 '", "true", "[6]"])
def test_flag_3_a_pnpm_version_that_is_no_number_is_an_unknown_format_never_an_exception(version):
    assert read_manifest("pnpm-lock.yaml", f"lockfileVersion: {version}\npackages: {{}}\n".encode()).error == \
        "unknown_format_version"


@pytest.mark.parametrize("version", ["6.0", "'6.1'", "9.0", "9"])
def test_flag_3_the_pnpm_versions_read_stay_read(version):
    assert read_manifest("pnpm-lock.yaml", f"lockfileVersion: {version}\npackages: {{}}\n".encode()).error is None


def test_flag_3_an_unexpected_exception_in_a_reader_is_an_error_code_never_a_crash(monkeypatch):
    def broken(_path, _text):
        raise OverflowError("an internal fault")

    monkeypatch.setattr(manifests, "_uv_lock", broken)
    result = read_manifest("uv.lock", b"version = 1\n")
    assert (result.error, result.dependencies) == ("reader_failed", ()) and "reader_failed" in manifests.ERRORS


_DEEP = """
import sys, time
from spellwarden_scan import manifests
import yaml
if sys.argv[2] == "SafeLoader":
    manifests._LOADER = yaml.SafeLoader
depth = 200_000
heads = {"flow": "[" * depth + "]" * depth, "map": "{a: " * depth + "1" + "}" * depth}
text = (("lockfileVersion: '9.0'\\npackages: " if sys.argv[1] == "pnpm-lock.yaml" else "__metadata:\\n  version: 8\\nx: ")
        + heads[sys.argv[3]] + "\\n")
started = time.perf_counter()
print(manifests.read_manifest(sys.argv[1], text.encode()).error, time.perf_counter() - started)
"""


@pytest.mark.parametrize("loader", ["CSafeLoader", "SafeLoader"])
@pytest.mark.parametrize("name", ["pnpm-lock.yaml", "yarn.lock"])
@pytest.mark.parametrize("shape", ["flow", "map"])
def test_flag_4_deep_yaml_is_too_deep_before_any_tree_is_built(loader, name, shape):
    """`yaml.compose` built the whole node tree before the depth was checked: with libyaml, 100,000 nested `[` overflowed the C
    stack and killed the process (exit 139). The events are now consumed one by one and the depth refused at `MAX_DEPTH`."""
    if not hasattr(yaml, loader):
        pytest.skip(f"PyYAML was built without {loader}")
    done = subprocess.run([sys.executable, "-c", _DEEP, name, loader, shape], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-500:]
    error, seconds = done.stdout.split()
    assert error == "too_deep" and float(seconds) < 2.0 * SPEED_FACTOR


def test_flag_4_compose_is_no_longer_called(monkeypatch):
    monkeypatch.setattr(yaml, "compose", lambda *_a, **_k: pytest.fail("yaml.compose builds the tree before the depth check"))
    text = "lockfileVersion: '9.0'\npackages:\n  sw-fixture-left@1.2.0:\n    resolution: {integrity: x}\n"
    assert deps(read_manifest("pnpm-lock.yaml", text.encode())) == [("sw-fixture-left", "1.2.0", 3)]


# --- r1:F2: the workspace patterns a root declares ----------------------------------------------------------------------------

def test_workspace_globs_reads_both_forms_and_never_raises():
    assert manifests.workspace_globs("package.json", b'{"workspaces": ["a/*", "!a/x"]}') == ("a/*", "!a/x")
    assert manifests.workspace_globs("w/package.json", b'{"workspaces": {"packages": ["libs/**"]}}') == ("libs/**",)
    assert manifests.workspace_globs("pnpm-workspace.yaml", b"packages:\n  - 'p/*'\n") == ("p/*",)
    for path, content in [("package.json", b"{}"), ("package.json", b"[1]"), ("package.json", b'{"workspaces": [1]}'),
                          ("package.json", b"\xff"), ("pnpm-workspace.yaml", b"packages: &a ['p/*']\nx: *a\n"),
                          ("pnpm-workspace.yaml", b"packages: [[x]]\n"), ("pnpm-workspace.yaml", b"[" * 100 + b"]" * 100),
                          ("yarn.lock", b"")]:
        assert manifests.workspace_globs(path, content) is None
