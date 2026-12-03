"""Engine 1.31.0 (spec 5.2, 5.3; claim A9): each reader of a manifest or lock file, on fixtures written for the test with
fictitious package names (`sw-fixture-*`): the dependencies, their lines, the unpinned and not-registry counts, and each reason a
file is refused. No real lock file or advisory text is copied in."""
from __future__ import annotations

import json

import pytest
import yaml

from spellwarden_scan import manifests
from spellwarden_scan.manifests import manifest_format, read_manifest


def deps(result) -> list[tuple[str, str | None, int | None]]:
    return [(d.name, d.version, d.line) for d in result.dependencies]


# --- names ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, expected", [
    ("package-lock.json", "package-lock"), ("app/npm-shrinkwrap.json", "package-lock"), ("yarn.lock", "yarn"),
    ("web/pnpm-lock.yaml", "pnpm"), ("requirements.txt", "requirements"), ("requirements-dev.txt", "requirements"),
    ("ci/requirements_test.txt", "requirements"), ("pyproject.toml", "pyproject"), ("uv.lock", "uv"), ("poetry.lock", "poetry"),
    ("Pipfile.lock", "pipfile"), ("package.json", None), ("constraints.txt", None), ("requirements.in", None),
    ("base.txt", None), ("Pipfile", None), ("pdm.lock", None), ("bun.lock", None), ("setup.py", None),
])
def test_the_format_is_decided_by_the_base_name(path, expected):
    assert manifest_format(path) == expected


def test_a_path_that_is_no_manifest_is_a_caller_error_unless_a_format_is_given():
    with pytest.raises(ValueError):
        read_manifest("package.json", b"{}")
    with pytest.raises(ValueError):
        read_manifest("requirements/base.txt", b"", as_format="setup.py")
    included = read_manifest("requirements/base.txt", b"sw-fixture-left==1.0.0\n", as_format="requirements")
    assert deps(included) == [("sw-fixture-left", "1.0.0", 1)] and included.dependencies[0].path == "requirements/base.txt"


# --- package-lock.json --------------------------------------------------------------------------------------------------------

LOCK_V3 = """{
  "name": "sw-fixture-app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "sw-fixture-app", "version": "1.0.0"},
    "node_modules/sw-fixture-left": {
      "version": "1.2.0",
      "resolved": "https://registry.npmjs.org/sw-fixture-left/-/sw-fixture-left-1.2.0.tgz"
    },
    "node_modules/@sw-fixture/scoped": {"version": "2.0.0-beta.1"},
    "node_modules/sw-fixture-alias": {"name": "sw-fixture-real", "version": "3.1.4"},
    "node_modules/sw-fixture-left/node_modules/sw-fixture-left": {"version": "1.2.0"},
    "node_modules/sw-fixture-git": {"version": "1.0.0", "resolved": "git+ssh://git@example.com/x.git#abc"},
    "node_modules/sw-fixture-linked": {"link": true, "resolved": "packages/linked"},
    "node_modules/sw-fixture-file": {"version": "file:../local"},
    "packages/linked": {"version": "0.1.0"}
  }
}
"""


def test_package_lock_v3_reads_the_packages_map():
    result = read_manifest("package-lock.json", LOCK_V3.encode())
    assert result.error is None
    assert deps(result) == [("sw-fixture-left", "1.2.0", 6), ("@sw-fixture/scoped", "2.0.0-beta.1", 10),
                            ("sw-fixture-real", "3.1.4", 11)]
    assert (result.unpinned, result.not_registry) == (0, 2)  # the git and file entries; the workspace link is skipped (r0:F3)
    assert {(d.ecosystem, d.path, d.origin) for d in result.dependencies} == {("npm", "package-lock.json", "lockfile")}


def test_package_lock_v2_is_read_like_v3_and_v1_reads_the_nested_tree():
    v2 = LOCK_V3.replace('"lockfileVersion": 3', '"lockfileVersion": 2')
    assert deps(read_manifest("npm-shrinkwrap.json", v2.encode())) == deps(read_manifest("package-lock.json", LOCK_V3.encode()))
    v1 = json.dumps({"name": "sw-fixture-app", "lockfileVersion": 1, "dependencies": {
        "sw-fixture-left": {"version": "1.2.0", "dependencies": {"sw-fixture-deep": {"version": "0.0.1"}}},
        "sw-fixture-alias": {"version": "npm:sw-fixture-real@3.1.4"},
        "sw-fixture-git": {"version": "github:example/x#abc"}}}, indent=2)
    result = read_manifest("package-lock.json", v1.encode())
    assert deps(result) == [("sw-fixture-left", "1.2.0", 5), ("sw-fixture-real", "3.1.4", 13), ("sw-fixture-deep", "0.0.1", 8)]
    assert result.not_registry == 1


@pytest.mark.parametrize("content, error", [
    (b"{not json", "not_json"), (b"[]", "not_json"), (b'{"lockfileVersion": 4, "packages": {}}', "unknown_format_version"),
    (b'{"name": "x"}', "unknown_format_version"), (b"\xff\xfe", "not_utf8"),
    (b'{"a": ' * 70 + b"1" + b"}" * 70, "too_deep"), (b'{"packages": {"a": 1, "a": 2}}', "not_json"),
])
def test_package_lock_refusals(content, error):
    result = read_manifest("package-lock.json", content)
    assert (result.error, result.dependencies) == (error, ())


# --- yarn.lock ------------------------------------------------------------------------------------------------------------------

YARN_V1 = '''# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@sw-fixture/scoped@^2.0.0", "@sw-fixture/scoped@^2.1.0":
  version "2.1.0"
  resolved "https://registry.yarnpkg.com/@sw-fixture/scoped/-/scoped-2.1.0.tgz#abc"
  dependencies:
    sw-fixture-left "^1.2.0"

sw-fixture-left@^1.2.0, sw-fixture-left@~1.2.0:
  version "1.2.0"

sw-fixture-alias@npm:sw-fixture-real@^3.0.0:
  version "3.1.4"

sw-fixture-local@file:../local:
  version "0.0.0"
'''


def test_yarn_v1_reads_each_entry_at_its_descriptor_line():
    result = read_manifest("yarn.lock", YARN_V1.encode())
    assert result.error is None
    assert deps(result) == [("@sw-fixture/scoped", "2.1.0", 5), ("sw-fixture-left", "1.2.0", 11),
                            ("sw-fixture-real", "3.1.4", 14)]
    assert result.not_registry == 1


YARN_BERRY = '''__metadata:
  version: 8
  cacheKey: 10c0

"sw-fixture-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "sw-fixture-app@workspace:."
  languageName: unknown
  linkType: soft

"sw-fixture-left@npm:^1.2.0":
  version: 1.2.0
  resolution: "sw-fixture-left@npm:1.2.0"
  languageName: node
  linkType: hard

"sw-fixture-git@https://example.com/x.git":
  version: 1.0.0
  resolution: "sw-fixture-git@https://example.com/x.git#commit=abc"
'''


def test_yarn_berry_reads_npm_resolutions_and_skips_the_workspace():
    result = read_manifest("yarn.lock", YARN_BERRY.encode())
    assert result.error is None and deps(result) == [("sw-fixture-left", "1.2.0", 11)] and result.not_registry == 1


def test_a_yarn_lock_that_is_neither_form_is_refused():
    assert read_manifest("yarn.lock", b"sw-fixture-left@^1\n  version 1\nnot a header\n").error == "not_yaml"


# --- pnpm-lock.yaml -------------------------------------------------------------------------------------------------------------

PNPM_V6 = """lockfileVersion: '6.0'

dependencies:
  sw-fixture-left:
    specifier: ^1.2.0
    version: 1.2.0

packages:

  /sw-fixture-left@1.2.0:
    resolution: {integrity: sha512-x}
    dev: false

  /@sw-fixture/scoped@2.1.0(sw-fixture-left@1.2.0):
    resolution: {integrity: sha512-y}

  /sw-fixture-tarball@https://example.com/x.tgz:
    resolution: {tarball: https://example.com/x.tgz}
"""
PNPM_V9 = """lockfileVersion: '9.0'

packages:

  sw-fixture-left@1.2.0:
    resolution: {integrity: sha512-x}

  '@sw-fixture/scoped@2.1.0':
    resolution: {integrity: sha512-y}

snapshots:

  sw-fixture-left@1.2.0: {}
"""


@pytest.mark.parametrize("loader", ["CSafeLoader", "SafeLoader"])
def test_pnpm_v6_and_v9_give_the_same_result_with_either_loader(monkeypatch, loader):
    if not hasattr(yaml, loader):
        pytest.skip(f"PyYAML was built without {loader}")
    monkeypatch.setattr(manifests, "_LOADER", getattr(yaml, loader))
    v6 = read_manifest("pnpm-lock.yaml", PNPM_V6.encode())
    assert deps(v6) == [("sw-fixture-left", "1.2.0", 10), ("@sw-fixture/scoped", "2.1.0", 14)] and v6.not_registry == 1
    v9 = read_manifest("pnpm-lock.yaml", PNPM_V9.encode())
    assert deps(v9) == [("sw-fixture-left", "1.2.0", 5), ("@sw-fixture/scoped", "2.1.0", 8)] and v9.not_registry == 0
    assert deps(read_manifest("yarn.lock", YARN_BERRY.encode())) == [("sw-fixture-left", "1.2.0", 11)]


def test_a_pnpm_lock_of_3000_packages_is_read_and_an_alias_or_another_version_is_refused():
    big = "lockfileVersion: '9.0'\npackages:\n" + "".join(f"  sw-fixture-p{i}@1.0.{i}:\n    resolution: {{integrity: x}}\n"
                                                          for i in range(3000))
    assert len(read_manifest("pnpm-lock.yaml", big.encode()).dependencies) == 3000
    alias = "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: &x\n    resolution: {}\n  b@1.0.0: *x\n"
    assert read_manifest("pnpm-lock.yaml", alias.encode()).error == "not_yaml"
    assert read_manifest("pnpm-lock.yaml", b"lockfileVersion: 5.4\npackages: {}\n").error == "unknown_format_version"
    assert read_manifest("pnpm-lock.yaml", b"packages: [unclosed\n").error == "not_yaml"
    deep = "lockfileVersion: '9.0'\npackages:\n" + "".join("  " * (i + 1) + f"k{i}:\n" for i in range(40)) + "  " * 41 + "v: 1\n"
    assert read_manifest("pnpm-lock.yaml", deep.encode()).error == "too_deep"


# --- requirements*.txt ---------------------------------------------------------------------------------------------------------

REQUIREMENTS = """# a comment
sw-fixture-left==1.2.0
sw-fixture-extras[fast]===2.0.0 ; python_version >= "3.11"
sw-fixture-hashed==3.0.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
sw-fixture-prefix==1.2.*
sw-fixture-range>=1.0
sw-fixture-bare
-r requirements/base.txt
--requirement=../outside.txt
-c constraints.txt
--index-url https://example.com/simple
-e ./local
https://example.com/sw-fixture-url.tar.gz
sw-fixture-direct @ https://example.com/x.whl
./vendor/sw-fixture-path
not a requirement at all
sw-fixture-left==1.2.0  # the same pin again
"""


def test_requirements_reads_pins_counts_the_rest_and_names_the_includes():
    result = read_manifest("requirements.txt", REQUIREMENTS.encode())
    assert result.error is None
    assert deps(result) == [("sw-fixture-left", "1.2.0", 2), ("sw-fixture-extras", "2.0.0", 3), ("sw-fixture-hashed", "3.0.0", 4),
                            ("sw-fixture-prefix", None, 7), ("sw-fixture-range", None, 8), ("sw-fixture-bare", None, 9)]
    assert result.unpinned == 3 and result.not_registry == 5
    assert result.includes == ("requirements/base.txt", "../outside.txt")
    assert {d.origin for d in result.dependencies} == {"manifest"} and {d.ecosystem for d in result.dependencies} == {"PyPI"}


def test_a_pin_with_a_star_is_never_the_version_with_a_star():
    result = read_manifest("requirements.txt", b"sw-fixture-left==1.2.*\n")
    assert deps(result) == [("sw-fixture-left", None, 1)] and result.unpinned == 1


# --- pyproject.toml ---------------------------------------------------------------------------------------------------------------

PYPROJECT = """[project]
name = "sw-fixture-app"
dependencies = [
  "sw-fixture-left==1.2.0",
  "sw-fixture-range>=2",
]

[project.optional-dependencies]
fast = ["sw-fixture-extra===4.0.0"]

[dependency-groups]
dev = ["sw-fixture-dev==0.1.0", {include-group = "fast"}]

[tool.poetry.dependencies]
sw-fixture-poetry = "1.0.0"
"""


def test_pyproject_reads_pep_621_and_pep_735_and_not_poetry_tables():
    result = read_manifest("pyproject.toml", PYPROJECT.encode())
    assert result.error is None
    assert deps(result) == [("sw-fixture-left", "1.2.0", 4), ("sw-fixture-range", None, 5), ("sw-fixture-extra", "4.0.0", 9),
                            ("sw-fixture-dev", "0.1.0", 12)]
    assert result.unpinned == 1 and result.not_registry == 0
    assert read_manifest("pyproject.toml", b"[project\n").error == "not_toml"


# --- uv.lock, poetry.lock, Pipfile.lock ---------------------------------------------------------------------------------------

UV_LOCK = """version = 1
revision = 2
requires-python = ">=3.11"

[[package]]
name = "sw-fixture-app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "sw-fixture-left"
version = "1.2.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "sw-fixture-git"
version = "1.0.0"
source = { git = "https://example.com/x.git#abc" }

[[package]]
name = "sw-fixture-mirror"
version = "2.0.0"
source = { registry = "https://mirror.example.com/simple" }
"""
POETRY_LOCK = """[[package]]
name = "sw-fixture-left"
version = "1.2.0"
description = ""

[[package]]
name = "sw-fixture-local"
version = "0.0.1"

[package.source]
type = "directory"
url = "../local"

[[package]]
name = "sw-fixture-mirror"
version = "2.0.0"

[package.source]
type = "legacy"
url = "https://mirror.example.com/simple"
reference = "mirror"

[metadata]
lock-version = "2.1"
"""
PIPFILE_LOCK = """{
    "_meta": {"hash": {"sha256": "x"}},
    "default": {
        "sw-fixture-left": {"hashes": ["sha256:x"], "version": "==1.2.0"},
        "sw-fixture-git": {"git": "https://example.com/x.git", "ref": "abc"}
    },
    "develop": {
        "sw-fixture-dev": {"version": "==0.1.0"}
    }
}
"""


def test_uv_poetry_and_pipfile_locks():
    uv = read_manifest("uv.lock", UV_LOCK.encode())
    assert deps(uv) == [("sw-fixture-left", "1.2.0", 10), ("sw-fixture-mirror", "2.0.0", 20)] and uv.not_registry == 1
    poetry = read_manifest("poetry.lock", POETRY_LOCK.encode())
    assert deps(poetry) == [("sw-fixture-left", "1.2.0", 1), ("sw-fixture-mirror", "2.0.0", 14)] and poetry.not_registry == 1
    pipfile = read_manifest("Pipfile.lock", PIPFILE_LOCK.encode())
    assert deps(pipfile) == [("sw-fixture-left", "1.2.0", 4), ("sw-fixture-dev", "0.1.0", 8)] and pipfile.not_registry == 1
    assert {d.origin for d in (*uv.dependencies, *poetry.dependencies, *pipfile.dependencies)} == {"lockfile"}
    assert read_manifest("uv.lock", b"version = 2\n").error == "unknown_format_version"
    assert read_manifest("poetry.lock", b"[[package]\n").error == "not_toml"


def test_more_entries_than_the_cap_are_refused():
    many = "".join(f"sw-fixture-p{i}==1.0.0\n" for i in range(manifests.MAX_ENTRIES + 1))
    result = read_manifest("requirements.txt", many.encode())
    assert (result.error, result.dependencies) == ("too_many_entries", ())
