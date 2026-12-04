"""Engine 1.31.0, the review of area `osv` (P6-8): the engine's side of items M3, M4, M5, m1, m2 and m7. pip's own reading is
written here as fixed expected outputs (taken from pip 24.0's `req_file`), never run at test time; names are fictitious."""
from __future__ import annotations

import pytest

from spellwarden_scan.manifests import read_manifest


def deps(result):
    return [(d.name, d.version, d.line) for d in result.dependencies]


# --- M3: the requirements reader reads as pip does ------------------------------------------------------------------------------

@pytest.mark.parametrize("text, expected, includes, not_registry", [
    # pip never continues a comment line: the next line is a requirement (pip: [(2, 'sw-fixture-evilpy==0.0.1')])
    ("# pinned for the build \\\nsw-fixture-evilpy==0.0.1\n", [("sw-fixture-evilpy", "0.0.1", 2)], (), 0),
    ("   # indented \\\nsw-fixture-evilpy==0.0.1\n", [("sw-fixture-evilpy", "0.0.1", 2)], (), 0),
    # a continued line ending in a comment line: the comment is cut, the requirement kept
    ("sw-fixture-a==1.0 \\\n# a note\n", [("sw-fixture-a", "1.0", 1)], (), 0),
    # pip joins continued lines with nothing between them
    ("sw-fixture-a==0.0.\\\n1\n", [("sw-fixture-a", "0.0.1", 1)], (), 0),
    # -r wherever it stands on an option line, quoted, attached, or as an abbreviation of --requirement
    ("-i https://pypi.org/simple -r hidden/evil.txt\n", [], ("hidden/evil.txt",), 0),
    ('-r "hidden/my reqs.txt"\n', [], ("hidden/my reqs.txt",), 0),
    ("--requirem hidden/evil.txt\n--requirem=hidden/two.txt\n-rhidden/three.txt\n", [],
     ("hidden/evil.txt", "hidden/two.txt", "hidden/three.txt"), 0),
    ("-r a.txt -r b.txt\n", [], ("a.txt", "b.txt"), 0),
    # a word left over on an option line is not installed by pip
    ("-r a.txt sw-fixture-a==1.0\n", [], ("a.txt",), 0),
    ("-e ./local --no-index\n", [], (), 1),
    ("sw-fixture-a==1.0 --hash=sha256:aaaa --hash sha256:bbbb\n", [("sw-fixture-a", "1.0", 1)], (), 0),
    ("-c constraints.txt\n--pre\n--prefer-binary\n-C key=value\n", [], (), 0),
])
def test_m3_lines_are_read_as_pip_reads_them(text, expected, includes, not_registry):
    result = read_manifest("requirements.txt", text.encode())
    assert (deps(result), result.includes, result.not_registry, result.not_read) == (expected, includes, not_registry, ())


@pytest.mark.parametrize("line", [
    "--re hidden/evil.txt",  # ambiguous: --requirement and --require-hashes (pip: an error)
    "--sw-unknown-option hidden/evil.txt",  # pip does not know it
    "-r",  # no value
    '-r "unclosed',  # no closing quote
    "--pre=yes",  # a value given to a flag
    "-x hidden/evil.txt",
])
def test_m3_an_option_line_pip_would_refuse_is_not_read_never_nothing(line):
    result = read_manifest("requirements.txt", f"sw-fixture-a==1.0\n{line}\n".encode())
    assert deps(result) == [("sw-fixture-a", "1.0", 1)] and result.includes == ()
    assert result.not_read == ("line 2, an option line pip would refuse or the scanner cannot read as pip does",)


# --- M4: `versions[]` is matched by version equality ----------------------------------------------------------------------------

def _record(ecosystem, versions):
    from osv_records import record

    from spellwarden_scan.osv import parse_record

    return parse_record(record("MAL-2099-0009", "sw-fixture-evilpy", ecosystem=ecosystem, versions=versions))


@pytest.mark.parametrize("version, matched", [
    ("2.0.0", True), ("2.0", True), ("2.0.0.0", True), ("v2.0.0", True), ("02.0.0", True),  # PEP 440: pip reads each as 2.0.0
    ("1.0rc1", True), ("1.0.rc1", True), ("1.0RC1", True), ("1.0c1", True),
    ("2.0.1", False), ("2.0.0+local", False), ("2.0.0.post1", False), ("1.0", False),
])
def test_m4_pypi_versions_are_matched_by_pep_440_equality(version, matched):
    from spellwarden_scan.model import Dependency
    from spellwarden_scan.osv import affects

    record = _record("PyPI", ["2.0.0", "1.0rc1"])
    assert (affects(record, Dependency("PyPI", "sw-fixture-evilpy", version, "requirements.txt", 1, "manifest")) is not None
            ) is matched


@pytest.mark.parametrize("version, matched", [
    ("1.0.0", True), ("v1.0.0", True), ("=1.0.0", True), ("1.0.0+build.5", True),  # npm's semver reads each as 1.0.0
    ("01.0.0", False), ("1.0", False), ("1.0.0-0", False),  # npm refuses a leading zero; 1.0 is no SemVer version
    ("not-a-version", True),  # no key: matched by its exact string only (spec 5.5)
])
def test_m4_npm_versions_are_matched_by_semver_equality_and_npm_leniency_only(version, matched):
    from spellwarden_scan.model import Dependency
    from spellwarden_scan.osv import affects

    record = _record("npm", ["1.0.0", "not-a-version"]) if version != "not-a-version" else _record("npm", ["not-a-version"])
    assert (affects(record, Dependency("npm", "sw-fixture-evilpy", version, "package-lock.json", 1, "lockfile")) is not None
            ) is matched


def test_m4_npm_keys_refuse_a_leading_zero():
    from spellwarden_scan.versions import semver_key

    assert semver_key("01.0.0") is None and semver_key("1.0.0-01") is None and semver_key("1.0.0-0a") is not None
    assert semver_key("1.0.0") == semver_key("v1.0.0") == semver_key("=1.0.0") == semver_key("1.0.0+x")


# --- M5: the names a file holds, and the direct requirements of a package.json ------------------------------------------------

def test_m5_package_json_direct_requirements():
    import json

    document = {"dependencies": {"sw-fixture-a": "1.2.3", "sw-fixture-b": "^1.0.0", "sw-fixture-c": "=2.0.0",
                                 "sw-fixture-alias": "npm:sw-fixture-real@3.0.0"},
                "devDependencies": {"sw-fixture-d": "github:example/d", "sw-fixture-e": "workspace:*"},
                "optionalDependencies": {"sw-fixture-f": "latest"}, "peerDependencies": {"sw-fixture-g": "1.0.0"}}
    result = read_manifest("package.json", json.dumps(document, indent=2).encode(), as_format="package-json")
    assert [(d.name, d.version) for d in result.dependencies] == [
        ("sw-fixture-a", "1.2.3"), ("sw-fixture-b", None), ("sw-fixture-c", "2.0.0"), ("sw-fixture-real", "3.0.0"),
        ("sw-fixture-f", None)]
    assert result.not_registry == 2 and {"sw-fixture-alias", "sw-fixture-d", "sw-fixture-e"} <= set(result.names)


def test_m5_a_lock_names_its_workspace_members_and_sources_that_are_not_looked_up():
    import json

    lock = {"lockfileVersion": 3, "packages": {"": {}, "packages/app": {"name": "sw-fixture-app"},
                                              "node_modules/sw-fixture-app": {"link": True, "resolved": "packages/app"},
                                              "node_modules/sw-fixture-git": {"version": "1.0.0", "resolved": "git+ssh://x"}}}
    result = read_manifest("package-lock.json", json.dumps(lock).encode())
    assert result.dependencies == () and set(result.names) == {"sw-fixture-app", "sw-fixture-git"}
    pyproject = ('[project]\nname = "x"\n[tool.poetry.dependencies]\npython = "^3.11"\nsw-fixture-p = "1.0"\n'
                 '[tool.uv]\ndev-dependencies = ["sw-fixture-u>=1"]\n')
    assert set(read_manifest("pyproject.toml", pyproject.encode()).names) == {"sw-fixture-p", "sw-fixture-u"}


# --- m2: a lock entry's resolved tarball is looked up too ------------------------------------------------------------------------

def test_m2_a_resolved_tarball_that_names_another_package_is_looked_up_too():
    import json

    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-left": {
        "version": "9.9.9", "resolved": "https://registry.npmjs.org/sw-fixture-evil/-/sw-fixture-evil-1.0.0.tgz"},
        "node_modules/sw-fixture-same": {"version": "1.0.0",
                                         "resolved": "https://registry.npmjs.org/sw-fixture-same/-/sw-fixture-same-1.0.0.tgz"},
        "node_modules/@sw/scoped": {"version": "2.0.0",
                                    "resolved": "https://npm.example.com/api/npm/remote/@sw/other/-/other-2.0.1.tgz"},
        "node_modules/sw-fixture-odd": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/y-1.0.0.tgz"}}}
    result = read_manifest("package-lock.json", json.dumps(lock).encode())
    assert [(d.name, d.version) for d in result.dependencies] == [
        ("sw-fixture-left", "9.9.9"), ("sw-fixture-evil", "1.0.0"), ("sw-fixture-same", "1.0.0"), ("@sw/scoped", "2.0.0"),
        ("@sw/other", "2.0.1"), ("sw-fixture-odd", "1.0.0")]  # an address whose file name fits no package: as before
    yarn = ('sw-fixture-left@^1.0.0:\n  version "1.0.0"\n'
            '  resolved "https://registry.yarnpkg.com/sw-fixture-evil/-/sw-fixture-evil-1.0.0.tgz#abc"\n')
    assert [(d.name, d.version) for d in read_manifest("yarn.lock", yarn.encode()).dependencies] == [
        ("sw-fixture-left", "1.0.0"), ("sw-fixture-evil", "1.0.0")]


def test_m2_an_entry_outside_node_modules_with_a_registry_tarball_is_looked_up():
    import json

    lock = {"lockfileVersion": 3, "packages": {"": {}, "packages/app": {"name": "sw-fixture-app"},
                                              "vendor/sw-fixture-evil": {"version": "1.0.0", "resolved":
                                                  "https://registry.npmjs.org/sw-fixture-evil/-/sw-fixture-evil-1.0.0.tgz"}}}
    result = read_manifest("package-lock.json", json.dumps(lock).encode())
    assert [(d.name, d.version) for d in result.dependencies] == [("sw-fixture-evil", "1.0.0")]


def test_m2_an_escaped_scoped_address_is_read():
    import json

    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/@sw/left": {
        "version": "1.0.0", "resolved": "https://registry.npmjs.org/@sw%2fevil/-/evil-1.0.0.tgz?x=1#y"}}}
    result = read_manifest("package-lock.json", json.dumps(lock).encode())
    assert [(d.name, d.version) for d in result.dependencies] == [("@sw/left", "1.0.0"), ("@sw/evil", "1.0.0")]


# --- m7: a range the scanner cannot evaluate is counted, never dropped -----------------------------------------------------------

def test_m7_a_record_with_an_unparseable_event_is_unread():
    from osv_records import record, semver

    from spellwarden_scan.model import Dependency
    from spellwarden_scan.osv import parse_record
    from spellwarden_scan.rules import RuleSet
    from spellwarden_scan.scan import evaluate_dependencies

    bad = parse_record(record("GHSA-sw00-test-0009", "sw-fixture-left", ranges=[semver(("introduced", "0"), ("fixed", "1.2"))]))
    good = parse_record(record("GHSA-sw00-test-0008", "sw-fixture-left", ranges=[semver(("introduced", "1.0.0"),
                                                                                         ("fixed", "1.2.1"))]))
    dependency = Dependency("npm", "sw-fixture-left", "1.0.0", "package-lock.json", 3, "lockfile")
    result = evaluate_dependencies([dependency], {("npm", "sw-fixture-left"): [bad, good]}, RuleSet.baseline(), lookup="offline")
    assert result.unread == ("GHSA-sw00-test-0009",) and [f.advisory.id for f in result.findings] == ["GHSA-sw00-test-0008"]
    listed = parse_record(record("GHSA-sw00-test-0007", "sw-fixture-left", ranges=[semver(("introduced", "0"), ("fixed", "x"))],
                                 versions=["1.0.0"]))
    result = evaluate_dependencies([dependency], {("npm", "sw-fixture-left"): [listed]}, RuleSet.baseline(), lookup="offline")
    assert result.unread == () and len(result.findings) == 1  # it matched through versions[]: read


def test_m5_names_round_trip():
    from spellwarden_scan.model import ManifestRead

    read = ManifestRead((), 0, 1, None, names=("sw-fixture-a", "sw-fixture-b"))
    assert ManifestRead.from_dict(read.to_dict()) == read


def test_m7_unread_round_trips():
    from spellwarden_scan.model import DependencyScanResult

    result = DependencyScanResult((), 0, "2026.12.5", "1.31.0", unread=("GHSA-sw00-test-0009",))
    assert DependencyScanResult.from_dict(result.to_dict()) == result
