"""Engine 1.31.1: with `--osv` or `--osv-db`, the manifests and lock files of the ecosystems the lookup does not read (Go, Rust,
Ruby, PHP, Maven and Gradle, NuGet, Swift, Dart, Elixir, Deno, Conda) are customer content the scanner leaves unread, so each is
one notice `osv_not_looked_up` naming its ecosystem and an unread source: the lookup is incomplete and no output says "no known
vulnerabilities" while one exists (the landing review of 1.31.0: a repository whose only manifest is `go.mod` read "0 of 0
packages ...; no known vulnerabilities" and `complete: true`). A vendored copy, which the root manifest governs, is no new
manifest; the notices are capped like the other families; the exit code is unchanged; without a lookup option nothing runs."""
from __future__ import annotations

import json

import pytest
from conftest import write_tree
from fake_osv import Downloads, OsvServer, goog_hash, osv_zip
from osv_records import LEFT

from spellwarden_cli import manifest_files, osv_api, osv_db

LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "sw-fixture-app"},
                                                      "node_modules/sw-fixture-right": {"version": "1.0.0"}}}, indent=2) + "\n"
WORDS = "are not looked up; the lookup reads npm and PyPI manifests only, so what this file names may have known vulnerabilities"
# Every file name of the brief, with the ecosystem words its notice names
NAMES = {
    "go.mod": "Go modules", "go.sum": "Go modules", "go.work": "Go modules",
    "Cargo.toml": "Rust crates", "Cargo.lock": "Rust crates",
    "Gemfile": "Ruby gems", "Gemfile.lock": "Ruby gems", "app.gemspec": "Ruby gems",
    "composer.json": "PHP Composer packages", "composer.lock": "PHP Composer packages",
    "pom.xml": "Maven and Gradle packages", "build.gradle": "Maven and Gradle packages",
    "build.gradle.kts": "Maven and Gradle packages", "gradle.lockfile": "Maven and Gradle packages",
    "App.csproj": "NuGet packages", "packages.config": "NuGet packages", "packages.lock.json": "NuGet packages",
    "Directory.Packages.props": "NuGet packages",
    "Package.swift": "Swift packages", "Package.resolved": "Swift packages",
    "pubspec.yaml": "Dart and Flutter packages", "pubspec.lock": "Dart and Flutter packages",
    "mix.exs": "Elixir Hex packages", "mix.lock": "Elixir Hex packages",
    "deno.json": "Deno packages", "deno.lock": "Deno packages",
    "environment.yml": "Conda packages",
}


def scan(run_cli, root, *args, output="json"):
    code, out, err = run_cli(["scan", str(root), "--format", output, "--no-telemetry", "--as-of", "2026-12-03", *args])
    return code, (json.loads(out) if output == "json" and out.startswith("{") else out), err


@pytest.fixture
def database(tmp_path, monkeypatch):
    body = osv_zip(LEFT)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    return tmp_path / "db"


def unread(report):
    return [(n["path"], n["message"]) for n in report["notices"] if n["code"] == "osv_not_looked_up"]


def test_a_repository_whose_only_manifest_is_go_mod_is_never_no_known_vulnerabilities(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"go.mod": "module example.com/x\n\ngo 1.22\n\nrequire example.com/y v1.0.0\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 0 and unread(report) == [("go.mod", f"Go modules {WORDS}")]
    assert report["dependencies"] == {"lookup": "offline", "database": {"npm": "2026-12-01T10:00:00Z"}, "files": 0, "packages": 0,
                                      "checked": 0, "not_checked": 0, "complete": False}
    for output in ("text", "markdown", "html"):
        _code, shown, _err = scan(run_cli, root, "--osv-db", str(database), output=output)
        assert "no known vulnerabilities" not in shown and "the lookup is incomplete" in shown, output


def test_online_the_same_notice_and_an_incomplete_lookup(tmp_path, run_cli, monkeypatch):
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: OsvServer(LEFT))
    root = write_tree(tmp_path / "repo", {"Cargo.toml": '[package]\nname = "x"\n', "Cargo.lock": "version = 3\n"})
    code, report, _err = scan(run_cli, root, "--osv")
    assert code == 0 and unread(report) == [("Cargo.lock", f"Rust crates {WORDS}"), ("Cargo.toml", f"Rust crates {WORDS}")]
    assert report["dependencies"]["complete"] is False and report["dependencies"]["packages"] == 0


def test_a_repository_with_no_declared_dependency_is_still_honestly_0_of_0(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"README.md": "# x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert unread(report) == [] and report["dependencies"]["complete"] is True
    _code, shown, _err = scan(run_cli, root, "--osv-db", str(database), output="text")
    assert "0 of 0 packages in 0 files looked up in the offline OSV database (npm downloaded 2026-12-01); no known vulnerabilities." in shown


@pytest.mark.parametrize("name", sorted(NAMES))
def test_each_file_of_an_unread_ecosystem_gives_one_notice_naming_it(tmp_path, run_cli, database, name):
    root = write_tree(tmp_path / "repo", {f"svc/{name}": "x\n", "package-lock.json": LOCK})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert unread(report) == [(f"svc/{name}", f"{NAMES[name]} {WORDS}")]
    assert report["dependencies"]["complete"] is False and report["dependencies"]["checked"] == 1


def test_without_a_lookup_option_nothing_is_said(tmp_path, run_cli):
    root = write_tree(tmp_path / "repo", {"go.mod": "module x\n", "Gemfile": "gem 'x'\n"})
    _code, report, _err = scan(run_cli, root)
    assert "dependencies" not in report and unread(report) == []


def test_a_vendored_copy_is_no_new_manifest_and_the_root_manifest_is_named(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {
        "go.mod": "module x\n", "vendor/example.com/y/go.mod": "module y\n",
        "composer.json": "{}", "vendor/acme/lib/composer.json": "{}",
        "Gemfile": "gem 'x'\n", "vendor/bundle/ruby/3.3.0/gems/x-1.0/x.gemspec": "x\n", ".bundle/x/Gemfile": "x\n",
        "Cargo.toml": "x\n", "vendor/serde/Cargo.toml": "x\n", "target/package/x-1.0/Cargo.toml": "x\n",
        "mix.exs": "x\n", "deps/jason/mix.exs": "x\n", "_build/dev/lib/x/mix.exs": "x\n",
        "pubspec.yaml": "x\n", ".dart_tool/x/pubspec.yaml": "x\n", "ios/.symlinks/plugins/p/pubspec.yaml": "x\n",
        "Package.swift": "x\n", ".build/checkouts/y/Package.swift": "x\n",
        "pom.xml": "x\n", "target/classes/META-INF/maven/g/a/pom.xml": "x\n", ".gradle/x/build.gradle": "x\n",
        "node_modules/x/deno.json": "{}", ".venv/x/environment.yml": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["Cargo.toml", "Gemfile", "Package.swift", "composer.json", "go.mod",
                                                           "mix.exs", "pom.xml", "pubspec.yaml"]


def test_a_deps_or_target_directory_hides_only_its_own_ecosystem(tmp_path, run_cli, database):
    """`deps/` is Elixir's and `target/` Cargo's and Maven's: a Go module in a directory of either name is still named."""
    root = write_tree(tmp_path / "repo", {"deps/tool/go.mod": "module t\n", "target/svc/go.mod": "module s\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["deps/tool/go.mod", "target/svc/go.mod"]


def test_the_notices_are_capped_and_the_rest_counted(tmp_path, run_cli, database):
    cap = manifest_files.MAX_ECOSYSTEM_NOTICES
    files = {f"svc{index:02}/go.mod": "module x\n" for index in range(cap + 7)}
    files.update({f"svc{index:02}/Cargo.toml": "x\n" for index in range(cap + 7, cap + 10)})
    root = write_tree(tmp_path / "repo", files)
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    notices = unread(report)
    assert len(notices) == cap + 1
    assert [notice for notice in notices if notice[0] == ""] == [("", "10 more files of ecosystems the lookup does not read (Go modules 7, Rust crates 3) are not looked "
                               "up; they may name packages with known vulnerabilities")]  # the report sorts the scan's notices first
    assert {path for path, _message in notices} - {""} == {f"svc{index:02}/go.mod" for index in range(cap)}
    assert report["dependencies"]["complete"] is False


def test_collect_names_them_and_an_oversize_one_too():
    contents = {"go.mod": b"module x\n", "a/App.CSPROJ": b"<Project/>", "vendor/y/go.mod": b"module y\n", "README.md": b"x"}
    found = manifest_files.collect(contents, contents.get, ("big/Gemfile.lock",))
    assert found.other_ecosystems == (("a/App.CSPROJ", "NuGet packages"), ("big/Gemfile.lock", "Ruby gems"),
                                      ("go.mod", "Go modules"))
    assert found.files == () and found.unread == 0
