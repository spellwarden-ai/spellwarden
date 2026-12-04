"""Engine 1.31.1, the review of the unread-ecosystem notices (findings F1 to F6): each case is the review's reproduction, with
fictitious names and no network."""
from __future__ import annotations

import json
import os
import re

import pytest
from conftest import git, write_tree
from fake_osv import Downloads, goog_hash, osv_zip
from osv_records import LEFT

from spellwarden_cli import osv_db

WORDS = "are not looked up; the lookup reads npm and PyPI manifests only, so what this file names may have known vulnerabilities"


def scan(run_cli, root, *args):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03", *args])
    return code, (json.loads(out) if out.startswith("{") else None), err


@pytest.fixture
def database(tmp_path, monkeypatch):
    body = osv_zip(LEFT)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    return tmp_path / "db"


def unread(report):
    return [(n["path"], n["message"]) for n in report["notices"] if n["code"] == "osv_not_looked_up"]


# --- F1: a symbolic link named like an unread manifest is named, never followed -------------------------------------------------

def _linked_tree(root):
    write_tree(root.parent / "outside", {"go.mod": "module real\n"})
    write_tree(root, {"README.md": "x\n", "templates/gomod.tmpl": "module real\n", "common/Cargo.toml": "[package]\n"})
    os.symlink("../outside/go.mod", root / "go.mod")  # out of the scan root
    os.symlink("gomod.tmpl", root / "templates" / "go.sum")  # an in-root file with another name
    (root / "svc").mkdir()
    os.symlink("../common/Cargo.toml", root / "svc" / "Cargo.toml")  # an in-root file of the same name
    os.symlink("nowhere/Cargo.lock", root / "Cargo.lock")  # dangling: through a path no directory holds, also unsafe_path
    return root


LINKED = [("Cargo.lock", f"Rust crates {WORDS}"), ("common/Cargo.toml", f"Rust crates {WORDS}"), ("go.mod", f"Go modules {WORDS}"),
          ("svc/Cargo.toml", f"Rust crates {WORDS}"), ("templates/go.sum", f"Go modules {WORDS}")]


def test_f1_a_link_named_like_an_unread_manifest_is_named_in_the_walk(tmp_path, run_cli, database):
    root = _linked_tree(tmp_path / "repo")
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert unread(report) == LINKED
    alone = write_tree(tmp_path / "alone", {"README.md": "x\n"})
    os.symlink("../outside/go.mod", alone / "go.mod")
    code, report, _err = scan(run_cli, alone, "--osv-db", str(database))
    assert code == 0 and unread(report) == [("go.mod", f"Go modules {WORDS}")] and report["dependencies"]["complete"] is False


def test_f1_the_same_in_the_git_listing_and_with_staged(tmp_path, run_cli, database):
    root = _linked_tree(tmp_path / "repo")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "x")
    for args in ((), ("--staged",)):
        _code, report, _err = scan(run_cli, root, "--osv-db", str(database), *args)
        assert unread(report) == LINKED, args
        assert report["dependencies"]["complete"] is False, args


def test_f1_without_a_lookup_option_a_link_stays_symlink_skipped_only(tmp_path, run_cli):
    root = _linked_tree(tmp_path / "repo")
    _code, report, _err = scan(run_cli, root)
    assert unread(report) == [] and "dependencies" not in report
    assert ("symlink_skipped", "go.mod") in {(n["code"], n["path"]) for n in report["notices"]}


# --- F2: a copy directory hides a file only below a manifest of the same ecosystem ---------------------------------------------

def test_f2_copies_with_no_manifest_above_them_are_named(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {
        "vendor/github.com/x/y/go.mod": "module y\n", "vendor/acme/lib/composer.json": "{}", "vendor/acme/lib/composer.lock": "{}"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == [
        "vendor/acme/lib/composer.json", "vendor/acme/lib/composer.lock", "vendor/github.com/x/y/go.mod"]
    assert report["dependencies"]["complete"] is False


def test_f2_first_party_projects_in_directories_named_like_copies_are_named(tmp_path, run_cli, database):
    files = {"services/vendor/go.mod": "module v\n", "services/vendor/go.sum": "x\n", "apps/vendor/Gemfile": "gem 'x'\n",
             "crates/target/Cargo.toml": "[package]\n", "tools/deps/mix.exs": "x\n", "packages/vendor/composer.json": "{}"}
    root = write_tree(tmp_path / "repo", files)
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == sorted(files)


def test_f2_a_manifest_at_any_level_above_the_copy_directory_hides_the_copy(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {
        "app/pubspec.yaml": "x\n", "app/ios/.symlinks/plugins/p/pubspec.yaml": "x\n",  # two levels up
        "crates/Cargo.toml": "x\n", "crates/a/target/package/b/Cargo.toml": "x\n",
        "go.sum": "x\n", "svc/vendor/example.com/y/go.mod": "x\n",  # a lock of the ecosystem governs too
        "other/vendor/acme/composer.json": "{}"})  # a Go file above does not hide a PHP copy
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["app/pubspec.yaml", "crates/Cargo.toml", "go.sum",
                                                           "other/vendor/acme/composer.json"]


def test_f2_a_manifest_beside_or_below_the_copy_directory_does_not_hide_it():
    from spellwarden_cli import manifest_files

    found = manifest_files.collect({}, lambda _path: None, (), links=("vendor/go.mod", "vendor/y/go.mod", "a/b/go.mod",
                                                                       "a/vendor/z/go.mod"))
    assert [path for path, _words in found.other_ecosystems] == ["a/b/go.mod", "a/vendor/z/go.mod", "vendor/go.mod",
                                                                 "vendor/y/go.mod"]



def test_f2_the_copy_test_is_linear_in_path_depth():
    """Security hook on F2: 5,000 files 200 directories deep, every directory a copy directory and no manifest above, are
    decided in one walk of each path (the first form joined every prefix again for every copy segment)."""
    import time

    from spellwarden_cli import manifest_files

    paths = {f"d{index}/" + "vendor/" * 199 + "go.mod" for index in range(5000)}
    paths |= {f"e{index}/" + "x/" * 100 + "go.mod/" + "vendor/" * 99 + "go.mod" for index in range(5000)}  # held dirs on the way
    started = time.monotonic()
    found = manifest_files.collect(paths, lambda _path: None, ())
    elapsed = time.monotonic() - started
    assert len(found.other_ecosystems) == 10_000 and found.errors == ()
    assert elapsed < 5.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1")), elapsed  # the first form: 96 s


def test_f2_the_copy_test_stops_at_the_deadline():
    from spellwarden_scan.deadline import Deadline

    from spellwarden_cli import manifest_files

    files = {f"svc{index}/go.mod" for index in range(2500)} | {"package.json"}  # read after each 1,000 files of a pass
    found = manifest_files.collect(files, lambda _path: None, (), deadline=Deadline.after(0))
    assert [error.code for error in found.errors] == ["time_limit"] and found.other_ecosystems == ()
    assert found.lockless == ("package.json",)

# --- F3: names are compared without case ----------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "words"), [("GO.MOD", "Go modules"), ("Cargo.TOML", "Rust crates"), ("gemfile", "Ruby gems"),
                                             ("Gemfile.Lock", "Ruby gems"), ("Pom.xml", "Maven and Gradle packages"),
                                             ("directory.packages.props", "NuGet packages"), ("package.swift", "Swift packages"),
                                             ("Pubspec.yaml", "Dart and Flutter packages"), ("Environment.yml", "Conda packages"),
                                             ("x.GEMSPEC", "Ruby gems")])
def test_f3_a_name_in_another_case_is_named(name, words):
    from spellwarden_cli import manifest_files

    assert manifest_files.other_ecosystem(f"svc/{name}") == words


def test_f3_in_a_scan(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"Pom.xml": "<project/>", "Directory.packages.props": "<Project/>", "gemfile": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["Directory.packages.props", "Pom.xml", "gemfile"]
    assert report["dependencies"]["complete"] is False


# --- F4: the cap leaves room for every other notice in the connected upload ------------------------------------------------------

def test_f4_ten_notices_then_one_count_that_fits_the_upload(tmp_path, run_cli, database):
    from spellwarden_cli import connected, manifest_files

    from spellwarden_cli import dependencies

    assert manifest_files.MAX_ECOSYSTEM_NOTICES == 10 < connected.LIST_MAX and dependencies.MESSAGE_MAX == connected.MESSAGE_MAX
    names = ["go.mod", "Cargo.toml", "Gemfile", "composer.json", "pom.xml", "App.csproj", "Package.swift", "pubspec.yaml", "mix.exs",
             "deno.json", "environment.yml"]
    files = {f"a{index:02}/go.sum": "x\n" for index in range(10)}  # the ten shown
    files.update({f"z{index:02}/{name}": "x\n" for index, name in enumerate(names * 3)})  # the rest, of eleven ecosystems
    root = write_tree(tmp_path / "repo", files)
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    notices = unread(report)
    assert len(notices) == 11 and {path for path, _message in notices} - {""} == {f"a{index:02}/go.sum" for index in range(10)}
    (count,) = [message for path, message in notices if path == ""]
    assert len(count) <= connected.MESSAGE_MAX, count
    assert count.startswith("33 more files of ecosystems the lookup does not read (")
    assert count.endswith(") are not looked up; they may name packages with known vulnerabilities")
    assert "Go modules 3" in count and report["dependencies"]["complete"] is False
    listed = re.sub(r" of \d+ other ecosystems?", "", count[count.index("(") + 1:count.index(")")])
    assert " other ecosystem" in count  # eleven ecosystems do not fit: the last are counted together
    assert sum(int(word) for word in listed.replace(",", " ").split() if word.isdigit()) == 33  # every file is counted


def test_f4_the_count_notice_of_one_ecosystem_is_plain():
    from spellwarden_cli.dependencies import _other_ecosystems, _Collected

    collected, notices = _Collected(), []
    _other_ecosystems([(f"d{index:02}/go.mod", "Go modules") for index in range(11)], collected, notices)
    assert collected.unread_sources == 11 and len(notices) == 11
    assert notices[-1].message == ("1 more file of ecosystems the lookup does not read (Go modules 1) is not looked up; it may name "
                                   "packages with known vulnerabilities")


# --- F5: more file names, and only the listed names --------------------------------------------------------------------------

F5_NAMES = {"Podfile": "CocoaPods packages", "Podfile.lock": "CocoaPods packages", "Cartfile": "Carthage packages",
            "Cartfile.resolved": "Carthage packages", "paket.dependencies": "NuGet packages", "paket.lock": "NuGet packages",
            "Gopkg.toml": "Go dep packages", "Gopkg.lock": "Go dep packages", "settings.gradle": "Maven and Gradle packages",
            "settings.gradle.kts": "Maven and Gradle packages", "rebar.config": "Erlang Hex packages",
            "rebar.lock": "Erlang Hex packages", "pixi.toml": "Pixi packages", "pixi.lock": "Pixi packages"}


@pytest.mark.parametrize("name", sorted(F5_NAMES))
def test_f5_each_new_name_is_named(tmp_path, run_cli, database, name):
    root = write_tree(tmp_path / "repo", {f"svc/{name}": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert unread(report) == [(f"svc/{name}", f"{F5_NAMES[name]} {WORDS}")]
    assert report["dependencies"]["complete"] is False


def test_f5_a_manifest_of_a_sibling_tool_governs_the_copies_of_its_family(tmp_path, run_cli, database):
    """Erlang's rebar and Elixir's mix share Hex and `deps`; Gopkg and go.mod share Go's `vendor`."""
    root = write_tree(tmp_path / "repo", {"mix.exs": "x\n", "deps/jsx/rebar.config": "x\n",
                                          "Gopkg.toml": "x\n", "vendor/example.com/y/go.mod": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["Gopkg.toml", "mix.exs"]


def test_f5_any_other_name_gives_no_notice(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"Makefile": "x\n", "CMakeLists.txt": "x\n", "conanfile.txt": "x\n", "vcpkg.json": "{}",
                                          "stack.yaml": "x\n", "cpanfile": "x\n", "renv.lock": "{}", "Project.toml": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert unread(report) == [] and report["dependencies"]["complete"] is True


# --- F6: vendor for every ecosystem, Pods and Carthage for Swift ---------------------------------------------------------------

def test_f6_vendor_hides_every_ecosystem_s_copies_under_a_manifest_and_pods_and_carthage_swift_s(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {
        "deno.json": "{}", "vendor/deno.land/x/deno.json": "{}",
        "pom.xml": "x\n", "vendor/lib/pom.xml": "x\n",
        "App.csproj": "x\n", "vendor/Lib/Lib.csproj": "x\n",
        "pubspec.yaml": "x\n", "vendor/p/pubspec.yaml": "x\n",
        "mix.exs": "x\n", "vendor/e/rebar.config": "x\n",
        "environment.yml": "x\n", "vendor/env/environment.yml": "x\n",
        "ios/Podfile": "x\n", "ios/Pods/Alamofire/Package.swift": "x\n", "ios/Pods/X/Podfile": "x\n",
        "Cartfile": "x\n", "Carthage/Checkouts/Y/Package.swift": "x\n", "Carthage/Checkouts/Y/Cartfile": "x\n",
        "Package.swift": "x\n", "vendor/z/Package.swift": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["App.csproj", "Cartfile", "Package.swift", "deno.json",
                                                           "environment.yml", "ios/Podfile", "mix.exs", "pom.xml",
                                                           "pubspec.yaml"]


def test_f6_without_a_manifest_above_a_vendor_or_pods_copy_is_still_named(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"vendor/deno.land/x/deno.json": "{}", "ios/Pods/X/Podfile": "x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert [path for path, _message in unread(report)] == ["ios/Pods/X/Podfile", "vendor/deno.land/x/deno.json"]
