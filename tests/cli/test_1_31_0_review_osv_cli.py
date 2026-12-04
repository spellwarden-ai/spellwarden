"""Engine 1.31.0, the review of area `osv` (P6-8), items M1 to M7 and m1 to m7: each case is the review's reproduction, with
fictitious names and records (`tests/osv_records.py`) and no network (`fake_osv`)."""
from __future__ import annotations

import json
import time

import pytest
from conftest import write_tree
from fake_osv import Downloads, OsvServer, goog_hash, osv_zip
from osv_records import record, semver

from spellwarden_cli import manifest_files, osv_api, osv_db

EVIL_NPM = record("MAL-2099-0010", "sw-fixture-evil", ranges=[semver(("introduced", "0"))], summary="Malicious code")
EVIL_PY = record("MAL-2099-0009", "sw-fixture-evilpy", ecosystem="PyPI", versions=["0.0.1"], summary="Malicious code")
EMPTY_LOCK = json.dumps({"lockfileVersion": 3, "packages": {}}).encode()


def scan(run_cli, root, *args):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", "2026-12-03", *args])
    return code, (json.loads(out) if out.startswith("{") else None), err


@pytest.fixture
def database(tmp_path, monkeypatch):
    """An offline database of the malicious fixtures of both ecosystems, downloaded 2026-12-01."""
    bodies = {}
    for ecosystem, records in (("npm", (EVIL_NPM,)), ("PyPI", (EVIL_PY,))):
        body = osv_zip(*records)
        bodies[ecosystem] = (200, [("X-Goog-Hash", goog_hash(body))], body)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads(bodies))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm", "PyPI"])
    return tmp_path / "db"


def dep_rules(report):
    return sorted((f["rule_id"], f["location"]["path"]) for f in report["findings"] if f["rule_id"].startswith("SW-DEP"))


# --- M1: a workspace pattern is matched in linear time, compiled once, capped, under the deadline ------------------------------

def test_m1_a_pattern_with_many_stars_is_matched_in_linear_time():
    pattern = "*a" * 12 + "b"  # 1.31.0 before the fix: about 15 s at six stars, never ending at twelve
    files = {"package.json": json.dumps({"workspaces": [pattern]}).encode(), "package-lock.json": EMPTY_LOCK,
             "a" * 120 + "/package.json": b"{}", "a" * 119 + "b/package.json": b"{}"}
    started = time.monotonic()
    result = manifest_files.collect(set(files), files.get, set())
    assert time.monotonic() - started < 1.0
    assert result.lockless == ("a" * 120 + "/package.json",)  # the other one is a member: covered by the root lock


def test_m1_the_matcher_follows_the_workspace_grammar():
    match = manifest_files.workspace_matcher
    assert match(["packages/*"])("packages/app") and not match(["packages/*"])("packages/app/sub")
    assert match(["packages/**"])("packages/app/sub") and match(["**/app"])("app") and match(["**/app"])("x/y/app")
    assert match(["./packages/*/"])("packages/app") and match(["p?ck*/a*p"])("packages/app")
    assert not match(["packages/*", "!packages/app"])("packages/app") and match(["packages/*", "!packages/app"])("packages/b")
    assert match(["a*b*c"])("abbbc") and not match(["a*b*c"])("abbb") and match(["*"])("anything")
    assert not match(["[ab]"])("a") and match(["[ab]"])("[ab]")  # no bracket classes: as written


def test_m1_patterns_are_compiled_once_per_workspace_file(monkeypatch):
    compiled = []
    real = manifest_files.workspace_matcher
    monkeypatch.setattr(manifest_files, "workspace_matcher", lambda globs: compiled.append(1) or real(globs))
    files = {"package.json": json.dumps({"workspaces": [f"packages/p{i}" for i in range(500)]}).encode(),
             "package-lock.json": EMPTY_LOCK, **{f"apps/a{i}/package.json": b"{}" for i in range(200)}}
    started = time.monotonic()
    result = manifest_files.collect(set(files), files.get, set())
    assert time.monotonic() - started < 2.0 and len(compiled) == 1 and len(result.lockless) == 200


def test_m1_a_workspace_file_past_the_pattern_cap_covers_nothing(monkeypatch):
    monkeypatch.setattr(manifest_files, "MAX_WORKSPACE_PATTERNS", 3)
    files = {"package.json": json.dumps({"workspaces": ["packages/*", "a", "b", "c"]}).encode(),
             "package-lock.json": EMPTY_LOCK, "packages/app/package.json": b"{}"}
    assert manifest_files.collect(set(files), files.get, set()).lockless == ("packages/app/package.json",)
    files["package.json"] = json.dumps({"workspaces": ["packages/*", "a", "b"]}).encode()
    assert manifest_files.collect(set(files), files.get, set()).lockless == ()


def test_m1_collect_stops_at_the_deadline():
    from spellwarden_scan.deadline import Deadline

    files = {"package.json": json.dumps({"workspaces": ["packages/*"]}).encode(), "package-lock.json": EMPTY_LOCK,
             "packages/app/package.json": b"{}", "requirements.txt": b"x==1\n"}
    result = manifest_files.collect(set(files), files.get, set(), deadline=Deadline.after(0))
    assert [e.code for e in result.errors] == ["time_limit"] and result.files == () and result.unread >= 2


def test_m1_the_cli_scan_with_a_hostile_pattern_ends_promptly(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"package.json": json.dumps({"workspaces": ["*a" * 12 + "b"]}),
                                          "package-lock.json": EMPTY_LOCK, "a" * 120 + "/package.json": "{}"})
    started = time.monotonic()
    code, report, _err = scan(run_cli, root, "--osv-db", str(database), "--time-limit", "5")
    assert time.monotonic() - started < 10 and report["dependencies"]["complete"] is False and code == 0


# --- M2: after an unknown option, every word some reading reaches is ambiguous ------------------------------------------------

def _entry(command, *args):
    from spellwarden_scan.model import McpServerEntry

    return McpServerEntry("s", 3, "stdio", None, command, tuple(args), {}, {}, "0" * 64)


@pytest.mark.parametrize("command, args, expected", [
    ("npx", ("--no-install", "--loglevel", "s3cr3tTokenValue", "real-pkg@1.0.0"),
     [("s3cr3tTokenValue", None, True), ("real-pkg", "1.0.0", True)]),
    ("uvx", ("--no-build", "--allow-insecure-host", "build01.corp.internal", "real-pkg==1.0.0"),
     [("build01.corp.internal", None, True), ("real-pkg", "1.0.0", True)]),
    ("npx", ("--a", "--b", "--c", "x1", "x2", "real-pkg@1.0.0"),  # x2 is reached as a word under every reading: the last
     [("x1", None, True), ("x2", None, True)]),  # word is then its argument, never the package
    ("npx", ("-y", "real-pkg@1.0.0", "--loglevel", "silent"), [("real-pkg", "1.0.0", False)]),  # no unknown option before it
    ("npx", ("--loglevel", "--package", "real-pkg@1.0.0", "bin"), [("real-pkg", "1.0.0", False)]),  # an option value either way
])
def test_m2_every_reading_of_the_unknown_options(command, args, expected):
    from spellwarden_scan.rules.config import launched_packages

    assert [(p.name, p.version, p.ambiguous) for p in launched_packages(_entry(command, *args))] == expected


def test_m2_a_long_line_of_unknown_options_is_read_in_linear_time():
    from spellwarden_scan.rules.config import launched_packages

    started = time.monotonic()
    found = launched_packages(_entry("npx", *[f"--opt{i}" for i in range(20_000)], "real-pkg@1.0.0"))
    assert time.monotonic() - started < 2.0 and ("real-pkg", True) in [(p.name, p.ambiguous) for p in found]


MCP_TWO_OPTIONS = {"mcpServers": {"s": {"command": "npx",
                                        "args": ["--no-install", "--loglevel", "s3cr3tTokenValue", "sw-fixture-evil"]}}}


def test_m2_offline_the_hidden_malicious_package_is_found(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(MCP_TWO_OPTIONS, indent=2)})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", ".mcp.json")]


def test_m2_online_no_word_after_the_unknown_options_is_sent(tmp_path, run_cli, monkeypatch):
    server = OsvServer(EVIL_NPM)
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: server)
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(MCP_TWO_OPTIONS, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv")
    sent = json.dumps(server.requests)
    assert "s3cr3tTokenValue" not in sent and "sw-fixture-evil" not in sent
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "2 words that may be an option's value were not sent to OSV.dev"]
    assert report["dependencies"]["complete"] is False and report["dependencies"]["not_checked"] == 2


# --- M1 (security follow-up): the work on one package.json is bounded and under the deadline ----------------------------------

def test_m1_long_patterns_with_many_question_marks_stay_fast():
    # 1,000 patterns, the wildcard and character caps nearly reached, against 100 long member directories
    patterns = ["packages/" + "*" + "?a" * 1 + "b" * 40 + "*c?" + "*" for _ in range(500)]
    patterns += ["packages/" + "x*" * 30 + "y" for _ in range(500)]
    assert sum(p.count("?") for p in patterns) <= manifest_files.MAX_PATTERN_WILDCARDS
    assert sum(map(len, patterns)) <= manifest_files.MAX_PATTERN_CHARACTERS
    files = {"package.json": json.dumps({"workspaces": patterns}).encode(), "package-lock.json": EMPTY_LOCK,
             **{f"packages/{'ab' * 120}{i}/package.json": b"{}" for i in range(100)}}
    started = time.monotonic()
    result = manifest_files.collect(set(files), files.get, set())
    assert time.monotonic() - started < 5.0 and len(result.lockless) == 100


def test_m1_question_mark_pieces_match_as_written():
    match = manifest_files.workspace_matcher
    assert match(["a*?b?*c"])("axxbyc") and match(["a*?b?*c"])("azbzc") and not match(["a*?b?*c"])("abc")
    assert match(["*??*"])("xy") and not match(["*???*"])("xy") and match(["?*?"])("ab")


@pytest.mark.parametrize("patterns", [
    ["packages/*", "?" * 1025],  # one pattern over the length cap
    ["packages/*", *(["?" * 600] * 2)],  # more `?` than the wildcard cap in all
    ["packages/*", *(["x" * 1000] * 66)],  # more characters than the cap in all
])
def test_m1_a_workspace_file_past_a_pattern_cap_covers_nothing(patterns):
    files = {"package.json": json.dumps({"workspaces": patterns}).encode(), "package-lock.json": EMPTY_LOCK,
             "packages/app/package.json": b"{}"}
    assert manifest_files.collect(set(files), files.get, set()).lockless == ("packages/app/package.json",)


def test_m1_the_deadline_is_read_inside_one_package_json():
    from spellwarden_scan.deadline import Deadline

    ticks = iter(range(10_000))
    deadline = Deadline(5, clock=lambda: next(ticks))  # expires on the sixth reading, inside the first package.json's patterns
    files = {"package.json": json.dumps({"workspaces": [f"other/p{i}" for i in range(100)]}).encode(),
             "package-lock.json": EMPTY_LOCK, "packages/app/package.json": b"{}"}
    result = manifest_files.collect(set(files), files.get, set(), deadline=deadline)
    assert [e.code for e in result.errors] == ["time_limit"] and result.lockless == ("packages/app/package.json",)
    assert next(ticks) < 20  # stopped after a few patterns, not after all 100


# --- M3: what pip installs from a requirements file is looked up ---------------------------------------------------------------

@pytest.mark.parametrize("files", [
    {"requirements.txt": "# pinned for the build \\\nsw-fixture-evilpy==0.0.1\n"},
    {"requirements.txt": "-i https://pypi.org/simple -r hidden/evil.txt\n", "hidden/evil.txt": "sw-fixture-evilpy==0.0.1\n"},
    {"requirements.txt": '-r "hidden/my reqs.txt"\n', "hidden/my reqs.txt": "sw-fixture-evilpy==0.0.1\n"},
    {"requirements.txt": "--requirem=hidden/evil.txt\n", "hidden/evil.txt": "sw-fixture-evilpy==0.0.1\n"},
])
def test_m3_the_hidden_pin_is_found(tmp_path, run_cli, database, files):
    code, report, _err = scan(run_cli, write_tree(tmp_path / "repo", files), "--osv-db", str(database))
    assert code == 1 and [rule for rule, _path in dep_rules(report)] == ["SW-DEP-002"]


def test_m3_an_option_line_pip_would_refuse_leaves_the_lookup_incomplete(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"requirements.txt": "--re hidden/evil.txt\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert report["dependencies"]["complete"] is False
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "line 1, an option line pip would refuse or the scanner cannot read as pip does: not read, so what it names is not "
        "looked up"]


# --- M4: an equal spelling of a listed version is matched -------------------------------------------------------------------------

def test_m4_a_pep_440_equal_pin_of_a_listed_version_is_found(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"requirements.txt": "sw-fixture-evilpy==0.0.1.0\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "requirements.txt")]


# --- M5: a lock beside a manifest never hides what the lock lacks ----------------------------------------------------------------

PYPROJECT_EVIL = '[project]\nname = "x"\nversion = "1"\ndependencies = ["sw-fixture-evilpy==0.0.1"]\n'
UV_LOCK_EVIL = ('version = 1\n\n[[package]]\nname = "sw-fixture-evilpy"\nversion = "0.0.1"\n'
                'source = { registry = "https://pypi.org/simple" }\n')


@pytest.mark.parametrize("lock", [{"uv.lock": "version = 1\n"}, {"poetry.lock": ""}])
def test_m5_an_empty_python_lock_never_hides_the_pyproject(tmp_path, run_cli, database, lock):
    root = write_tree(tmp_path / "repo", {"pyproject.toml": PYPROJECT_EVIL, **lock})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "pyproject.toml")]
    (lock_name,) = lock
    assert (f"1 package it names is not in {lock_name}: looked up as this file names it"
            in [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"])


def test_m5_a_name_the_lock_holds_is_judged_at_the_lock_only(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"pyproject.toml": PYPROJECT_EVIL, "uv.lock": UV_LOCK_EVIL})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "uv.lock")]
    assert not [n for n in report["notices"] if n["code"] == "osv_not_looked_up"] and report["dependencies"]["complete"]


@pytest.mark.parametrize("lock", [{"package-lock.json": EMPTY_LOCK.decode()}, {"yarn.lock": ""},
                                  {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                                      "": {}, "node_modules/sw-fixture-other": {"version": "1.0.0"}}})}])
def test_m5_an_npm_lock_that_lacks_a_name_never_hides_package_json(tmp_path, run_cli, database, lock):
    package = {"name": "x", "dependencies": {"sw-fixture-evil": "1.0.0"}, "devDependencies": {"sw-fixture-dev": "^2.0.0"},
               "optionalDependencies": {"sw-fixture-local": "file:../local"}}
    root = write_tree(tmp_path / "repo", {"package.json": json.dumps(package, indent=2), **lock})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "package.json")]
    (lock_name,) = lock
    messages = [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"]
    assert (f"3 packages it names are not in {lock_name}: looked up as this file names them; 1 of them names no registry "
            "version, so it is not looked up") in messages
    assert report["dependencies"]["complete"] is False


def test_m5_a_workspace_member_is_compared_with_the_root_lock(tmp_path, run_cli, database):
    lock = {"lockfileVersion": 3, "packages": {"": {}, "packages/app": {"name": "app"},
                                              "node_modules/app": {"link": True, "resolved": "packages/app"},
                                              "node_modules/sw-fixture-evil": {"version": "1.0.0"}}}
    root = write_tree(tmp_path / "repo", {
        "package.json": json.dumps({"workspaces": ["packages/*"], "dependencies": {"app": "*"}}),
        "package-lock.json": json.dumps(lock, indent=2),
        "packages/app/package.json": json.dumps({"name": "app", "dependencies": {"sw-fixture-evil": "^1.0.0"}})})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "package-lock.json")]
    assert not [n for n in report["notices"] if n["code"] == "osv_not_looked_up"] and report["dependencies"]["complete"]


# --- M6: an unpinned package is looked up, never counted as checked ------------------------------------------------------------

def test_m6_an_unpinned_requirement_with_a_record_never_reads_as_no_known_vulnerabilities(tmp_path, run_cli, monkeypatch):
    from osv_records import ecosystem

    web = record("PYSEC-2099-0001", "sw-fixture-web", ecosystem="PyPI", ranges=[ecosystem(("introduced", "0"), ("fixed", "9.0"))],
                 summary="flaw", database_severity="HIGH")
    body = osv_zip(web)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"PyPI": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["PyPI"])
    root = write_tree(tmp_path / "repo", {"requirements.txt": "sw-fixture-web>=1.0\nsw-fixture-pinned==1.0\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(tmp_path / "db"))
    assert code == 0 and report["dependencies"] == {"lookup": "offline", "database": {"PyPI": "2026-12-01T10:00:00Z"},
                                                    "files": 1, "packages": 2, "checked": 1, "not_checked": 1,
                                                    "complete": False}
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "1 package without an exact version (requirements.txt): looked up only for records that affect every version, so it "
        "is not counted as checked"]
    _code, text, _err = run_cli(["scan", str(root), "--no-telemetry", "--as-of", "2026-12-03", "--osv-db", str(tmp_path / "db")])
    assert "no known vulnerabilities" not in text and "1 not looked up, see the notices" in text


def test_m6_an_unpinned_launch_gets_the_notice_and_is_still_judged(tmp_path, run_cli, database):
    mcp = {"mcpServers": {"s": {"command": "npx", "args": ["-y", "sw-fixture-evil"]},
                          "t": {"command": "npx", "args": ["-y", "sw-fixture-other"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp, indent=2)})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", ".mcp.json")]  # an every-version record still matches
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_not_looked_up"] == [
        "2 packages without an exact version (.mcp.json#s, .mcp.json#t): looked up only for records that affect every version, "
        "so they are not counted as checked"]
    assert report["dependencies"]["checked"] == 0 and report["dependencies"]["complete"] is False


# --- M7: a manifest that is a symbolic link is followed with a lookup option ---------------------------------------------------

def test_m7_a_linked_requirements_file_is_followed(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"deps/list": "sw-fixture-evilpy==0.0.1\n"})
    (root / "requirements.txt").symlink_to("deps/list")
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "requirements.txt")]
    assert not [n for n in report["notices"] if n["code"] == "symlink_skipped"]
    code, report, _err = scan(run_cli, root)  # without an option the link stays the notice it was
    assert [n["path"] for n in report["notices"] if n["code"] == "symlink_skipped"] == ["requirements.txt"]


def test_m7_a_linked_manifest_that_cannot_be_followed_is_unread(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {"README.md": "x\n"})
    (root / "requirements.txt").symlink_to("../outside.txt")
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 2 and [(e["code"], e["path"]) for e in report["errors"]] == [("unsafe_path", "requirements.txt")]
    assert report["dependencies"]["complete"] is False


# --- m1: what is declared and not read is said, and the lookup is incomplete -------------------------------------------------

def notices_of(report):
    return sorted((n["path"], n["message"]) for n in report["notices"] if n["code"] == "osv_not_looked_up")


def test_m1_pyproject_declarations_not_read_get_a_notice_each(tmp_path, run_cli, database):
    pyproject = ('[build-system]\nrequires = ["sw-fixture-evilpy==0.0.1"]\n[project]\nname = "x"\ndynamic = ["dependencies"]\n'
                 '[tool.uv]\ndev-dependencies = ["sw-fixture-evilpy==0.0.1"]\n')
    root = write_tree(tmp_path / "repo", {"pyproject.toml": pyproject})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert notices_of(report) == [
        ("pyproject.toml", "[project].dynamic (dependencies computed when the package is built): not read, so what it names "
                           "is not looked up"),
        ("pyproject.toml", "[tool.uv].dev-dependencies: not read, so what it names is not looked up")]
    assert report["dependencies"]["complete"] is False
    assert ("SW-DEP-002", "pyproject.toml") in dep_rules(report)  # [build-system].requires is read (PEP 508, like [project])


def test_build_system_requires_are_read_as_requirements(tmp_path, run_cli, database):
    """Orchestrator, after review osv m1: `[build-system].requires` holds PEP 508 strings that `pip install .` installs; they
    are read like `[project].dependencies`, so a pinned build requirement is looked up and an unpinned one is not checked."""
    pyproject = '[build-system]\nrequires = ["sw-fixture-evilpy==0.0.1"]\n[project]\nname = "x"\ndependencies = []\n'
    root = write_tree(tmp_path / "repo", {"pyproject.toml": pyproject})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "pyproject.toml")] and notices_of(report) == []
    assert report["dependencies"]["complete"] is True


def test_m1_a_uv_lock_holds_the_development_list(tmp_path, run_cli, database):
    pyproject = '[project]\nname = "x"\n[tool.uv]\ndev-dependencies = ["sw-fixture-evilpy==0.0.1"]\n'
    root = write_tree(tmp_path / "repo", {"pyproject.toml": pyproject, "uv.lock": UV_LOCK_EVIL})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "uv.lock")] and notices_of(report) == []


def test_m1_pipfile_setup_py_and_setup_cfg_get_a_notice_each(tmp_path, run_cli, database):
    root = write_tree(tmp_path / "repo", {
        "Pipfile": '[packages]\nsw-fixture-evilpy = "==0.0.1"\n', "setup.py": "from setuptools import setup\nsetup()\n",
        "setup.cfg": "[options]\nInstall_Requires =\n    sw-fixture-evilpy==0.0.1\n", "locked/Pipfile": "",
        "locked/Pipfile.lock": json.dumps({"default": {}, "develop": {}}), "plain/setup.cfg": "[metadata]\nname = x\n"})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert notices_of(report) == [
        ("Pipfile", "a Pipfile without a Pipfile.lock beside it: the versions pipenv installs are not known; not looked up"),
        ("setup.cfg", "setup.cfg declares install_requires, which the scanner does not read; not looked up"),
        ("setup.py", "setup.py is a program the scanner neither runs nor reads: what it installs is not looked up")]
    assert report["dependencies"]["complete"] is False


# --- m2: lockfile injection through `resolved` ---------------------------------------------------------------------------------

def test_m2_a_lock_entry_whose_tarball_is_another_package_is_found(tmp_path, run_cli, database):
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-left": {
        "version": "9.9.9", "resolved": "https://registry.npmjs.org/sw-fixture-evil/-/sw-fixture-evil-1.0.0.tgz"}}}
    root = write_tree(tmp_path / "repo", {"package-lock.json": json.dumps(lock, indent=2)})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 1 and dep_rules(report) == [("SW-DEP-002", "package-lock.json")]
    assert report["dependencies"]["packages"] == 2 and report["dependencies"]["complete"]


# --- m3: an archive with no usable record is refused, and what did not parse is said -----------------------------------------

@pytest.mark.parametrize("names", [[], [f"X-{index}.json" for index in range(5)]])
def test_m3_an_archive_with_no_usable_record_is_refused_and_the_old_database_kept(run_cli, database, monkeypatch,
                                                                                  names):
    before = (database / "osv.sqlite").read_bytes()
    body = osv_zip(*[b'{"no": "id"}'] * len(names), names=names)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    code, _out, err = run_cli(["osv", "download", str(database), "--ecosystem", "npm"])
    assert code == 2 and "npm: the archive holds no record the scanner can use" in err
    assert (database / "osv.sqlite").read_bytes() == before


def test_m3_records_that_did_not_parse_reach_the_scan(tmp_path, run_cli, monkeypatch):
    body = osv_zip(EVIL_NPM, b'{"no": "id"}', b"not json", names=["MAL-2099-0010.json", "X-1.json", "X-2.json"])
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    root = write_tree(tmp_path / "repo", {"package-lock.json": EMPTY_LOCK.decode()})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(tmp_path / "db"))
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_db_age"] == [
        "OSV database: npm downloaded 2026-12-01 (2 days ago); 2 records of npm did not parse when it was downloaded and are "
        "not in it"]


# --- m4: each server that launches a package has its finding --------------------------------------------------------------------

def test_m4_two_servers_launching_one_package_are_two_findings(tmp_path, run_cli, database):
    mcp = {"mcpServers": {"a": {"command": "npx", "args": ["sw-fixture-evil@1.0.0"]},
                          "b": {"command": "npx", "args": ["sw-fixture-evil@1.0.0"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    found = [f for f in report["findings"] if f["rule_id"] == "SW-DEP-002"]
    assert sorted(f["item"] for f in found) == [".mcp.json#a", ".mcp.json#b"]
    assert len({f["fingerprint"] for f in found}) == 2
    mcp["mcpServers"].pop("a")  # the remaining server keeps its own fingerprint
    write_tree(root, {".mcp.json": json.dumps(mcp, indent=2)})
    _code, again, _err = scan(run_cli, root, "--osv-db", str(database))
    (left,) = [f for f in again["findings"] if f["rule_id"] == "SW-DEP-002"]
    assert left["fingerprint"] == next(f["fingerprint"] for f in found if f["item"] == ".mcp.json#b")


def test_m4_a_minified_file_with_two_servers_on_one_line(tmp_path, run_cli, database):
    mcp = {"mcpServers": {"a": {"command": "npx", "args": ["sw-fixture-evil@1.0.0"]},
                          "b": {"command": "npx", "args": ["sw-fixture-evil@1.0.0"]}}}
    root = write_tree(tmp_path / "repo", {".mcp.json": json.dumps(mcp)})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert sorted(f["item"] for f in report["findings"] if f["rule_id"] == "SW-DEP-002") == [".mcp.json#a", ".mcp.json#b"]


# --- m5: the texts -------------------------------------------------------------------------------------------------------------

def test_m5_an_unread_malicious_record_is_said_to_stay_critical(tmp_path, run_cli, monkeypatch):
    monkeypatch.setattr(osv_api, "FETCHER", lambda _on_event: OsvServer(EVIL_NPM, fail={"MAL-2099-0010": 500}))
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-evil": {"version": "1.0.0"}}}
    root = write_tree(tmp_path / "repo", {"package-lock.json": json.dumps(lock, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv")
    (finding,) = report["findings"]
    assert finding["rule_id"] == "SW-DEP-002" and finding["severity"] == "critical"
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_record_unread"] == [
        "the record MAL-2099-0010 could not be read from OSV.dev; its finding is kept at critical, as every malicious-package "
        "finding is"]


# --- m6: a total cap on the manifest bytes a scan holds ------------------------------------------------------------------------

def test_m6_manifests_past_the_total_cap_are_unread(monkeypatch):
    monkeypatch.setattr(manifest_files, "MAX_MANIFEST_BYTES", 20)
    files = {"a/requirements.txt": b"sw-fixture-a==1.0\n", "b/requirements.txt": b"sw-fixture-b==1.0\n",
             "c/requirements.txt": b"sw-fixture-c==1.0\n"}
    result = manifest_files.collect(set(files), files.get, set())
    assert [m.path for m in result.files] == ["a/requirements.txt"] and result.unread == 2
    assert [(e.code, e.path) for e in result.errors] == [("dependencies_limit", "b/requirements.txt")]
    assert result.errors[0].message.startswith("the dependency manifests reach 0 MiB; 2 files not looked up")


def test_m6_included_files_count_toward_the_cap_and_are_held_one_at_a_time(tmp_path, run_cli, database, monkeypatch):
    monkeypatch.setattr(manifest_files, "MAX_MANIFEST_BYTES", 40)
    root = write_tree(tmp_path / "repo", {"requirements.txt": "-r one.txt\n-r two.txt\n", "one.txt": "sw-fixture-a==1.0\n",
                                          "two.txt": "sw-fixture-b==1.0\n"})
    code, report, _err = scan(run_cli, root, "--osv-db", str(database))
    assert code == 2 and [(e["code"], e["path"]) for e in report["errors"]] == [("dependencies_limit", "two.txt")]
    assert report["dependencies"]["complete"] is False


# --- m7: the lookup that could not evaluate a record is incomplete ---------------------------------------------------------------

def test_m7_a_record_the_scanner_cannot_evaluate_leaves_the_lookup_incomplete(tmp_path, run_cli, monkeypatch):
    bad = record("GHSA-sw00-test-0009", "sw-fixture-left", ranges=[semver(("introduced", "0"), ("fixed", "1.2"))])
    body = osv_zip(bad)
    monkeypatch.setattr(osv_db, "FETCHER", lambda: Downloads({"npm": (200, [("X-Goog-Hash", goog_hash(body))], body)}))
    monkeypatch.setattr(osv_db, "NOW", lambda: "2026-12-01T10:00:00Z")
    osv_db.build(tmp_path / "db", ["npm"])
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/sw-fixture-left": {"version": "1.0.0"}}}
    root = write_tree(tmp_path / "repo", {"package-lock.json": json.dumps(lock, indent=2)})
    _code, report, _err = scan(run_cli, root, "--osv-db", str(tmp_path / "db"))
    assert report["dependencies"]["complete"] is False
    assert [n["message"] for n in report["notices"] if n["code"] == "osv_record_unread"] == [
        "the record GHSA-sw00-test-0009 holds a range whose versions the scanner cannot read, so it was not evaluated for every "
        "package it names; they may be affected"]
