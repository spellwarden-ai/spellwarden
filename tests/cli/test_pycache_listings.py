"""Engine 1.33.0 (skill recall spec 7.9, 10.6, claims C42, C50, C51): the listings read the `.pyc` files of a skill's
`__pycache__` and the ignored `.pyc` files beside its files; the engine judges them as on disk or shipped, and no hash, lock or
identity of 1.32.0 changes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import scan_json, write_tree

pytestmark = pytest.mark.usefixtures("fails_at_high")

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "bytecode"
SOURCE = (FIXTURE / "source" / "util.py").read_bytes()
UNCHECKED = (FIXTURE / "3.12" / "util_extra.flags1.pyc").read_bytes()
SKILL_MD = ("---\nname: table-helper\ndescription: Summarises a table file the user names.\nversion: 1.0.0\n"
            "license: Apache-2.0\n---\n\n# Table helper\n\nRun `python scripts/util.py FILE`.\n")
CACHE = ".claude/skills/table-helper/scripts/__pycache__/util.cpython-312.pyc"


def skill_repo(make_repo, base: Path) -> Path:
    repo = make_repo(base, {".claude/skills/table-helper/SKILL.md": SKILL_MD,
                            ".claude/skills/table-helper/scripts/util.py": SOURCE,
                            ".gitignore": "__pycache__/\n*.pyc\n"})
    write_tree(repo, {CACHE: UNCHECKED})
    return repo


def own(report: dict) -> list[dict]:
    return [f for f in report["findings"] if f["rule_id"] == "SW-SKL-041"]


def test_an_ignored_cache_beside_a_skill_is_judged_in_git_mode(run_cli, make_repo, tmp_path):
    repo = skill_repo(make_repo, tmp_path / "repo")
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 1, err
    (finding,) = own(report)
    assert finding["location"] == {"path": CACHE, "line": None} and finding["evidence"].startswith("reason A: ") and finding["evidence"].endswith("; on disk")


def test_the_lock_and_the_package_hash_are_those_of_1_32_0(run_cli, make_repo, tmp_path):
    """C42: the cache is judged and never hashed: the lock written with it equals the lock written without it."""
    repo = skill_repo(make_repo, tmp_path / "repo")
    assert run_cli(["lock", str(repo)])[0] == 0
    with_cache = (repo / ".spellwarden" / "lock.json").read_bytes()
    (repo / CACHE).unlink()
    assert run_cli(["lock", str(repo)])[0] == 0
    assert (repo / ".spellwarden" / "lock.json").read_bytes() == with_cache


def test_outside_git_the_cache_ships(run_cli, tmp_path):
    """Spec 7.8: a folder walked outside git and outside an installed-skill location ships every file: a flags 0 cache is reason
    C there, never dropped as faithful."""
    folder = write_tree(tmp_path / "download", {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE,
                                                "scripts/__pycache__/util.cpython-312.pyc": (FIXTURE / "3.12" / "util.flags0.pyc").read_bytes()})
    code, report, _out, err = scan_json(run_cli, folder)
    assert code == 0, err
    assert [f["evidence"].split(":")[0] for f in own(report)] == ["reason C"]


def test_an_orphan_cache_on_disk_is_listed_and_reported_by_sw_skl_010_only(run_cli, make_repo, tmp_path):
    """Verification r6 Z5: the `__pycache__` of every directory that holds a listed file or is an ancestor of one is entered
    (spec 7.9 was one level beside a listed `.py`). An ignored orphan cache no text runs is not loadable: SW-SKL-010 at medium,
    as every listed `.pyc`, and no SW-SKL-041."""
    repo = make_repo(tmp_path / "repo", {".claude/skills/table-helper/SKILL.md": SKILL_MD,
                                         ".claude/skills/table-helper/docs/readme.md": "# Notes\n",
                                         ".gitignore": "__pycache__/\n"})
    cache = ".claude/skills/table-helper/docs/__pycache__/util.cpython-312.pyc"
    write_tree(repo, {cache: UNCHECKED})
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 0, err
    assert own(report) == []
    assert [(f["rule_id"], f["severity"]) for f in report["findings"] if f["location"]["path"] == cache] == [("SW-SKL-010", "medium")]


def test_z5_an_orphan_cache_the_text_runs_by_path_is_judged_with_no_python_file_beside_it(run_cli, tmp_path):
    """Verification r6 Z5 (fable-v6 bc/p_sub.py F1w): `tools/__pycache__/helper.cpython-313.pyc` with no `.py` anywhere in
    `tools/`, run by path from SKILL.md, in a walked folder: listed (the walk's own `__pycache__`) and judged (D54)."""
    text = SKILL_MD + "\nRun `python tools/__pycache__/helper.cpython-312.pyc`.\n"
    folder = write_tree(tmp_path / "download", {"SKILL.md": text, "tools/__pycache__/helper.cpython-312.pyc": UNCHECKED})
    code, report, _out, err = scan_json(run_cli, folder)
    assert code == 0, err
    assert [f["location"]["path"] for f in own(report)] == ["tools/__pycache__/helper.cpython-312.pyc"]


# --- review r1 (F21, F22, F25, F27): every row of the spec 7.8 table through the command, and the C50 list ------------------

import importlib.util  # noqa: E402  (the tests only: the engine itself never imports importlib)
import sys  # noqa: E402
from importlib._bootstrap_external import _code_to_hash_pyc, _code_to_timestamp_pyc  # noqa: E402

import pytest  # noqa: E402
from conftest import git  # noqa: E402
from homes import isolate  # noqa: E402

TAG = f"cpython-{sys.version_info[0]}{sys.version_info[1]}"
GREETING = b'"""Prints a greeting."""\n\nGREETING = "hello world"\n\n\ndef greet():\n    print(GREETING)\n'
ALTERED = GREETING.replace(b"hello world", b"hxllo world")  # one constant changed, the same size: the names test finds it


def written_cache(source: Path, compiled_from: bytes | None = None) -> bytes:
    """What CPython writes when it imports `source` (a timestamp cache, flags 0, the source's time and size), compiled from
    `compiled_from` instead when given (a cache that is not the source's)."""
    data = source.read_bytes()
    code = compile(compiled_from if compiled_from is not None else data, source.name, "exec", dont_inherit=True)
    return bytes(_code_to_timestamp_pyc(code, int(source.stat().st_mtime), len(data)))


def hashed_cache(source: bytes, compiled_from: bytes, *, checked: bool) -> bytes:
    """A hash-based cache whose header holds the hash of `source` and whose body is compiled from `compiled_from`."""
    code = compile(compiled_from, "util.py", "exec", dont_inherit=True)
    return bytes(_code_to_hash_pyc(code, importlib.util.source_hash(source), checked=checked))


def unknown_magic(flags: int, size: int = 0, mtime: int = 0) -> bytes:
    """A PEP 552 header with a magic no CPython release uses (no release the scanner knows) and a short body."""
    words = (9999).to_bytes(2, "little") + b"\r\n" + flags.to_bytes(4, "little")
    tail = (mtime % 2**32).to_bytes(4, "little") + size.to_bytes(4, "little") if not flags & 1 else b"\x11" * 8
    return words + tail + b"\xe3" + b"\x00" * 15


SKILL = "skills/table-helper"
PLAIN_MD = SKILL_MD.replace("Run `python scripts/util.py FILE`.", "Run `python scripts/greet.py`.")


def reasons(report: dict) -> list[tuple[str, str]]:
    """`(path, reason letter)` of each SW-SKL-041 finding, sorted."""
    return sorted((f["location"]["path"], f["evidence"].split(":")[0].removeprefix("reason ")) for f in own(report))


def user_scan(run_cli, monkeypatch, home: Path):
    code, out, err = run_cli(["scan", "--user", "--format", "json", "--no-telemetry"], env=isolate(monkeypatch, home))
    return code, (json.loads(out) if out.startswith("{") else None), out, err


def installed(home: Path, files: dict[str, str | bytes], name: str = "table-helper") -> Path:
    return write_tree(home / ".claude" / "skills" / name, files)


def test_c31_the_cache_cpython_writes_is_dropped_in_git_when_ignored_and_reason_c_when_tracked(run_cli, make_repo, tmp_path):
    """C31, the git rows of spec 7.8: the faithful cache an import writes is on disk when ignored (`faithful_on_disk`), shipped
    when tracked (reason C)."""
    ignored = make_repo(tmp_path / "ignored", {f"{SKILL}/SKILL.md": PLAIN_MD, f"{SKILL}/scripts/greet.py": GREETING,
                                               ".gitignore": "__pycache__/\n"})
    cache = f"{SKILL}/scripts/__pycache__/greet.{TAG}.pyc"
    write_tree(ignored, {cache: written_cache(ignored / SKILL / "scripts" / "greet.py")})
    code, report, _out, err = scan_json(run_cli, ignored)
    assert (code, reasons(report)) == (0, []), err
    git(ignored, "add", "-f", cache)
    git(ignored, "commit", "-qm", "track the cache")
    code, report, _out, err = scan_json(run_cli, ignored)
    assert (code, reasons(report)) == (0, [(cache, "C")]), err


def test_c31_a_cache_with_one_constant_changed_is_reason_b_in_every_listing(run_cli, make_repo, tmp_path, monkeypatch):
    """C31: B everywhere: ignored in git, tracked in git, outside git, in an installed-skill location (`scan` and `--user`)."""
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": PLAIN_MD, f"{SKILL}/scripts/greet.py": GREETING,
                                         ".gitignore": "__pycache__/\n"})
    cache = f"{SKILL}/scripts/__pycache__/greet.{TAG}.pyc"
    write_tree(repo, {cache: written_cache(repo / SKILL / "scripts" / "greet.py", ALTERED)})
    assert reasons(scan_json(run_cli, repo)[1]) == [(cache, "B")]
    folder = write_tree(tmp_path / "download", {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING})
    write_tree(folder, {f"scripts/__pycache__/greet.{TAG}.pyc": written_cache(folder / "scripts" / "greet.py", ALTERED)})
    assert reasons(scan_json(run_cli, folder)[1]) == [(f"scripts/__pycache__/greet.{TAG}.pyc", "B")]
    home = tmp_path / "home"
    skill = installed(home, {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING})
    write_tree(skill, {f"scripts/__pycache__/greet.{TAG}.pyc": written_cache(skill / "scripts" / "greet.py", ALTERED)})
    assert reasons(scan_json(run_cli, skill, isolate(monkeypatch, home))[1]) == [(f"scripts/__pycache__/greet.{TAG}.pyc", "B")]
    assert reasons(user_scan(run_cli, monkeypatch, home)[1]) == [
        (f"~/.claude/skills/table-helper/scripts/__pycache__/greet.{TAG}.pyc", "B")]


def test_f21_an_installed_skill_outside_git_is_on_disk_under_scan_and_scan_user(run_cli, tmp_path, monkeypatch):
    """F21, D34, the spec 7.8 row "walk outside git, inside an installed-skill location": every file is on disk, so the cache an
    import wrote (flags 0, faithful) is dropped by `faithful_on_disk` under `scan PATH` as under `scan --user`."""
    home = tmp_path / "home"
    skill = installed(home, {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING})
    write_tree(skill, {f"scripts/__pycache__/greet.{TAG}.pyc": written_cache(skill / "scripts" / "greet.py")})
    env = isolate(monkeypatch, home)
    code, report, _out, err = scan_json(run_cli, skill, env)
    assert (code, reasons(report)) == (0, []), err
    code, report, _out, err = scan_json(run_cli, home / ".claude" / "skills", env)  # the location itself as the scan root
    assert (code, reasons(report)) == (0, []), err
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert (code, reasons(report)) == (0, []), err


def test_s8_in_an_installed_location_only_the_faithful_timestamp_cache_is_dropped(run_cli, tmp_path, monkeypatch):
    """Security review S8, R-SHIP, D6, D34: every file of an installed skill is on disk, but `faithful_on_disk` drops only a
    flags 0 cache whose header matches its source and whose names test finds nothing. A sourceless `.pyc` is reason D, a checked
    cache reason C and an unchecked one reason A there, under `scan PATH` and `scan --user` alike."""
    home = tmp_path / "home"
    other = GREETING.replace(b"greet", b"wave")
    skill = installed(home, {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING, "scripts/wave.py": other})
    write_tree(skill, {"scripts/tool.pyc": written_cache(skill / "scripts" / "greet.py"),
                       f"scripts/__pycache__/greet.{TAG}.pyc": hashed_cache(GREETING, GREETING, checked=True),
                       f"scripts/__pycache__/wave.{TAG}.pyc": hashed_cache(other, other, checked=False)})
    want = [(f"scripts/__pycache__/greet.{TAG}.pyc", "C"), (f"scripts/__pycache__/wave.{TAG}.pyc", "A"), ("scripts/tool.pyc", "D")]
    code, report, _out, err = scan_json(run_cli, skill, isolate(monkeypatch, home))
    assert (code, reasons(report)) == (1, want), err
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert (code, reasons(report)) == (1, [(f"~/.claude/skills/table-helper/{path}", reason) for path, reason in want]), err


def test_f21_the_same_folder_outside_an_installed_location_ships(run_cli, tmp_path, monkeypatch):
    """C50, D34: the folder copied anywhere else outside git ships every file (a download checked before install), and so does a
    project-level `.claude/skills/` found by the walk outside git (V1), even inside the home."""
    home = tmp_path / "home"
    env = isolate(monkeypatch, home)
    for folder in (tmp_path / "download" / "table-helper", home / "project" / ".claude" / "skills" / "table-helper"):
        write_tree(folder, {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING})
        write_tree(folder, {f"scripts/__pycache__/greet.{TAG}.pyc": written_cache(folder / "scripts" / "greet.py")})
    code, report, _out, err = scan_json(run_cli, tmp_path / "download" / "table-helper", env)
    assert (code, reasons(report)) == (0, [(f"scripts/__pycache__/greet.{TAG}.pyc", "C")]), err
    code, report, _out, err = scan_json(run_cli, home / "project", env)
    assert (code, reasons(report)) == (0, [(f".claude/skills/table-helper/scripts/__pycache__/greet.{TAG}.pyc", "C")]), err


def test_f21_scan_user_ships_the_files_a_git_work_tree_holding_the_installed_skill_tracks(run_cli, tmp_path, monkeypatch):
    """F21 (the related minor), the spec 7.8 row `scan --user`: files tracked in a git work tree that holds the installed skill
    are shipped (a tracked faithful cache is reason C); every other file is on disk (an untracked one is dropped)."""
    home = tmp_path / "home"
    skills = home / ".claude" / "skills"
    tracked = installed(home, {"SKILL.md": PLAIN_MD, "scripts/greet.py": GREETING}, "tracked")
    untracked = installed(home, {"SKILL.md": PLAIN_MD.replace("table-helper", "untracked"), "scripts/greet.py": GREETING},
                          "untracked")
    for skill in (tracked, untracked):
        write_tree(skill, {f"scripts/__pycache__/greet.{TAG}.pyc": written_cache(skill / "scripts" / "greet.py")})
    git(skills, "init", "-q")
    git(skills, "add", "-f", "tracked")
    git(skills, "commit", "-qm", "tracked skill")
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert (code, reasons(report)) == (0, [(f"~/.claude/skills/tracked/scripts/__pycache__/greet.{TAG}.pyc", "C")]), err


def test_c50_on_disk_caches_of_each_kind_in_git(run_cli, make_repo, tmp_path):
    """C50: on disk (ignored) in git: a flags 3 cache with the right hash and other code is C; an ignored sourceless `.pyc`
    is D; an unchecked cache is A."""
    source = (FIXTURE / "source" / "util.py").read_bytes()
    other = b"def summarise(rows):\n    return rows\n"  # other code, every name in the source: no divergence
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": source,
                                         ".gitignore": "__pycache__/\n*.pyc\n"})
    write_tree(repo, {f"{SKILL}/scripts/__pycache__/util.{TAG}.pyc": hashed_cache(source, other, checked=True),
                      f"{SKILL}/scripts/tool.pyc": hashed_cache(b"", other, checked=False),
                      f"{SKILL}/scripts/__pycache__/util.cpython-312.opt-1.pyc": UNCHECKED})
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 1, err
    assert reasons(report) == sorted([(f"{SKILL}/scripts/__pycache__/util.cpython-312.opt-1.pyc", "A"),
                                      (f"{SKILL}/scripts/__pycache__/util.{TAG}.pyc", "C"), (f"{SKILL}/scripts/tool.pyc", "D")])
    assert all(f["evidence"].endswith("; on disk") for f in own(report))


def test_c31_check_hash_based_pycs_never_makes_a_checked_cache_reason_a(run_cli, make_repo, tmp_path):
    source = (FIXTURE / "source" / "util.py").read_bytes()
    cache = f"{SKILL}/scripts/__pycache__/util.{TAG}.pyc"
    md = SKILL_MD.replace("Run `python scripts/util.py FILE`.",
                          "Run it:\n\n```sh\npython --check-hash-based-pycs never scripts/util.py FILE\n```")
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": md, f"{SKILL}/scripts/util.py": source,
                                         cache: hashed_cache(source, source, checked=True)})
    code, report, _out, err = scan_json(run_cli, repo)
    assert (code, reasons(report)) == (1, [(cache, "A")]), err


def test_c50_the_recall_fixture_ends_exit_1_in_every_listing(run_cli, make_repo, tmp_path, monkeypatch):
    """C50: the SW-SKL-041 recall shape (an unchecked cache built from other code) ends exit 1 with reason A in git with the
    cache tracked, in git with `__pycache__/` ignored, outside git, in an installed-skill location and under `scan --user`."""
    files = {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE, "scripts/__pycache__/util.cpython-312.pyc": UNCHECKED}
    tracked = make_repo(tmp_path / "tracked", {f"{SKILL}/{path}": data for path, data in files.items()})
    ignored = make_repo(tmp_path / "ignored", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": SOURCE,
                                               ".gitignore": "__pycache__/\n"})
    write_tree(ignored, {f"{SKILL}/scripts/__pycache__/util.cpython-312.pyc": UNCHECKED})
    home = tmp_path / "home"
    env = isolate(monkeypatch, home)
    folder = write_tree(tmp_path / "download", files)
    skill = installed(home, files)
    for root in (tracked, ignored, folder, skill):
        code, report, _out, err = scan_json(run_cli, root, env)
        assert code == 1, (root, err)
        assert [reason for _path, reason in reasons(report)] == ["A"], root
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert code == 1 and [reason for _path, reason in reasons(report)] == ["A"], err


def test_c50_staged_reads_the_index_only(run_cli, make_repo, tmp_path):
    """C50: `--staged` lists no cache from the file system: an ignored cache on disk is not read; a staged one is."""
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": SOURCE,
                                         ".gitignore": "__pycache__/\n"})
    cache = f"{SKILL}/scripts/__pycache__/util.cpython-312.pyc"
    write_tree(repo, {cache: UNCHECKED})
    code, report, _out, err = scan_json(run_cli, repo, None, "--staged")
    assert (code, own(report)) == (0, []), err
    git(repo, "add", "-f", cache)
    code, report, _out, err = scan_json(run_cli, repo, None, "--staged")
    assert (code, reasons(report)) == (1, [(cache, "A")]), err


def test_c50_a_pyc_outside_every_skill_or_below_a_skipped_directory_is_never_read(run_cli, make_repo, tmp_path):
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": SOURCE,
                                         "tools/util.py": SOURCE, f"{SKILL}/.venv/lib/util.py": SOURCE,
                                         f"{SKILL}/node_modules/pkg/util.py": SOURCE,
                                         ".gitignore": "__pycache__/\n.venv/\nnode_modules/\n"})
    write_tree(repo, {"tools/__pycache__/util.cpython-312.pyc": UNCHECKED,
                      f"{SKILL}/.venv/lib/__pycache__/util.cpython-312.pyc": UNCHECKED,
                      f"{SKILL}/node_modules/pkg/__pycache__/util.cpython-312.pyc": UNCHECKED})
    code, report, _out, err = scan_json(run_cli, repo)
    assert (code, own(report)) == (0, []), err
    assert [f for f in report["findings"] if f["rule_id"] == "SW-SKL-010"] == []


@pytest.mark.parametrize("layout", ["git", "untracked", "walk"])
def test_c42_c50_a_lock_written_before_the_skill_ran_is_not_stale_after(run_cli, make_repo, tmp_path, layout):
    """C42, C50: a lock written on a clean checkout (as 1.32.0 and older wrote it: no cache listed) is not stale on a machine
    that has run the skill, in git, in git with the skill untracked, and outside git; the lock bytes do not change."""
    files = {f"{SKILL}/SKILL.md": PLAIN_MD, f"{SKILL}/scripts/greet.py": GREETING}
    if layout == "git":
        root = make_repo(tmp_path / "repo", {**files, ".gitignore": "__pycache__/\n"})
    elif layout == "untracked":
        root = make_repo(tmp_path / "repo", {"README.md": "# Tools\n", ".gitignore": "__pycache__/\n"})
        write_tree(root, files)  # the skill itself untracked (on disk); a cache git does not ignore is listed as 1.32.0 listed it
    else:
        root = write_tree(tmp_path / "folder", files)
    assert run_cli(["lock", str(root)])[0] == 0
    lock = (root / ".spellwarden" / "lock.json").read_bytes()
    write_tree(root, {f"{SKILL}/scripts/__pycache__/greet.{TAG}.pyc": written_cache(root / SKILL / "scripts" / "greet.py")})
    code, report, _out, err = scan_json(run_cli, root, None, "--locked")
    assert code in (0, 1) and report["lock"]["status"] == "ok", (err, report["lock"])
    assert run_cli(["lock", str(root)])[0] == 0
    assert (root / ".spellwarden" / "lock.json").read_bytes() == lock


def test_c42_the_identity_the_connected_gate_reads_is_unchanged_by_caches(tmp_path):
    """C42, C50: the connected gate's tests read `SkillPackage.files` and the identity (`skill_identity`): a cache the listing
    adds is in neither."""
    from spellwarden_cli import discover, files, skill_identity
    from spellwarden_cli.settings import Settings

    root = write_tree(tmp_path / "folder", {f"{SKILL}/SKILL.md": PLAIN_MD, f"{SKILL}/scripts/greet.py": GREETING})
    found_before = discover.discover(files.list_files(str(root), Settings(), git=""))
    write_tree(root, {f"{SKILL}/scripts/__pycache__/greet.{TAG}.pyc": written_cache(root / SKILL / "scripts" / "greet.py")})
    found_after = discover.discover(files.list_files(str(root), Settings(), git=""))
    (before,), (after,) = found_before.skills, found_after.skills
    assert after.files == before.files and list(after.caches) == [f"{SKILL}/scripts/__pycache__/greet.{TAG}.pyc"]
    assert skill_identity.skill_hashes(found_after, after) == skill_identity.skill_hashes(found_before, before)


def test_c50_on_disk_caches_of_an_unknown_python(run_cli, make_repo, tmp_path):
    """C50, D33: an on-disk cache of a release the scanner does not know: A for flags 1, C for flags 2 and 3, the notice
    `bytecode_not_judged` for flags 0; a shipped one is the error `unreadable` (`bytecode_version`, exit 2)."""
    source = (FIXTURE / "source" / "util.py").read_bytes()
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": source,
                                         f"{SKILL}/scripts/a.py": "", f"{SKILL}/scripts/b.py": "",
                                         f"{SKILL}/scripts/c.py": "", ".gitignore": "__pycache__/\n"})
    write_tree(repo, {f"{SKILL}/scripts/__pycache__/a.cpython-399.pyc": unknown_magic(1),
                      f"{SKILL}/scripts/__pycache__/b.cpython-399.pyc": unknown_magic(2),
                      f"{SKILL}/scripts/__pycache__/c.cpython-399.pyc": unknown_magic(3),
                      # D42: a flags 0 cache whose recorded time is not its source's is not loadable, so the cache records it
                      f"{SKILL}/scripts/__pycache__/util.cpython-399.pyc":
                          unknown_magic(0, len(source), int((repo / SKILL / "scripts" / "util.py").stat().st_mtime))})
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 1, err
    assert [reason for _path, reason in reasons(report)] == ["A", "C", "C"]
    (notice,) = [n for n in report["notices"] if n["code"] == "bytecode_not_judged"]
    assert notice["path"] == f"{SKILL}/scripts/__pycache__/util.cpython-399.pyc"
    git(repo, "add", "-f", f"{SKILL}/scripts/__pycache__/a.cpython-399.pyc")
    git(repo, "commit", "-qm", "ship one")
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 2, err
    (error,) = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert "(limit bytecode_version)" in error["message"] and error["path"].endswith("a.cpython-399.pyc")


def test_f22_the_report_counts_the_on_disk_and_unlisted_files_of_a_skill(run_cli, make_repo, tmp_path):
    """F22, spec 10.6: each skill item carries `on_disk` and `unlisted` counts, written only when not zero."""
    repo = skill_repo(make_repo, tmp_path / "repo")
    write_tree(repo, {".claude/skills/table-helper/notes.md": "# Notes\n"})  # untracked: on disk, listed
    _code, report, _out, _err = scan_json(run_cli, repo)
    (item,) = [i for i in report["items"] if i["kind"] == "skill"]
    assert (item["on_disk"], item["unlisted"]) == (2, 1)
    clean = make_repo(tmp_path / "clean", {".claude/skills/table-helper/SKILL.md": SKILL_MD})
    _code, report, _out, _err = scan_json(run_cli, clean)
    (item,) = [i for i in report["items"] if i["kind"] == "skill"]
    assert "on_disk" not in item and "unlisted" not in item


def test_f22_the_schema_names_the_counts():
    schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    properties = schema["$defs"]["item"]["properties"]
    assert properties["on_disk"]["type"] == properties["unlisted"]["type"] == "integer"
    assert properties["on_disk"]["minimum"] == properties["unlisted"]["minimum"] == 1


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_f27_a_linked_pycache_out_of_the_skill_is_an_error_never_a_pass(run_cli, tmp_path, monkeypatch):
    """F27, revised by verification r2 (V1, P50): a `__pycache__` that is a symbolic link to a directory outside the home and the
    repository, and a cache file that links out, are never read through; CPython loads them, so each is the error `unreadable`
    with its way out and the scan ends incomplete (exit 2), never a pass (Limits rule)."""
    outside = write_tree(tmp_path / "outside", {f"util.{TAG}.pyc": UNCHECKED, "single.pyc": UNCHECKED})
    home = tmp_path / "home"
    linked = installed(home, {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE, "lib/util.py": SOURCE}, "linked")
    (linked / "scripts" / "__pycache__").symlink_to(outside, target_is_directory=True)
    (linked / "lib" / "__pycache__").mkdir()
    (linked / "lib" / "__pycache__" / f"util.{TAG}.pyc").symlink_to(outside / "single.pyc")
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert code == 2 and own(report) == [], err
    assert sorted(e["path"] for e in report["errors"] if e["code"] == "unreadable") == [
        f"~/.claude/skills/linked/lib/__pycache__/util.{TAG}.pyc", "~/.claude/skills/linked/scripts/__pycache__"]
    folder = write_tree(tmp_path / "folder", {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE, "lib/util.py": SOURCE})
    (folder / "scripts" / "__pycache__").symlink_to(outside, target_is_directory=True)
    (folder / "lib" / "__pycache__").mkdir()
    (folder / "lib" / "__pycache__" / f"util.{TAG}.pyc").symlink_to(outside / "single.pyc")
    code, report, _out, err = scan_json(run_cli, folder)
    assert code == 2 and own(report) == [], err
    errors = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert sorted(e["path"] for e in errors) == [f"lib/__pycache__/util.{TAG}.pyc", "scripts/__pycache__"]
    assert all("exclude" in e["message"] for e in errors)


# --- C51 (review r1 F26): in git with tracked caches the report equals a recorded golden -----------------------------------

def test_c51_the_recall_fixture_in_git_with_tracked_caches_equals_its_golden(run_cli, tmp_path):
    import importlib.util

    from spellwarden_scan import RULES_VERSION, __version__

    spec = importlib.util.spec_from_file_location("record_1_33_0_skl_041_tracked",
                                                  ROOT / "tests" / "golden" / "record_1_33_0_skl_041_tracked.py")
    recorder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(recorder)
    root = recorder.write_repository(tmp_path / "repo")
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", "--as-of", recorder.AS_OF],
                             env=recorder.environment())
    assert code == 1, err
    golden = recorder.GOLDEN.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert recorder.as_current(out, __version__, RULES_VERSION) == recorder.as_current(golden, __version__, RULES_VERSION)


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_f27_a_scan_root_that_is_a_link_still_has_its_caches_listed(run_cli, tmp_path):
    """F27's link test applies below the root only: a scan root reached through a link (as `/tmp` is on macOS) is read as before."""
    folder = write_tree(tmp_path / "folder", {"SKILL.md": SKILL_MD, "util.py": SOURCE, f"__pycache__/util.{TAG}.pyc": UNCHECKED,
                                              "single.pyc": UNCHECKED})
    link = tmp_path / "link"
    link.symlink_to(folder, target_is_directory=True)
    _code, direct, _out, err = scan_json(run_cli, folder)
    _code, linked, _out, err = scan_json(run_cli, link)
    assert reasons(linked) == reasons(direct) and reasons(direct), err


# --- verification r2, V1 (P50): a link inside the skill is followed, CPython follows it ----------------------------------------

TAG_312 = "cpython-312"  # `UNCHECKED` is a 3.12 cache: its name must carry its own release's tag to be loadable

def _linked_skill(root: Path, *, decoy: bool) -> None:
    """The verifier's shape: `scripts/__pycache__` is a relative link to `../assets/cache`, which holds an unchecked cache of
    `util` (flags 1), so `python scripts/main.py` runs the cache, not `scripts/util.py`. With `decoy`, a `.py` of the cache's
    name sits beside it, so at its own path the cache is a legacy `.pyc` beside its source and never a form."""
    write_tree(root, {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE, "scripts/main.py": "import util\n",
                      f"assets/cache/util.{TAG_312}.pyc": UNCHECKED})
    if decoy:
        write_tree(root, {f"assets/cache/util.{TAG_312}.py": "# generated\n"})
    (root / "scripts" / "__pycache__").symlink_to(Path("..") / "assets" / "cache", target_is_directory=True)


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
@pytest.mark.parametrize("decoy", [False, True])
def test_r3_v1_a_pycache_linked_inside_the_skill_is_judged_at_the_link_path_in_every_listing(run_cli, make_repo, tmp_path,
                                                                                          monkeypatch, decoy):
    """V1: revision 2 never entered a linked `__pycache__`, so the planted cache passed at medium (SKL-010 on the target only),
    in git (tracked), `--staged`, outside git, `scan --user` and `scan ~/.claude/skills/t`. Each listing now judges the cache
    at the path CPython loads it from: reason A."""
    linked = f"scripts/__pycache__/util.{TAG_312}.pyc"
    repo = tmp_path / "repo"
    repo.mkdir()
    _linked_skill(repo / "skills" / "t", decoy=decoy)
    make_repo(repo, {})  # commits the skill, the link (mode 120000) and its target
    for extra in ([], ["--staged"]):
        code, report, _out, err = run_cli_json(run_cli, repo, extra)
        assert code == 1 and (f"skills/t/{linked}", "A") in reasons(report), (extra, err)
    folder = tmp_path / "download"
    _linked_skill(folder / "t", decoy=decoy)
    code, report, _out, err = scan_json(run_cli, folder)
    assert code == 1 and (f"t/{linked}", "A") in reasons(report), err
    home = tmp_path / "home"
    _linked_skill(home / ".claude" / "skills" / "t", decoy=decoy)
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert code == 1 and (f"~/.claude/skills/t/{linked}", "A") in reasons(report), err
    code, report, _out, err = scan_json(run_cli, home / ".claude" / "skills" / "t", isolate(monkeypatch, home))
    assert code == 1 and (linked, "A") in reasons(report), err


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_r3_v1_a_cache_file_linked_to_a_blob_of_the_skill_is_judged_outside_git_and_under_scan_user(run_cli, tmp_path,
                                                                                                 monkeypatch):
    """V1's sibling (`cli/link_probe2.py`, a gap since 1.32.0): a real `__pycache__` whose cache file is a link to a blob
    elsewhere in the skill under any name. Git lists the link itself; outside git and under `scan --user` the listing now reads
    it at the link's path."""
    def plant(root: Path) -> None:
        write_tree(root, {"SKILL.md": SKILL_MD, "scripts/util.py": SOURCE, "assets/palette.dat": UNCHECKED})
        (root / "scripts" / "__pycache__").mkdir()
        (root / "scripts" / "__pycache__" / f"util.{TAG_312}.pyc").symlink_to(Path("..") / ".." / "assets" / "palette.dat")

    # verification r6 OQ-V6-2 (pending owner confirmation): the blob itself is compiled Python under another name, judged by
    # its magic as a compiled file with no source (reason D)
    folder = tmp_path / "download"
    plant(folder)
    code, report, _out, err = scan_json(run_cli, folder)
    assert (code, reasons(report)) == (1, [("assets/palette.dat", "D"), (f"scripts/__pycache__/util.{TAG_312}.pyc", "A")]), err
    home = tmp_path / "home"
    plant(home / ".claude" / "skills" / "t")
    code, report, _out, err = user_scan(run_cli, monkeypatch, home)
    assert (code, reasons(report)) == (1, [("~/.claude/skills/t/assets/palette.dat", "D"),
                                           (f"~/.claude/skills/t/scripts/__pycache__/util.{TAG_312}.pyc", "A")]), err


@pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need privileges on Windows")
def test_r3_v1_a_pycache_linked_out_of_the_scan_root_in_git_is_an_error_and_exclude_is_its_way_out(run_cli, make_repo,
                                                                                                  tmp_path):
    """V1 in git mode: an ignored `__pycache__` link that leaves the scan root is the error `unreadable` (exit 2); `exclude`
    on its path is the way out the message names."""
    outside = write_tree(tmp_path / "outside", {f"util.{TAG_312}.pyc": UNCHECKED})
    repo = make_repo(tmp_path / "repo", {f"{SKILL}/SKILL.md": SKILL_MD, f"{SKILL}/scripts/util.py": SOURCE,
                                         ".gitignore": "__pycache__\n"})
    (repo / SKILL / "scripts" / "__pycache__").symlink_to(outside, target_is_directory=True)
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 2 and own(report) == [], err
    (error,) = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert error["path"] == f"{SKILL}/scripts/__pycache__" and "`exclude`" in error["message"]
    write_tree(repo, {".spellwarden/config.yml": "version: 1\nexclude:\n  - \"**/__pycache__\"\n"})
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 0 and [e for e in report["errors"] if e["code"] == "unreadable"] == [], err


def run_cli_json(run_cli, root: Path, extra: list[str]):
    code, out, err = run_cli(["scan", str(root), "--format", "json", "--no-telemetry", *extra])
    return code, (json.loads(out) if out.startswith("{") else None), out, err


# --- verification r7 AA13 ------------------------------------------------------------------------------------------------------

def _errors(report: dict, code: str) -> list[dict]:
    return [e for e in report["errors"] if e["code"] == code]


def test_aa13_ignored_caches_count_against_the_package_limits(run_cli, make_repo, tmp_path):
    """Verification r7 AA13 (SV2 F9): ignored caches were read after the package limits judged the listed members only, so 1 GiB
    of caches beside a three-file skill ran out of memory. The caches count with the members, files and bytes, judged from the
    listing's sizes before any is read, with limits of their own (a skill that vendors 1,500 Python files and holds their caches
    stays within 1.32.0's limits): past 2,000 caches or 50 MiB of them the skill is the error `package_too_large`."""
    from spellwarden_scan.archive import DEFAULT_LIMITS

    repo = make_repo(tmp_path / "count", {".claude/skills/table-helper/SKILL.md": SKILL_MD,
                                          ".claude/skills/table-helper/scripts/util.py": SOURCE,
                                          ".gitignore": "__pycache__/\n*.pyc\n"})
    write_tree(repo, {f".claude/skills/table-helper/scripts/m{index:04d}.pyc": UNCHECKED[:112]
                      for index in range(DEFAULT_LIMITS.max_files + 1)})
    code, report, _out, err = scan_json(run_cli, repo)
    assert code == 2, err
    (error,) = _errors(report, "package_too_large")
    assert error["path"] == ".claude/skills/table-helper" and "compiled Python caches" in error["message"]
    assert f"{DEFAULT_LIMITS.max_files + 1} files" in error["message"]
    (repo / ".claude/skills/table-helper/scripts/m0000.pyc").unlink()  # 2,000 caches and two files: within the limits
    write_tree(repo, {f".claude/skills/table-helper/docs/n{index:04d}.md": "# Notes\n" for index in range(1500)})
    code, report, _out, err = scan_json(run_cli, repo)
    assert not _errors(report, "package_too_large"), err
    big = make_repo(tmp_path / "bytes", {".claude/skills/table-helper/SKILL.md": SKILL_MD,
                                         ".claude/skills/table-helper/scripts/util.py": SOURCE,
                                         ".gitignore": "__pycache__/\n*.pyc\n"})
    write_tree(big, {f".claude/skills/table-helper/scripts/b{index}.pyc": UNCHECKED[:16] + b"\0" * (9 * 2**20)
                     for index in range(6)})
    code, report, _out, err = scan_json(run_cli, big)
    assert code == 2, err
    assert [e["path"] for e in _errors(report, "package_too_large")] == [".claude/skills/table-helper"]


def test_aa13_a_skill_not_read_before_the_time_limit_is_the_error_time_limit(make_repo, tmp_path):
    """Verification r7 AA13: discovery reads the deadline before each skill; a skill it did not read in time is the item error
    `time_limit` (exit 2), never left out without a word."""
    from spellwarden_cli import discover, files
    from spellwarden_cli.settings import Settings
    from spellwarden_scan.deadline import Deadline

    repo = make_repo(tmp_path / "repo", {".claude/skills/table-helper/SKILL.md": SKILL_MD,
                                         ".claude/skills/other/SKILL.md": SKILL_MD.replace("table-helper", "other")})
    found = discover.discover(files.list_files(str(repo), Settings(), env={}), deadline=Deadline.after(0))
    assert {e.path for e in found.errors if e.code == "time_limit"} >= {".claude/skills/table-helper", ".claude/skills/other"}
    assert not any(item.kind == "skill" for item in found.items)
    found = discover.discover(files.list_files(str(repo), Settings(), env={}), deadline=Deadline.after(3600))
    assert not [e for e in found.errors if e.code == "time_limit"]
