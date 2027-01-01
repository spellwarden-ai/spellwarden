"""2.3.0: a folder with a link to another computer is not scanned on Windows, and nothing follows the link (`spellwarden_cli.distant_links`). The
decision is made on texts, so it is tested on every system, with `sys.platform` set to that of Windows."""
from __future__ import annotations

import argparse
import builtins
import json
import ntpath
import os
import sys

import pytest

from spellwarden_cli import ci, commands, distant_links, files, hashcmd, main, paths, userscan

HERE = "C:\\work\\repo\\docs\\a.md"


@pytest.mark.parametrize("target, away", [
    ("\\\\server\\share", True), ("\\\\server\\share\\a.md", True), ("//server/share/a.md", True), ("\\\\?\\UNC\\server\\share\\a.md", True), ("\\\\?\\unc\\server\\share", True),
    ("\\\\server@SSL\\DavWWWRoot\\a", True), ("\\\\127.0.0.1\\c$", True), ("\\\\.\\pipe\\name", True), ("\\\\?\\GLOBALROOT\\Device\\Mup\\server\\share", True),
    ("////server/share/a", True), ("\\\\\\server\\share", True), ("\\\\?\\UNC\\\\\\server\\share", True), ("\\\\server", True), ("\\\\", True), ("\\\\?\\UNC", True),
    ("\\??\\UNC\\server\\share", True), ("\\Device\\Mup\\server\\share", True), ("\\GLOBAL??\\UNC\\server\\share", True), ("\\\\.\\UNC\\server\\share", True),
    ("\\\\?\\C:\\..\\UNC\\server\\share", True), ("\\\\.\\C:\\a\\..\\..\\UNC\\server\\share", True), ("//./C:/../UNC/server/share", True), ("\\\\?\\C:x\\..", True), ("\\\\?\\C:x", True),
    ("\\\\?\\C:", False), ("\\\\?\\C:\\..a\\b", False), ("\\Devices\\a", False), ("\\\\.\\C:\\a.md", False), ("\\Sessions\\0\\DosDevices\\1\\Global\\UNC\\s\\t", True), ("\\SystemRoot\\x", True), ("\\\\.\\C:\\.. \\UNC\\s\\t", True), ("a.md", False), ("..\\..\\a.md", False), ("../a.md", False), ("\\a.md", False), ("/etc/hosts", False), ("D:\\a.md", False), ("D:a.md", False), ("\\\\?\\C:\\a.md", False),
    ("\\\\?\\Volume{0a1b2c3d-0000-0000-0000-100000000000}\\a", False), ("", False)])
def test_where_a_link_leads(target, away):
    assert distant_links.leads_away(target, HERE) is away


def test_a_folder_on_a_share_may_link_within_it():
    place = "\\\\Server\\Work\\repo\\a.md"
    for target, away in (("\\\\server\\work\\b.md", False), ("\\\\?\\UNC\\server\\work\\b.md", False), ("//SERVER/work/b.md", False), ("\\\\server\\other\\b.md", True), ("\\\\other\\work\\b.md", True)):
        assert distant_links.leads_away(target, place) is away, target
    for target in ("//?/UNC/server/work/../../other/share/b.md", "\\\\?\\UNC\\server\\work\\..\\..\\other\\share"):  # a `..` that can lead to another one
        assert distant_links.leads_away(target, place), target


@pytest.fixture
def _windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "skills" / "a" / "node_modules" / "x").mkdir(parents=True)
    (root / "skills" / "a" / "SKILL.md").write_text("---\nname: a\ndescription: Formats a table.\n---\nFormat the table.\n", encoding="utf-8")
    return root


def link(place, target):
    try:
        os.symlink(target, place, target_is_directory=target == AWAY)  # else Windows asks the other computer what it is
    except OSError:
        if os.environ.get("CI"):
            raise
        pytest.skip("this system makes no symbolic links")


AWAY = "\\\\server.invalid\\share\\a"


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("where", ["a", ".git", "skills/a/SKILL.txt", "skills/a/node_modules/x/index.js", ".spellwarden"])
def test_a_link_anywhere_in_the_folder_is_found(repo, where):
    assert distant_links.found_in(str(repo)) is None
    link(repo / where, AWAY)
    assert distant_links.found_in(str(repo)) == where


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("where", ["beside", "skills/a/node_modules", "skills/a/.venv", ".git", "skills/a/node_modules/x/kit"])
def test_a_folder_behind_a_link_out_of_the_scanned_one_is_gone_through(repo, tmp_path, where):
    """Readers of the scan list some of these, and a listing asks each link what it is."""
    (tmp_path / "beside" / "b").mkdir(parents=True)
    (tmp_path / "further").mkdir()
    place = repo / where
    if where.endswith("node_modules"):
        (place / "x").rmdir()
        place.rmdir()
    link(place, str(tmp_path / "beside"))
    link(repo / "loop", ".")
    link(repo / "round", "round")
    link(tmp_path / "beside" / "back", str(tmp_path / "beside"))
    link(tmp_path / "beside" / "b" / "on", str(tmp_path / "further"))
    assert distant_links.found_in(str(repo)) is None
    link(tmp_path / "further" / "kit", AWAY)
    found = distant_links.found_in(str(repo))
    assert found is not None and found.endswith("b/on/kit")


@pytest.mark.usefixtures("_windows")
def test_more_names_behind_a_link_than_can_be_looked_at_count_as_leading_there(repo, tmp_path, monkeypatch):
    (tmp_path / "beside").mkdir()
    for number in range(20):
        (tmp_path / "beside" / str(number)).touch()
        (repo / str(number)).touch()
    link(repo / "far", str(tmp_path / "beside"))
    monkeypatch.setattr(distant_links, "NAMES_OUTSIDE", 20)
    assert distant_links.found_in(str(repo)) is None
    (tmp_path / "beside" / "one more").touch()
    assert distant_links.found_in(str(repo)) == "far"


@pytest.mark.usefixtures("_windows")
def test_a_git_of_a_folder_above_is_not_followed(repo):
    link(repo / ".git", AWAY)
    assert distant_links.found_in(str(repo / "skills" / "a")) == "../../.git"


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("words", [
    "scan skills --format json --output away/out.json", "scan . --format json --output away/out.json", "scan skills --config away/c.yml",
    "scan skills --baseline ../away/b.yml", "scan skills --osv-db away", "scan skills --osv-cache=away/c", "scan skills --save-attestations away",
    "scan skills --analyze-cache away", "scan skills --advisories-cache away", "scan --user --format json --output away/out.json",
    "verify skills --attestations away", "verify skills --keys away/k.json", "verify skills --trusted-statement away/s",
    "verify skills --format json --output away/v.json", "hash skills/a --write away/h", "baseline review skills --report away/r.json",
    "baseline list skills --osv-db away", "ci comment --provider github --body away/b.md", "otel normalise away/t.json", "osv download away"])
def test_no_command_reads_or_writes_behind_such_a_link(repo, monkeypatch, capsys, words):
    """The link lies beside the scanned folder, where a look through that folder does not come."""
    link(repo / "away", AWAY)
    monkeypatch.chdir(repo)
    for name in ("open", "makedirs", "mkdir"):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda path, *a, _real=real, **k: pytest.fail(f"followed {path}") if "away" in str(path) else _real(path, *a, **k))
    assert main.main(words.split()) == 2
    assert "away" in capsys.readouterr().err


@pytest.mark.usefixtures("_windows")
def test_the_variable_for_the_database_is_asked_too(repo, monkeypatch, capsys):
    link(repo / "away", AWAY)
    monkeypatch.chdir(repo)
    monkeypatch.setenv("SPELLWARDEN_OSV_DB", "away/db")
    assert main.main(["scan", "skills", "--no-telemetry"]) == 2
    assert "SPELLWARDEN_OSV_DB lies behind a link" in capsys.readouterr().err


@pytest.mark.usefixtures("_windows")
def test_a_file_behind_such_a_link_is_not_opened(repo, monkeypatch):
    link(repo / "a", AWAY)
    monkeypatch.setattr(os, "open", lambda path, *_a, **_k: pytest.fail(f"opened {path}"))
    with pytest.raises(paths.UnsafePath):
        paths._open_checked(str(repo), "a/lock.json")


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("name", ["config", "index", "objects", "refs", "info", "info/exclude", "commondir", "hooks/x"])
def test_a_link_in_the_git_folder_above_the_scanned_one_is_found(repo, name):
    (repo / ".git" / name).parent.mkdir(parents=True, exist_ok=True)
    assert distant_links.found_in(str(repo / "skills")) is None
    link(repo / ".git" / name, AWAY)
    assert distant_links.found_in(str(repo / "skills")) == f"../.git/{name}"
    assert distant_links.found_in(str(repo)) == f".git/{name}"


@pytest.mark.usefixtures("_windows")
def test_the_options_that_are_asked_for(repo, monkeypatch):
    """A new option is asked for unless `NO_PATHS` names it; one that is a path may not stand there."""
    named, parsers = set(), [main.build_parser()]
    while parsers:
        for action in parsers.pop()._actions:
            if isinstance(action, argparse._SubParsersAction):
                parsers.extend(action.choices.values())
                named.add(action.dest)
            elif action.nargs != 0 and action.type is None:
                named.add(action.dest)
    assert named - distant_links.NO_PATHS == {
        "path", "output", "config", "baseline", "osv_db", "osv_cache", "save_attestations", "analyze_cache", "advisories_cache",
        "attestations", "trusted_statement", "keys", "write", "report", "body", "directory", "finding_path"}
    for name in ("scan", "high", "json", "Team"):
        link(repo / name, AWAY)
    monkeypatch.chdir(repo)
    args = main.build_parser().parse_args(["scan", "skills", "--fail-on", "high", "--format", "json", "--output", "o.json", "--model", "Team"])
    assert distant_links.named_in(args, {}) is None


@pytest.mark.usefixtures("_windows")
def test_a_wave_sign_is_a_name_like_any_other(repo, monkeypatch, capsys):
    link(repo / "~", AWAY)  # no command reads it as the home folder
    monkeypatch.chdir(repo)
    assert main.main(["scan", "skills", "--format", "json", "--output", "~/out.json"]) == 2
    assert "~/out.json lies behind a link" in capsys.readouterr().err


@pytest.mark.usefixtures("_windows")
def test_a_request_body_behind_such_a_link_is_not_opened(repo, monkeypatch):
    link(repo / "away", AWAY)
    real = builtins.open
    monkeypatch.setattr(builtins, "open", lambda path, *a, **k: pytest.fail(f"opened {path}") if "away" in str(path) else real(path, *a, **k))
    assert main.main(["otel", "normalise", str(repo / "away" / "t.json")]) == 2


@pytest.mark.usefixtures("_windows")
def test_the_lock_file_a_guard_line_names_is_not_followed(repo, monkeypatch):
    link(repo / "away", AWAY)
    monkeypatch.setattr(os.path, "realpath", lambda path, **_k: pytest.fail(f"followed {path}"))
    with pytest.raises(paths.UnsafePath):
        paths._open_checked(str(repo / "away"), "lock.json")


@pytest.mark.usefixtures("_windows")
def test_a_folder_of_programs_behind_such_a_link_is_left_out(repo, tmp_path):
    (tmp_path / "bin").mkdir()
    link(repo / "bin", AWAY)
    assert files._outside(os.pathsep.join([str(repo / "bin"), str(tmp_path / "bin")]), str(repo / "skills")) == [str(tmp_path / "bin")]


def test_above_a_share_is_another_one(monkeypatch):
    monkeypatch.setattr(os.path, "splitdrive", ntpath.splitdrive)
    monkeypatch.setattr(os, "sep", "\\")
    assert distant_links._above("\\\\server\\work\\a") == "\\\\server\\work\\" and distant_links._above("C:\\") == "C:\\"
    with pytest.raises(distant_links._Away):
        distant_links._above("\\\\server\\work\\")


@pytest.mark.usefixtures("_windows")
def test_each_name_is_asked_for_once(repo, monkeypatch):
    """Counted, not timed: links into a long row, each by a long way round, and folders in each other with a link to them all."""
    asked, real = [], distant_links.is_link
    monkeypatch.setattr(distant_links, "is_link", lambda place: asked.append(place) or real(place))
    (repo / "row").mkdir()
    (repo / "row" / "end").mkdir()
    for number in range(50):
        link(repo / "row" / str(number), str(number + 1) if number < 49 else "end")

    def count(number):
        top = repo / f"links{number}"
        top.mkdir()
        nested = top
        for each in range(number):
            link(top / f"l{each}", "../row/end/../" * 20 + "0")
            if each < 100:
                nested = nested / "n"
                nested.mkdir()
                link(nested / "here", ".")
        asked.clear()
        assert distant_links.found_in(str(top)) is None
        return len(asked)

    few, many = count(200), count(800)
    assert many < 5 * few and many < 20_000


@pytest.mark.usefixtures("_windows")
def test_a_link_that_cannot_be_read_counts_as_leading_there(repo, monkeypatch):
    link(repo / "a", "b")
    monkeypatch.setattr(os, "readlink", lambda _place: (_ for _ in ()).throw(PermissionError(13, "no")))
    assert distant_links.found_in(str(repo)) == "a"


@pytest.mark.skipif(sys.platform != "win32", reason="names and junctions of Windows")
@pytest.mark.parametrize("name", ["x ", "x.", "nul", "n" * 120 + "\\" + "n" * 120])
def test_a_name_that_the_usual_calls_change_is_asked_for_as_it_is(repo, name):
    (repo / "x").mkdir()
    literal = "\\\\?\\" + str(repo) + "\\"
    at = literal
    for part in name.split("\\")[:-1]:
        at += part + "\\"
        os.mkdir(at)
    link(literal + name, AWAY)
    link(repo / "l", name)
    assert distant_links.found_in(str(repo)) is not None
    assert distant_links._followed_away(str(repo / "l"))


@pytest.mark.skipif(sys.platform != "win32", reason="names and junctions of Windows")
def test_a_junction_is_gone_through(repo, tmp_path):
    import _winapi

    (tmp_path / "beside").mkdir()
    _winapi.CreateJunction(str(tmp_path / "beside"), str(repo / "j"))
    assert distant_links.is_link(str(repo / "j")) and distant_links.found_in(str(repo)) is None
    link(tmp_path / "beside" / "a", AWAY)
    assert distant_links.found_in(str(repo)) == "j/a"
    link(repo / "l", "j\\a")
    assert distant_links._followed_away(str(repo / "l"))


@pytest.mark.usefixtures("_windows")
def test_an_installed_junction_that_comes_to_one_is_not_entered(tmp_path, monkeypatch):
    """`lstat` calls a junction no link; a plain folder plays one here."""
    (tmp_path / "skills" / "a").mkdir(parents=True)
    home = userscan._Home.__new__(userscan._Home)
    home.errors, home.notices = [], []
    place = str(tmp_path / "skills")
    assert home.step(place, "a", "~/skills/a") == os.path.join(place, "a") and not home.errors
    monkeypatch.setattr(distant_links, "_followed_away", lambda path: path.endswith("a"))
    assert home.step(place, "a", "~/skills/a") is None
    assert [error.code for error in home.errors] == ["unreadable"]


@pytest.mark.usefixtures("_windows")
def test_a_path_that_a_file_names_can_name_the_other_computer_itself(tmp_path):
    link(tmp_path / "a", AWAY)
    assert distant_links.named_away("//server.invalid/share/a", str(tmp_path)) and distant_links.named_away(str(tmp_path / "a" / "b"), str(tmp_path))
    assert not distant_links.named_away(str(tmp_path / "b"), str(tmp_path))


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("target", ["../beside/a", "../beside/a/b.md", "./../beside/../beside/a", "../way/a", "../beside/b"])
def test_a_link_that_comes_to_one_by_others_is_found(repo, tmp_path, target):
    (tmp_path / "beside").mkdir()
    link(tmp_path / "beside" / "a", AWAY)
    link(tmp_path / "beside" / "b", "a")
    link(tmp_path / "way", "beside")
    link(repo / "first", target)
    assert distant_links.found_in(str(repo)) == "first"


@pytest.mark.usefixtures("_windows")
def test_a_scanned_folder_that_is_such_a_link_is_not_followed(repo, monkeypatch):
    link(repo / "away", AWAY)
    for name in ("isdir", "isfile", "exists", "realpath"):
        asked = getattr(os.path, name)
        monkeypatch.setattr(os.path, name, lambda path, *a, _asked=asked, **k: pytest.fail(f"followed {path}") if str(path).startswith(str(repo / "away")) else _asked(path, *a, **k))
    for path in (repo / "away", repo / "away" / "skills"):
        assert distant_links.found_in(str(path)) == "."
        assert distant_links.MESSAGE in hashcmd.package_hash(str(path)).reason
        with pytest.raises(commands.CommandError, match="another computer"):
            commands.scan_root(str(path))


@pytest.mark.usefixtures("_windows")
def test_a_link_out_of_the_home_is_asked_for_without_following_one_behind_it(tmp_path, monkeypatch):
    home, out = tmp_path / "home", tmp_path / "out"
    (home / ".claude" / "skills").mkdir(parents=True)
    out.mkdir()
    link(out / "SKILL.md", AWAY)
    link(home / ".claude" / "skills" / "a", str(out))
    for name in ("isdir", "isfile", "exists", "realpath"):
        asked = getattr(os.path, name)
        monkeypatch.setattr(os.path, name, lambda path, *a, _asked=asked, **k: pytest.fail(f"followed {path}") if str(path).endswith("SKILL.md") and str(path).startswith(str(out)) else _asked(path, *a, **k))
    errors = userscan.discover_home(str(home), "linux", {}).found.errors
    assert {(error.code, error.path) for error in errors} == {("unreadable", "~/.claude/skills/a")}


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("number, found", [(60, None), (70, "l0"), (500, "l0")])
def test_a_long_row_of_links_counts_as_leading_there(tmp_path, number, found):
    """Behind more links than Windows follows nobody looks: the row could end anywhere."""
    (tmp_path / "scanned").mkdir()
    link(tmp_path / "scanned" / "l0", "../l1")
    for at in range(1, number):
        link(tmp_path / f"l{at}", f"l{at + 1}")
    (tmp_path / f"l{number}").write_text("", encoding="utf-8")
    assert distant_links.found_in(str(tmp_path / "scanned")) == found


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("target", ["round", "./round", "other", "round/a", "../repo/round"])
def test_links_that_go_round(repo, target):
    """One that comes back to the same place leads nowhere; one that grows with each round is not followed to its end."""
    link(repo / "round", target)
    link(repo / "other", "round")
    assert distant_links.found_in(str(repo)) is None


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("where", [".spellwarden", ".spellwarden/lock.json", "."])
def test_the_job_of_gitlab_does_not_follow_one_either(tmp_path, where, monkeypatch):
    place = tmp_path / "project" if where == "." else tmp_path / "project" / where
    place.parent.mkdir(parents=True, exist_ok=True)
    link(place, AWAY)
    for name in ("isdir", "isfile", "exists", "realpath"):
        asked = getattr(os.path, name)
        monkeypatch.setattr(os.path, name, lambda path, *a, _asked=asked, **k: pytest.fail(f"followed {path}") if str(path).startswith(str(place)) else _asked(path, *a, **k))
    env = {"SW_PATH": str(tmp_path / "project"), "SW_FAIL_ON": "high", "SW_LOCKED": "auto", "SW_PROBE": "false", "SW_PROBE_PRIVATE": "false", "SW_COMMENT": "false", "SW_TELEMETRY": "false"}
    argv, problems, *_rest = ci.gitlab_argv(env)
    assert not problems and "--locked" not in argv
    assert "another computer" in ci._not_the_commits(str(tmp_path / "project"), {"CI_COMMIT_SHA": "0" * 40})


@pytest.mark.skipif(sys.platform == "win32", reason="the other systems")
def test_nothing_is_done_on_other_systems(repo, monkeypatch):
    link(repo / "a", AWAY)
    monkeypatch.setattr(distant_links, "_below", lambda _root: pytest.fail("the folder was gone through"))
    assert distant_links.found_in(str(repo)) is None


@pytest.mark.usefixtures("_windows")
def test_a_scan_ends_before_anything_else_looks_into_the_folder(repo, monkeypatch, capsys):
    link(repo / "skills" / "a" / "notes.md", AWAY)
    for module, name in ((ci, "detect"), (ci, "scan_scope"), (files, "list_files"), (main, "load_settings")):
        monkeypatch.setattr(module, name, lambda *_a, **_k: pytest.fail("the folder was looked into"))
    assert main.main(["scan", str(repo), "--format", "json", "--no-telemetry"]) == 2
    (error,) = json.loads(capsys.readouterr().out)["errors"]
    assert (error["code"], error["path"], error["message"]) == ("unsafe_path", "skills/a/notes.md", distant_links.MESSAGE)


@pytest.mark.usefixtures("_windows")
def test_the_other_commands_refuse_such_a_folder(repo):
    link(repo / "skills" / "a" / "notes.md", AWAY)
    with pytest.raises(commands.CommandError, match="skills/a/notes.md: leads to another computer"):
        commands.scan_root(str(repo))
    hashed = hashcmd.package_hash(str(repo / "skills" / "a"))
    assert hashed.digest is None and hashed.reason.startswith("notes.md: leads to another computer")


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("name", ["SKILL.md", "notes.md"])
def test_an_installed_skill_with_such_a_link_is_not_read_and_the_others_are(tmp_path, name):
    skills = tmp_path / ".claude" / "skills"
    for skill in ("a", "b"):
        (skills / skill).mkdir(parents=True)
        if (skill, name) != ("a", "SKILL.md"):
            (skills / skill / "SKILL.md").write_text(f"---\nname: {skill}\ndescription: Formats a table.\n---\nFormat it.\n", encoding="utf-8")
    link(skills / "a" / name, AWAY)
    discovered = userscan.discover_home(str(tmp_path), "linux", {})
    assert [item.path for item in discovered.found.items if item.kind == "skill"] == ["~/.claude/skills/b"]
    assert [(error.code, error.path, error.message) for error in discovered.found.errors] == [("unreadable", f"~/.claude/skills/a/{name}", distant_links.MESSAGE)]


@pytest.mark.usefixtures("_windows")
@pytest.mark.parametrize("where", [".claude/skills/a", ".claude/agents/a.md", ".claude/agents/below", ".claude/settings.json", ".claude/commands"])
def test_an_installed_entry_that_is_such_a_link_is_an_error_and_not_followed(tmp_path, where, monkeypatch):
    (tmp_path / where).parent.mkdir(parents=True)
    link(tmp_path / where, AWAY)
    for name in ("isdir", "isfile", "exists", "realpath"):
        asked = getattr(os.path, name)
        monkeypatch.setattr(os.path, name, lambda path, *a, _asked=asked, **k: pytest.fail(f"followed {path}") if str(path).startswith(str(tmp_path / where)) else _asked(path, *a, **k))
    discovered = userscan.discover_home(str(tmp_path), "linux", {})
    assert {(error.code, error.path, error.message) for error in discovered.found.errors} == {("unreadable", f"~/{where}", distant_links.MESSAGE)}
