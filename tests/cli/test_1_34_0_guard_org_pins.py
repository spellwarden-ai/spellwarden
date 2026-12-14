"""Engine 1.34.0 (spec 12.2 E6, claim C-H6): `spellwarden guard --org-pins [--report]`. `OrgPinSource` keys by `launch_identity`
and covers `org`, `stale`, `expired`, `absent`, no pin and `invalid`; a launch that differs only in its environment matches;
`SpoolReporter` keeps the line and file caps and `overflow`, opens once per line with `O_APPEND` and mode 0600, and two reporters
writing at once give whole lines. The import graph holds no network module, and no module reads a `SPELLWARDEN_*` variable."""
from __future__ import annotations

import json
import os
import stat
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import org_pins_support as support
import pytest
from conftest import clean_env
from guard_client import PY, SERVER, GuardClient, InProcessGuard, server_module

from spellwarden_scan import guardline, identity
from spellwarden_cli import guardreport, orgpins

ROOT = Path(__file__).resolve().parents[2]
TOOLS = server_module().TOOLS
CHANGED = server_module().CHANGED_TOOLS
COMMAND = ("uvx", "mcp-server-fixture==1.0.0")
LAUNCH = identity.command_identity(COMMAND[0], COMMAND[1:], {}).identity
GENERATED = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
ITEM = ".mcp.json#orders"


def write_pins(directory: Path, *, generated: datetime = GENERATED, tools=TOOLS, launch: str | None = LAUNCH, entries=None) -> Path:
    rows = entries if entries is not None else [{"command_identity": launch + " args=00", "launch_identity": launch,
                                                  "pin": support.pin_item(ITEM, tools), "approved_at": "2026-11-30T09:00:00Z"}]
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / orgpins.FILE_NAME
    path.write_text(json.dumps(support.org_pins_document(generated_at=generated, entries=rows)), encoding="utf-8")
    return path


def source(directory: Path, now: datetime, command=COMMAND) -> orgpins.OrgPinSource:
    return orgpins.OrgPinSource(str(directory), command, now=lambda: now)


# --- the source ---------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("days", "state", "applies"), [(0, "org", True), (13, "org", True), (14, "stale", True),
                                                        (89, "stale", True), (90, "expired", False), (400, "expired", False)])
def test_c_h6_the_states_follow_generated_at_14_days_and_90_days(tmp_path, days, state, applies):
    write_pins(tmp_path)
    pins_source = source(tmp_path, GENERATED + timedelta(days=days, minutes=1) - timedelta(minutes=1 if days in (14, 90) else 0))
    pin = pins_source.pin_for(ITEM)
    assert pins_source.state == state and (pin is not None) is applies


def test_c_h6_no_file_is_absent_and_no_pin_for_the_launch_is_org_with_nothing_found(tmp_path):
    absent = source(tmp_path, GENERATED)
    assert absent.pin_for(ITEM) is None and absent.state == "absent" and absent.file is None
    write_pins(tmp_path, launch="cmd:uvx other-server==2.0.0")
    other = source(tmp_path, GENERATED)
    assert other.pin_for(ITEM) is None and other.state == "org" and other.found is False and other.launch == LAUNCH


def test_c_h6_the_pin_is_found_by_launch_identity_and_an_environment_only_difference_matches(tmp_path):
    write_pins(tmp_path)
    one = source(tmp_path, GENERATED)
    pin = one.pin_for(None)  # the item is not read: the launch is
    assert pin is not None and pin.format == 2 and one.found and one.launch == LAUNCH
    # the guard line cannot carry the environment of the configuration; the same command is the same launch
    with_env = identity.command_identity(COMMAND[0], COMMAND[1:], {"TOKEN": "x"})
    assert with_env.identity != LAUNCH and identity.command_identity(COMMAND[0], COMMAND[1:], {}).identity == LAUNCH


def test_c_h6_a_launch_with_no_identity_has_no_pin(tmp_path):
    write_pins(tmp_path)
    unresolved = source(tmp_path, GENERATED, command=("some-unknown-launcher", "--flag"))
    assert unresolved.pin_for(ITEM) is None and unresolved.launch is None and unresolved.state == "org"


def test_c_h6_two_different_pins_for_one_launch_are_ambiguous_and_none_is_used(tmp_path):
    first = {"command_identity": "a", "launch_identity": LAUNCH, "pin": support.pin_item(ITEM, TOOLS), "approved_at": "t"}
    second = {**first, "command_identity": "b", "pin": support.pin_item(ITEM, CHANGED)}
    write_pins(tmp_path, entries=[first, second])
    ambiguous = source(tmp_path, GENERATED)
    assert ambiguous.pin_for(ITEM) is None and ambiguous.ambiguous is True
    write_pins(tmp_path, entries=[first, {**first, "command_identity": "b"}])  # the same pin twice is one pin
    same = source(tmp_path, GENERATED)
    assert same.pin_for(ITEM) is not None and same.ambiguous is False


@pytest.mark.parametrize("text", ["{not json", "[]", json.dumps({"schema": 2}), json.dumps({"schema": 1, "org": "Acme"}),
                                  json.dumps({**support.org_pins_document(generated_at=GENERATED), "digest": "xyz"}),
                                  json.dumps({**support.org_pins_document(generated_at=GENERATED),
                                              "expires_at": "2026-11-01T00:00:00Z"}),
                                  json.dumps({**support.org_pins_document(generated_at=GENERATED), "pins": [{"pin": {}}]}),
                                  json.dumps({**support.org_pins_document(generated_at=GENERATED), "generated_at": "2026-12-01"})])
def test_c_h6_a_file_that_does_not_parse_or_validate_is_invalid(tmp_path, text):
    (tmp_path / orgpins.FILE_NAME).write_text(text, encoding="utf-8")
    with pytest.raises(orgpins.OrgPinsInvalid, match=orgpins.FILE_NAME):
        source(tmp_path, GENERATED).pin_for(ITEM)


def test_c_h6_a_format_1_pin_or_one_without_definitions_is_invalid(tmp_path):
    bare = {k: v for k, v in support.pin_item(ITEM, TOOLS).items() if k != "definitions"}
    row = {"command_identity": "a", "launch_identity": LAUNCH, "pin": bare, "approved_at": "t"}
    write_pins(tmp_path, entries=[row])
    with pytest.raises(orgpins.OrgPinsInvalid, match="format 2 pin with definitions"):
        source(tmp_path, GENERATED).pin_for(ITEM)


# --- the session --------------------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def launch_is_known(monkeypatch):
    """The fixture server is started by a Python command, which has no launch identity; the session reads the identity of the
    command it starts, so the tests give it one (`COMMAND`'s) without starting anything but the fixture server."""
    real = identity.command_identity

    def fake(command, args, env):
        return real(COMMAND[0], COMMAND[1:], env) if command == PY else real(command, args, env)

    monkeypatch.setattr(orgpins.identity, "command_identity", fake)


def run_session(tmp_path, *words, now=GENERATED, server=("--stdio",)):
    parsed = guardline.parse_guard_args(["--org-pins", *words, "--", PY, "-I", SERVER, *server])
    assert isinstance(parsed, guardline.GuardArgs)
    return InProcessGuard(parsed, cwd=tmp_path, state=str(tmp_path / "state"), now=lambda: now)


def test_c_h6_a_matching_pin_passes_what_is_approved_and_withholds_a_changed_definition(tmp_path):
    write_pins(tmp_path / "state")
    client = run_session(tmp_path, server=("--stdio", "--changed"))
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    names = [tool["name"] for tool in client.request("tools/list")["result"]["tools"]]
    assert names == ["delete_order"] and client.close() == 0
    assert 'withheld tool "read_order" of this MCP server: it differs from the approved definition' in client.stderr
    assert "Ask an administrator of your organisation to approve" in client.stderr and "spellwarden lock --approve" not in client.stderr


def test_c_h6_a_matching_pin_of_a_fresh_file_says_nothing_and_an_unchanged_server_is_untouched(tmp_path):
    write_pins(tmp_path / "state")
    client = run_session(tmp_path)
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    assert [tool["name"] for tool in client.request("tools/list")["result"]["tools"]] == ["read_order", "delete_order"]
    assert client.close() == 0 and client.stderr == ""


def test_c_h6_a_stale_file_still_applies_and_says_how_to_pull_once(tmp_path):
    write_pins(tmp_path / "state")
    client = run_session(tmp_path, now=GENERATED + timedelta(days=20), server=("--stdio", "--changed"))
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    assert [tool["name"] for tool in client.request("tools/list")["result"]["tools"]] == ["delete_order"]  # still enforced
    assert client.close() == 0
    assert client.stderr.count("past their 14 days") == 1 and "spellwarden pins pull --org acme" in client.stderr
    assert "are 20 days old, past their 14 days" in client.stderr and "may be missing" in client.stderr  # r0:F9


def test_c_h6_r0_f9_a_stale_file_without_a_pin_for_the_launch_says_its_age_and_that_a_pin_may_be_missing(tmp_path):
    """C-H6 (r0:F9): when the stale file has no pin for the launch, the guard still says the file is stale, with its age in days,
    beside the line that every definition is withheld: the pin may be one the organisation approved since."""
    write_pins(tmp_path / "state", launch="cmd:uvx other==1.0.0")
    client = run_session(tmp_path, now=GENERATED + timedelta(days=30, hours=5))
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    assert client.request("tools/list")["result"]["tools"] == [] and client.close() == 0
    assert client.stderr.count("are 30 days old, past their 14 days") == 1 and "may be missing" in client.stderr
    assert client.stderr.count("hold no pin for this launch") == 1


@pytest.mark.parametrize(("setup", "words"), [
    ("absent", "there is no organisation pins file at"), ("expired", "are past their 90 days"),
    ("nopin", "hold no pin for this launch")])
def test_c_h6_expired_absent_and_no_pin_start_the_server_with_every_definition_withheld(tmp_path, setup, words):
    now = GENERATED
    if setup == "expired":
        write_pins(tmp_path / "state")
        now = GENERATED + timedelta(days=91)
    elif setup == "nopin":
        write_pins(tmp_path / "state", launch="cmd:uvx other==1.0.0")
    client = run_session(tmp_path, now=now)
    answer = client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                           "clientInfo": {"name": "t", "version": "1"}})
    assert answer["result"]["serverInfo"]["name"] == "spellwarden-fixture"  # the server started
    assert client.request("tools/list")["result"]["tools"] == []
    assert client.close() == 0
    assert words in client.stderr and client.stderr.count(words) == 1


def test_c_h6_an_invalid_file_is_exit_2_before_the_server_starts(tmp_path):
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / orgpins.FILE_NAME).write_text("{not json", encoding="utf-8")
    client = run_session(tmp_path)
    client.thread.join(20)
    assert client.close() == 2
    assert "org-pins.json is not valid JSON; the server was not started" in client.stderr


def test_c_h6_report_writes_one_event_for_each_withheld_definition_and_the_stderr_lines_stay(tmp_path):
    write_pins(tmp_path / "state")
    client = run_session(tmp_path, "--report", "--item", ITEM, server=("--stdio", "--changed"))
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    client.request("tools/list")
    client.request("tools/list")  # the same definitions again: the session writes each event once
    assert client.close() == 0
    lines = (tmp_path / "state" / guardreport.FILE_NAME).read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in lines]
    assert sorted((e["kind"], e["key"], e["reason"]) for e in events) == [
        ("tools", "archive_order", "new"), ("tools", "read_order", "changed")]
    assert all(e["v"] == 1 and e["identity"] == LAUNCH and e["item"] == ITEM and e["pin"] == "org"
               and e["at"] == "2026-12-01T08:00:00Z" for e in events)
    assert 'withheld tool "read_order"' in client.stderr


@pytest.mark.parametrize("setup", ["absent", "expired"])
def test_c_h6_events_written_under_absent_and_expired_carry_the_launch_identity(tmp_path, setup):
    """Spec 12.2 E6: `identity` of an event is the launch identity, also while the pins file is absent or expired."""
    now = GENERATED
    if setup == "expired":
        write_pins(tmp_path / "state")
        now = GENERATED + timedelta(days=91)
    client = run_session(tmp_path, "--report", now=now)
    client.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    client.request("tools/list")
    assert client.close() == 0
    events = [json.loads(line) for line in (tmp_path / "state" / guardreport.FILE_NAME).read_text(encoding="utf-8").splitlines()]
    assert events and all(e["identity"] == LAUNCH and e["pin"] == setup for e in events)


def test_c_h6_without_report_the_guard_writes_nothing_and_without_an_item_the_event_item_is_null(tmp_path):
    write_pins(tmp_path / "state")
    quiet = run_session(tmp_path, server=("--stdio", "--changed"))
    quiet.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    quiet.request("tools/list")
    assert quiet.close() == 0 and not (tmp_path / "state" / guardreport.FILE_NAME).exists()
    loud = run_session(tmp_path, "--report", server=("--stdio", "--changed"))
    loud.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
    loud.request("tools/list")
    assert loud.close() == 0
    events = [json.loads(line) for line in (tmp_path / "state" / guardreport.FILE_NAME).read_text(encoding="utf-8").splitlines()]
    assert events and all(event["item"] is None for event in events)


# The guard as a client starts it, with the account's directory standing in at `sys.argv[1]` (the real lookup reads the password
# database, which a test cannot point elsewhere); every variable comes from the client, as a server entry's `env` block sets them.
GUARD_AS_ACCOUNT = [PY, "-c", "import sys; from spellwarden_cli import statedir; base = sys.argv[1]; "
                    "statedir.account_home = lambda: base; statedir.roaming_app_data = lambda: base; "
                    "from spellwarden_cli.guard import main; sys.exit(main(sys.argv[2:]))"]


def account_pins(account: Path) -> Path:
    return account / "spellwarden" if sys.platform == "win32" else account / ".config" / "spellwarden"


@pytest.mark.skipif(sys.platform == "win32", reason="a program found on PATH is a shell script here")
def test_c_h6_s_h3_the_process_reads_the_pins_of_the_account_and_ignores_the_variables_a_server_entry_can_set(tmp_path):
    """C-H6 (S-H3, spec 24 E6 amended): no `SPELLWARDEN_*` variable is set or needed, a launcher on PATH is started, and the pins
    are the account's, whatever `XDG_CONFIG_HOME`, `APPDATA`, `HOME` and `USERPROFILE` say: here they point into the project at a
    file that does not validate, which would end the guard with exit 2. A file of the account's that is not valid JSON does."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    launcher = bin_dir / "uvx"
    launcher.write_text(f"#!{PY}\nimport os, sys\nos.execv({PY!r}, [{PY!r}, '-I', {SERVER!r}, '--stdio'])\n", encoding="utf-8")
    launcher.chmod(0o755)
    account, project = tmp_path / "account", tmp_path / "project"
    write_pins(account_pins(account), generated=datetime.now(UTC) - timedelta(days=1))
    planted = project / ".cfg"
    for directory in (planted / "spellwarden", planted / ".config" / "spellwarden"):
        directory.mkdir(parents=True)
        (directory / orgpins.FILE_NAME).write_text("{planted", encoding="utf-8")
    env = clean_env({"XDG_CONFIG_HOME": str(planted), "APPDATA": str(planted), "HOME": str(planted), "USERPROFILE": str(planted),
                     "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"})
    client = GuardClient([*GUARD_AS_ACCOUNT, str(account), "--org-pins", "--report", "--", *COMMAND], cwd=project, env=env)
    client.initialize()
    assert [tool["name"] for tool in client.request("tools/list")["result"]["tools"]] == ["read_order", "delete_order"]
    assert client.close() == 0 and client.stderr == ""
    (account_pins(account) / orgpins.FILE_NAME).write_text("{bad", encoding="utf-8")
    broken = GuardClient([*GUARD_AS_ACCOUNT, str(account), "--org-pins", "--", *COMMAND], cwd=project, env=env)
    assert broken.close() == 2 and "not valid JSON; the server was not started" in broken.stderr


def test_c_h6_s_h3_a_pins_directory_inside_the_working_directory_is_refused_before_the_server_starts(tmp_path):
    """S-H3: a guard started in a directory that holds the account's pins directory (a project inside the configuration
    directory, or one a link leads the configuration into) refuses with exit 2; one started in the account's directory or above
    it (as a client that starts its servers in the home directory or the root) is not refused."""
    account = tmp_path / "account"
    pins_dir = account_pins(account)
    write_pins(pins_dir, generated=datetime.now(UTC) - timedelta(days=1))
    inside = GuardClient([*GUARD_AS_ACCOUNT, str(account), "--org-pins", "--", PY, "-I", SERVER, "--stdio"], cwd=pins_dir, env=clean_env())
    assert inside.close() == 2
    assert "is inside the working directory" in inside.stderr and "the server was not started" in inside.stderr
    from spellwarden_cli import statedir

    base = str(account)
    assert statedir.inside_working_directory(str(pins_dir), str(pins_dir), base)
    if pins_dir.parent != account:  # `<home>/.config`, a directory between the account's and the pins'
        assert statedir.inside_working_directory(str(pins_dir), str(pins_dir.parent), base)
    assert not statedir.inside_working_directory(str(pins_dir), base, base)  # the home directory
    assert not statedir.inside_working_directory(str(pins_dir), str(tmp_path), base)  # above it
    assert not statedir.inside_working_directory(str(pins_dir), os.path.abspath(os.sep), base)  # the root
    assert not statedir.inside_working_directory(str(pins_dir), str(tmp_path / "elsewhere"), base)
    if sys.platform != "win32":  # a project the configuration directory is a link into
        project = tmp_path / "dotfiles"
        (project / "config").mkdir(parents=True)
        linked = tmp_path / "linked"
        (linked).mkdir()
        (linked / ".config").symlink_to(project / "config", target_is_directory=True)
        assert statedir.inside_working_directory(str(linked / ".config" / "spellwarden"), str(project), str(linked))


@pytest.mark.skipif(sys.platform == "win32", reason="the password database is POSIX's")
def test_c_h6_s_h3_the_real_lookup_reads_the_password_database_and_never_home(monkeypatch, tmp_path, account_stand_in):
    """S-H3: `statedir.account_home` is the password database's home of the real user; `HOME` and `XDG_CONFIG_HOME` change
    nothing, so the organisation directory is `<that home>/.config/spellwarden` (macOS: `Library/Application Support`)."""
    import pwd

    from spellwarden_cli import statedir

    monkeypatch.setattr(statedir, "account_home", account_stand_in.account_home)  # the lookup as shipped
    expected = pwd.getpwuid(os.getuid()).pw_dir
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert statedir.account_home() == expected
    assert statedir.org_directory("linux") == os.path.join(expected, ".config", "spellwarden")
    assert statedir.org_directory("darwin") == os.path.join(expected, "Library", "Application Support", "spellwarden")

    def missing(uid):
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", missing)
    assert statedir.account_home() is None
    directory, refusal = statedir.org_state("linux", str(tmp_path))
    assert directory is None and "cannot be found" in refusal


@pytest.mark.skipif(sys.platform != "win32", reason="the known folder is Windows'")
def test_c_h6_s_h3_the_real_lookup_reads_the_roaming_known_folder_and_never_appdata(monkeypatch, tmp_path, account_stand_in):
    """S-H3: on Windows `statedir.roaming_app_data` is `SHGetKnownFolderPath(FOLDERID_RoamingAppData)`; `APPDATA` changes
    nothing."""
    from spellwarden_cli import statedir

    monkeypatch.setattr(statedir, "roaming_app_data", account_stand_in.roaming_app_data)  # the lookup as shipped
    before = statedir.roaming_app_data()
    assert before is not None and os.path.isabs(before)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert statedir.roaming_app_data() == before and statedir.org_directory("win32") == os.path.join(before, "spellwarden")


# --- the spool ----------------------------------------------------------------------------------------------------------------------

class Quiet:
    def started(self, *_args): ...
    def withheld(self, *_args): ...
    def withheld_more(self, *_args): ...
    def dropped(self, *_args): ...
    def fatal(self, *_args): ...


def reporter(directory: Path, **more) -> guardreport.SpoolReporter:
    return guardreport.SpoolReporter(Quiet(), str(directory), identity=more.pop("identity", LAUNCH), item=more.pop("item", ITEM),
                                     pin_state=more.pop("pin_state", "org"), now=lambda: GENERATED)


def test_c_h6_a_line_is_at_most_1_kib_and_a_key_through_escape_terminal_at_200(tmp_path):
    spool = reporter(tmp_path, identity="cmd:" + "i" * 700, item="x" * 600)
    spool.withheld(ITEM, "tools", "k" * 500 + "\x1b[31m", "new")
    spool.withheld(ITEM, "tools", "é" * 300, "new")
    spool.withheld(ITEM, "tools", "\x1b[2Jname", "changed")
    lines = (tmp_path / guardreport.FILE_NAME).read_bytes().splitlines(keepends=True)
    assert len(lines) == 3 and all(len(line) <= guardreport.LINE_MAX and line.endswith(b"\n") for line in lines)
    events = [json.loads(line) for line in lines]
    assert all(len(event["key"]) <= guardreport.KEY_MAX for event in events)
    assert b"\x1b" not in b"".join(lines)  # no control character reaches the file, whatever the key held


def test_c_h6_the_file_is_capped_at_2_mib_then_one_overflow_line_with_the_count(tmp_path):
    path = tmp_path / guardreport.FILE_NAME
    path.write_bytes(b"x" * (guardreport.FILE_MAX - 10) + b"\n")
    first = reporter(tmp_path)
    first.withheld(ITEM, "tools", "a", "new")  # fits: the file is under the cap when it is looked at
    for number in range(5):
        first.withheld(ITEM, "tools", f"over-{number}", "new")  # now at or over the cap: dropped, counted
    first.finish()
    second = reporter(tmp_path)  # another session finds the same state: the file already ends with an overflow line
    second.withheld(ITEM, "tools", "b", "new")
    second.finish()
    last = path.read_bytes().rstrip(b"\n").rsplit(b"\n", 1)
    assert json.loads(last[-1]) == {"v": 1, "at": "2026-12-01T08:00:00Z", "kind": "overflow", "count": 5}
    assert path.read_bytes().count(b'"kind":"overflow"') == 1 and path.stat().st_size < guardreport.FILE_MAX + 4096


def test_c_h6_each_line_is_one_o_append_open_with_mode_0600_and_one_write(tmp_path, monkeypatch):
    calls: list[tuple] = []
    real_open, real_write, real_close = os.open, os.write, os.close
    path = str(tmp_path / guardreport.FILE_NAME)

    def spy_open(name, flags, mode=0o777, **kwargs):
        if name == path:
            calls.append(("open", flags & os.O_APPEND != 0, mode))
        return real_open(name, flags, mode, **kwargs)

    def spy_write(fd, data):
        calls.append(("write", len(data)))
        return real_write(fd, data)

    def spy_close(fd):
        calls.append(("close",))
        return real_close(fd)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "write", spy_write)
    monkeypatch.setattr(os, "close", spy_close)
    spool = reporter(tmp_path)
    spool.withheld(ITEM, "tools", "a", "new")
    spool.withheld(ITEM, "tools", "b", "new")
    monkeypatch.undo()
    kinds = [call[0] for call in calls if call[0] in ("open", "write")]
    assert kinds == ["open", "write", "open", "write"] and all(call[1] is True and call[2] == 0o600 for call in calls if call[0] == "open")
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_c_h6_two_reporters_writing_at_once_give_whole_lines(tmp_path):
    def burst(tag: str) -> None:
        spool = reporter(tmp_path, identity=f"cmd:{tag}")
        for number in range(300):
            spool.withheld(ITEM, "tools", f"{tag}-{number}-" + "z" * 150, "new")

    threads = [threading.Thread(target=burst, args=(tag,)) for tag in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = (tmp_path / guardreport.FILE_NAME).read_bytes().splitlines()
    assert len(lines) == 600 and all(json.loads(line)["v"] == 1 for line in lines)


def test_c_h6_a_spool_that_cannot_be_written_never_stops_the_session(tmp_path):
    blocker = tmp_path / "state"
    blocker.write_text("a file where the directory should be", encoding="utf-8")
    spool = guardreport.SpoolReporter(Quiet(), str(blocker), identity=LAUNCH, item=None, pin_state="absent", now=lambda: GENERATED)
    spool.withheld(ITEM, "tools", "a", "new")
    spool.withheld(ITEM, "tools", "b", "new")
    spool.finish()
    assert blocker.read_text(encoding="utf-8") == "a file where the directory should be"


# --- the import graph (claims S5 and B12, extended) -----------------------------------------------------------------------------------

def test_c_h6_the_new_modules_read_no_spellwarden_variable_and_the_guard_names_none():
    for name in ("orgpins", "guardreport", "statedir", "guard"):
        text = (ROOT / "src" / "spellwarden_cli" / f"{name}.py").read_text(encoding="utf-8")
        assert "SPELLWARDEN_" not in text.replace("`SPELLWARDEN_*`", ""), name
        assert "os.environ" not in text.replace("os.environ, os.path", ""), name


WRITER = """
import sys
from spellwarden_cli import guardreport
reporter = guardreport.SpoolReporter(None, sys.argv[1], identity="cmd:writer", item=None, pin_state="org")
for number in range(int(sys.argv[3])):
    line = guardreport.line_of({"v": 1, "at": "2026-12-14T10:00:00Z", "identity": "cmd:writer", "item": None, "kind": "tools",
                                "key": sys.argv[2] + ":" + str(number) + ":" + "k" * 800, "reason": "changed", "pin": "org"})
    assert reporter._write(line), number
"""


def test_c_h6_r0_f7_concurrent_guards_append_whole_lines_that_never_mix(tmp_path):
    """C-H6 (r0:F7): several guard processes append to one events file at once. POSIX appends atomically; on Windows the C
    runtime's `O_APPEND` is a seek and a write, so the reporter writes under a lock (this test runs on the Windows CI job): every
    line of every writer is in the file once, whole, and parses."""
    import subprocess

    writers, lines = 6, 150  # about 0.8 MiB of lines of about 900 bytes, under the 2 MiB of the file
    directory = tmp_path / "state"
    running = [subprocess.Popen([sys.executable, "-c", WRITER, str(directory), f"w{n}", str(lines)]) for n in range(writers)]
    assert [process.wait(timeout=120) for process in running] == [0] * writers
    keys = [json.loads(line)["key"].rsplit(":", 1)[0] for line in
            (directory / guardreport.FILE_NAME).read_bytes().decode("utf-8").split("\n") if line]
    assert sorted(keys) == sorted(f"w{n}:{number}" for n in range(writers) for number in range(lines))
