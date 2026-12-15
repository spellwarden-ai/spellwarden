"""Engine 1.34.0 (spec 12.2 E7, claim C-H7): `spellwarden pins pull --org SLUG` and the `guard` block of `scan --user --upload`.
The pull validates before it writes (organisation, ordered times, digest = SHA-256 of the JCS of `pins`), writes atomically with
mode 0600, treats 403, 404 and 429 as a notice that keeps the old file, and records that the server serves pins. The upload
sends the block only after a pull, folds and aggregates the guard events (torn lines counted, newest 500 kept, `events_total`),
recomputes `pins.digest` from the file on disk, and deletes the spool only on a 200."""
from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import org_pins_support as support
import pytest
from conftest import credential
from homes import isolate, make_home

from spellwarden_cli import guardevents, guardreport, orgpins, workstation

PINS = "/api/v1/orgs/acme/registry/pins"
UPLOAD = "/api/v1/orgs/acme/workstations/inventory"
NOW = datetime.now(UTC).replace(microsecond=0)


def env_for(monkeypatch, home: Path) -> dict[str, str]:
    return {**isolate(monkeypatch, home, "linux"), "SPELLWARDEN_WORKSTATION_ORG": "acme",
            "SPELLWARDEN_WORKSTATION_KEY": credential("swk")}


def state_dir(home: Path) -> Path:
    return home / ".config" / "spellwarden"


def document(**more) -> dict:
    return {**support.org_pins_document(generated_at=NOW), **more}


def uploaded(fake, status: int = 200) -> None:
    fake.script("POST", UPLOAD, status, {"device": {"id": "d" * 32, "label": "L", "uploaded_at": "2026-12-14T10:00:00Z",
                                                    "expires_at": "2027-03-14T10:00:00Z"}} if status == 200 else {"error": "x"})


def event(at: str, key: str = "read_order", *, reason: str = "changed", identity: str = "cmd:uvx a==1", item=None, pin="org") -> str:
    return json.dumps({"v": 1, "at": at, "identity": identity, "item": item, "kind": "tools", "key": key, "reason": reason,
                       "pin": pin}, separators=(",", ":"))


# --- the pull -----------------------------------------------------------------------------------------------------------------------

def test_c_h7_a_pull_writes_the_file_atomically_with_mode_0600_and_records_that_pins_are_served(run_cli, tmp_path, monkeypatch,
                                                                                               api_double):
    fake, _ = api_double
    answer = document()
    fake.script("GET", PINS, 200, answer)
    home = make_home(tmp_path, "linux")
    code, out, err = run_cli(["pins", "pull", "--org", "acme"], env=env_for(monkeypatch, home))
    assert code == 0, err
    (method, path, headers, _), = fake.requests
    assert (method, headers["Authorization"]) == ("GET", f"Bearer {credential('swk')}") and path.startswith(f"{PINS}?install_id=")
    written = state_dir(home) / orgpins.FILE_NAME
    assert json.loads(written.read_text(encoding="utf-8")) == answer
    assert "pulled 1 approved pin of acme" in out and list(state_dir(home).glob("*.tmp")) == []
    saved = json.loads((state_dir(home) / workstation.STATE_FILE).read_text(encoding="utf-8"))
    assert saved["pins_served"] is True and path.endswith(saved["install_id"])
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(written).st_mode) == 0o600


@pytest.mark.parametrize(("status", "words"), [(403, "may not read"), (404, "has no pins"), (429, "too many requests")])
def test_c_h7_a_403_404_or_429_is_a_notice_and_the_old_file_stays(run_cli, tmp_path, monkeypatch, api_double, status, words):
    fake, _ = api_double
    fake.script("GET", PINS, status, {"error": "no"}, times=3)
    home = make_home(tmp_path, "linux")
    (state_dir(home)).mkdir(parents=True)
    old = state_dir(home) / orgpins.FILE_NAME
    old.write_text(json.dumps(document()), encoding="utf-8")
    before = old.read_bytes()
    code, out, err = run_cli(["pins", "pull", "--org", "acme"], env=env_for(monkeypatch, home))
    assert code == 0 and "notice" in err and words in err and old.read_bytes() == before


@pytest.mark.parametrize("mutate", [
    lambda d: {**d, "org": "other"}, lambda d: {**d, "digest": "0" * 64},
    lambda d: {**d, "pins": []},  # the digest no longer matches
    lambda d: {**d, "expires_at": "2000-01-01T00:00:00Z"}, lambda d: {**d, "schema": 2}])
def test_c_h7_an_answer_that_does_not_validate_is_an_error_and_the_old_file_stays(run_cli, tmp_path, monkeypatch, api_double, mutate):
    fake, _ = api_double
    fake.script("GET", PINS, 200, mutate(document()))
    home = make_home(tmp_path, "linux")
    state_dir(home).mkdir(parents=True)
    old = state_dir(home) / orgpins.FILE_NAME
    old.write_text("old", encoding="utf-8")
    code, out, err = run_cli(["pins", "pull", "--org", "acme"], env=env_for(monkeypatch, home))
    assert code == 2 and "does not validate" in err and old.read_text(encoding="utf-8") == "old"
    assert not (state_dir(home) / workstation.STATE_FILE).exists()


def test_c_h7_a_server_error_is_an_error_that_keeps_the_file_and_an_unusable_key_or_slug_is_refused_first(run_cli, tmp_path,
                                                                                                      monkeypatch, api_double):
    fake, _ = api_double
    fake.script("GET", PINS, 500, {"error": "boom"}, times=3)
    home = make_home(tmp_path, "linux")
    env = env_for(monkeypatch, home)
    assert run_cli(["pins", "pull", "--org", "acme"], env=env)[0] == 2
    assert run_cli(["pins", "pull", "--org", "Not A Slug"], env=env)[0] == 2
    no_key = {key: value for key, value in env.items() if key != "SPELLWARDEN_WORKSTATION_KEY"}
    code, _, err = run_cli(["pins", "pull", "--org", "acme"], env={**no_key, "SPELLWARDEN_WORKSTATION_KEY": "nope"})
    assert code == 2 and "swk_ and 40 characters" in err and credential("swk") not in err
    code, _, err = run_cli(["pins", "pull"], env=env)
    assert code == 2 and "--org" in err


HOSTILE = "\x1b]8;;https://evil.example\x07click\x1b]8;;\x07 \x1b[2J\x9b31m"


def test_c_h7_s_h4_a_hostile_server_message_reaches_no_terminal_raw(run_cli, tmp_path, monkeypatch, api_double):
    """C-H7 (S-H4): a pull's message can quote the server; `pinspull.pull` gives it through `escape.terminal`, so neither
    `pins pull` nor the pull after `scan --user --upload` writes an escape sequence (OSC 8 link, CSI, C1 CSI) to the terminal."""
    fake, _ = api_double
    home = make_home(tmp_path, "linux")
    env = env_for(monkeypatch, home)
    fake.script("GET", PINS, 500, {"error": "boom", "message": HOSTILE}, times=2)
    code, _, err = run_cli(["pins", "pull", "--org", "acme"], env=env)
    assert code == 2 and "\\x1b]8;;https://evil.example\\x07click" in err
    assert "\x1b" not in err and "\x07" not in err and "\x9b" not in err
    fake.script("GET", PINS, 500, {"error": "boom", "message": HOSTILE}, times=2)
    uploaded(fake)
    code, _, err = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"], env=env)
    assert "error org_pins: the pins were not pulled" in err and "\x1b" not in err and "\x07" not in err and "\x9b" not in err


def test_c_h7_s_h3_the_pull_writes_where_the_guard_reads_from_the_account_and_refuses_inside_the_working_directory(
        run_cli, tmp_path, monkeypatch, api_double):
    """C-H7 (S-H3, spec 24 E6 amended): `pins pull` writes the pins file to the guard's directory, which comes from the account
    (here the suite's stand-in), whatever `XDG_CONFIG_HOME` or `APPDATA` say; started inside that directory, it refuses (exit 2)
    and writes nothing. The install id stays in the workstation state, where 1.14.0 keeps it."""
    fake, _ = api_double
    fake.script("GET", PINS, 200, document(), times=2)
    home = make_home(tmp_path, "linux")
    project = tmp_path / "project"
    project.mkdir()
    env = {**env_for(monkeypatch, home), "XDG_CONFIG_HOME": str(project / ".cfg"), "APPDATA": str(project / ".cfg")}
    code, _, err = run_cli(["pins", "pull", "--org", "acme"], cwd=project, env=env)
    assert code == 0, err
    assert (state_dir(home) / orgpins.FILE_NAME).is_file() and not list(project.rglob(orgpins.FILE_NAME))
    code, _, err = run_cli(["pins", "pull", "--org", "acme"], cwd=state_dir(home), env=env)
    assert code == 2 and "is inside the working directory" in err
    assert len([request for request in fake.requests if request[0] == "GET"]) == 1  # refused before asking


def test_c_h7_the_pull_makes_a_new_install_id_and_keeps_the_label_of_an_existing_state(run_cli, tmp_path, monkeypatch, api_double):
    fake, _ = api_double
    fake.script("GET", PINS, 200, document())
    home = make_home(tmp_path, "linux")
    workstation.save_state(str(state_dir(home)), "a" * 32, "Anna's laptop")
    run_cli(["pins", "pull", "--org", "acme"], env=env_for(monkeypatch, home))
    saved = json.loads((state_dir(home) / workstation.STATE_FILE).read_text(encoding="utf-8"))
    assert saved == {"schema": 1, "install_id": "a" * 32, "device_label": "Anna's laptop", "pins_served": True}
    assert fake.requests[0][1].endswith("a" * 32)


# --- the events ---------------------------------------------------------------------------------------------------------------------

def no_wait(_seconds: float) -> None:
    return None


def test_c_h7_events_are_aggregated_by_identity_item_kind_key_reason_and_pin_with_first_and_last_time(tmp_path):
    lines = [event("2026-12-10T10:00:00Z"), event("2026-12-12T10:00:00Z"), event("2026-12-11T10:00:00Z"),
             event("2026-12-11T10:00:00Z", reason="new"), event("2026-12-11T10:00:00Z", item=".mcp.json#a", pin="stale")]
    (tmp_path / guardreport.FILE_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    block = guardevents.collect(str(tmp_path), sleep=no_wait).block
    assert block["events_total"] == 5 and block["torn"] == 0 and block["pins"] is None and len(block["events"]) == 3
    top = next(group for group in block["events"] if group["reason"] == "changed" and group["item"] is None)
    assert (top["count"], top["first_at"], top["last_at"], top["pin"]) == (3, "2026-12-10T10:00:00Z", "2026-12-12T10:00:00Z", "org")


def test_c_h7_a_torn_line_a_foreign_line_and_an_overflow_line_are_counted_as_they_are(tmp_path):
    spool = tmp_path / guardreport.FILE_NAME
    spool.write_bytes(event("2026-12-10T10:00:00Z").encode() + b"\n" + b'{"v":1,"at":"2026-12-10T1' + b"\n" + b"not json\n"
                      + b'{"v":2}\n' + b'{"v":1,"kind":"overflow","count":40,"at":"2026-12-10T10:00:00Z"}\n'
                      + event("2026-12-10T10:00:01Z", key="b").encode())  # the last line is cut: no newline, still whole JSON
    block = guardevents.collect(str(tmp_path), sleep=no_wait).block
    assert block["events_total"] == 42 and block["torn"] == 3 and len(block["events"]) == 2


def test_c_h7_at_most_500_groups_are_sent_the_newest_kept_and_the_total_counts_all(tmp_path):
    lines = [event(f"2026-12-01T00:{number // 60:02d}:{number % 60:02d}Z", key=f"k{number:04d}") for number in range(600)]
    (tmp_path / guardreport.FILE_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    block = guardevents.collect(str(tmp_path), sleep=no_wait).block
    assert block["events_total"] == 600 and len(block["events"]) == guardevents.EVENTS_MAX == 500
    assert block["events"][0]["key"] == "k0100" and block["events"][-1]["key"] == "k0599"


def test_c_h7_the_spool_is_renamed_before_the_wait_and_a_line_written_during_it_is_not_lost(tmp_path):
    spool = tmp_path / guardreport.FILE_NAME
    spool.write_text(event("2026-12-10T10:00:00Z") + "\n", encoding="utf-8")
    waited: list[float] = []

    def during_the_wait(seconds: float) -> None:
        waited.append(seconds)
        assert not spool.exists()  # the guards now open a new file
        with open(tmp_path / guardevents.MERGING, "ab") as handle:  # a guard that held the old file finishes its line
            handle.write((event("2026-12-10T10:00:02Z", key="late") + "\n").encode())

    block = guardevents.collect(str(tmp_path), sleep=during_the_wait).block
    assert waited == [guardevents.WAIT_SECONDS] == [2.0] and block["events_total"] == 2


def test_c_h7_commit_deletes_every_spool_file_and_rollback_gives_the_events_back_for_the_next_upload(tmp_path):
    spool = tmp_path / guardreport.FILE_NAME
    spool.write_text(event("2026-12-10T10:00:00Z") + "\n", encoding="utf-8")
    first = guardevents.collect(str(tmp_path), sleep=no_wait)
    assert (tmp_path / guardevents.UPLOADING).exists() and not spool.exists()
    first.rollback()
    assert spool.exists() and not (tmp_path / guardevents.UPLOADING).exists()
    second = guardevents.collect(str(tmp_path), sleep=no_wait)
    spool.write_text(event("2026-12-11T10:00:00Z", key="new") + "\n", encoding="utf-8")  # a guard wrote while the request ran
    second.rollback()  # the spool exists: the uploading file stays and is read first
    assert (tmp_path / guardevents.UPLOADING).exists()
    third = guardevents.collect(str(tmp_path), sleep=no_wait)
    assert third.block["events_total"] == 2
    third.commit()
    assert [path.name for path in tmp_path.iterdir()] == []


def test_c_h7_the_pins_member_recomputes_the_digest_from_the_file_and_is_null_without_one_that_validates(tmp_path):
    assert guardevents.pins_state(str(tmp_path)) is None
    answer = document(digest="f" * 64)  # a file whose own digest field lies: the state says what the file really holds
    (tmp_path / orgpins.FILE_NAME).write_text(json.dumps(answer), encoding="utf-8")
    state = guardevents.pins_state(str(tmp_path))
    assert state is not None and state["digest"] == support.jcs_digest(answer["pins"]) != answer["digest"]
    assert state["expires_at"] == answer["expires_at"] and state["hard_expires_at"] == answer["hard_expires_at"]
    assert set(state) == {"digest", "fetched_at", "expires_at", "hard_expires_at"}
    (tmp_path / orgpins.FILE_NAME).write_text("{bad", encoding="utf-8")
    assert guardevents.pins_state(str(tmp_path)) is None


# --- the upload ---------------------------------------------------------------------------------------------------------------------

def test_c_h7_r0_f4_without_a_pull_the_upload_has_no_guard_block_and_an_older_servers_404_is_a_quiet_notice(
        run_cli, tmp_path, monkeypatch, api_double):
    """C-H7 (r0:F4, session decision): the upload sends no `guard` block before a pull, and pulls the pins after it; a `404` from
    a server that serves no pins (an older one), while the device was never served pins, prints nothing without --verbose,
    leaves `pins_served` unset and the spool in place, and never changes the exit code."""
    fake, _ = api_double
    uploaded(fake)
    fake.script("GET", PINS, 404, {"error": "not_found"})
    home = make_home(tmp_path, "linux")
    state_dir(home).mkdir(parents=True)
    spool = state_dir(home) / guardreport.FILE_NAME
    spool.write_text(event("2026-12-10T10:00:00Z") + "\n", encoding="utf-8")
    env = env_for(monkeypatch, home)
    plain = run_cli(["scan", "--user", "--as-of", "2026-12-14"], env=env)[0]
    code, _out, err = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"], env=env)
    (_, _, _, body), = [request for request in fake.requests if request[0] == "POST"]
    assert "guard" not in body and spool.exists()
    assert [request[0] for request in fake.requests] == ["POST", "GET"]  # the pull after the upload
    assert code == plain and "org_pins" not in err
    assert "pins_served" not in workstation.load_state(str(state_dir(home)))


def test_c_h7_r0_f4_the_first_upload_to_a_server_that_serves_pins_pulls_them_and_records_it(run_cli, tmp_path, monkeypatch,
                                                                                            api_double):
    """C-H7 (r0:F4): with no earlier `pins pull`, a good upload pulls the pins, writes the file and records `pins_served`, so the
    next upload sends the `guard` block."""
    fake, _ = api_double
    uploaded(fake)
    fake.script("GET", PINS, 200, document())
    home = make_home(tmp_path, "linux")
    _code, _out, err = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"],
                               env=env_for(monkeypatch, home))
    assert "notice org_pins: pulled 1 approved pin of acme" in err
    assert workstation.load_state(str(state_dir(home)))["pins_served"] is True
    assert (state_dir(home) / orgpins.FILE_NAME).is_file()


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(guardevents.time, "sleep", no_wait)


def test_c_h7_after_a_pull_the_upload_carries_the_block_deletes_the_spool_on_200_and_pulls_again(run_cli, tmp_path, monkeypatch,
                                                                                            api_double, no_sleep):  # noqa: ARG001
    fake, _ = api_double
    home = make_home(tmp_path, "linux")
    env = env_for(monkeypatch, home)
    fake.script("GET", PINS, 200, document(), times=2)
    assert run_cli(["pins", "pull", "--org", "acme"], env=env)[0] == 0
    (state_dir(home) / guardreport.FILE_NAME).write_text(event("2026-12-10T10:00:00Z") + "\n" + "torn\n", encoding="utf-8")
    uploaded(fake)
    code, out, err = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"], env=env)
    sent = [request for request in fake.requests if request[0] == "POST"]
    (_, _, _, body), = sent
    assert body["schema"] == 1 and set(body["guard"]) == {"events", "events_total", "torn", "pins"}
    assert body["guard"]["events_total"] == 1 and body["guard"]["torn"] == 1 and body["guard"]["pins"]["digest"]
    assert [path.name for path in state_dir(home).iterdir() if path.name.startswith("guard-events")] == []
    assert len([request for request in fake.requests if request[0] == "GET"]) == 2  # the pull after the upload
    assert "notice org_pins: pulled 1 approved pin of acme" in err


def test_c_h7_a_failed_upload_keeps_the_events_and_a_failed_pull_after_a_good_upload_never_changes_the_exit_code(
        run_cli, tmp_path, monkeypatch, api_double, no_sleep):  # noqa: ARG001  # noqa: ARG001
    fake, _ = api_double
    home = make_home(tmp_path, "linux")
    env = env_for(monkeypatch, home)
    fake.script("GET", PINS, 200, document())
    run_cli(["pins", "pull", "--org", "acme"], env=env)
    spool = state_dir(home) / guardreport.FILE_NAME
    spool.write_text(event("2026-12-10T10:00:00Z") + "\n", encoding="utf-8")
    fake.script("POST", UPLOAD, 500, {"error": "x"}, times=2)  # the client retries a 5xx once
    code, _, err = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"], env=env)
    assert code == 2 and spool.exists() and "workstation_upload_failed" in err  # rolled back: the guards' file again
    uploaded(fake)
    fake.script("GET", PINS, 404, {"error": "not_found"}, times=3)
    plain = run_cli(["scan", "--user", "--as-of", "2026-12-14"], env=env)[0]
    again = run_cli(["scan", "--user", "--upload", "--device-label", "L", "--as-of", "2026-12-14"], env=env)
    assert again[0] == plain and "notice org_pins:" in again[2] and "404" in again[2]
