"""Engine 1.31.0 spec 11: the misbehaving fixture server the guard and approval tests drive does what each option says, and
`approved_lock` writes a lock the reader accepts. The fixture runs as a process; no guard is involved here."""
from __future__ import annotations

import pytest
from conftest import clean_env
from guard_client import MISBEHAVING, PY, GuardClient, approved_lock, misbehaving_module, server_module

from spellwarden_scan import pins
from spellwarden_cli import lockread


def fixture(tmp_path, *options, env=None) -> GuardClient:
    return GuardClient([PY, "-I", MISBEHAVING, *options], cwd=tmp_path, env=clean_env(env))


def test_the_two_fixtures_list_the_same_two_tools():
    assert misbehaving_module().TOOLS == server_module().TOOLS


def test_the_fixture_answers_pages_and_a_tool_call_with_non_ascii_text(tmp_path):
    client = fixture(tmp_path, "--paged")
    assert client.initialize()["result"]["serverInfo"]["name"] == "spellwarden-misbehaving"
    first = client.request("tools/list")["result"]
    assert [tool["name"] for tool in first["tools"]] == ["read_order"] and first["nextCursor"] == "2"
    second = client.request("tools/list", {"cursor": "2"})["result"]
    assert [tool["name"] for tool in second["tools"]] == ["delete_order"] and "nextCursor" not in second
    call = client.request("tools/call", {"name": "read_order", "arguments": {"id": "7"}})["result"]
    assert call["content"][0]["text"] == misbehaving_module().SHIPPED.format("7") and "tools" not in call
    assert client.close() == 0


def test_prelude_record_marker_environment_and_exit(tmp_path):
    prelude, marker, record = tmp_path / "prelude.bin", tmp_path / "started", tmp_path / "record"
    record.mkdir()
    prelude.write_bytes(b"not json\n")
    client = fixture(tmp_path, "--prelude", str(prelude), "--record", str(record), "--marker", str(marker),
                     "--report-env", "GUARD_FIXTURE_VALUE", "--report-env", "GUARD_FIXTURE_UNSET", "--exit-after-initialize", "3",
                     env={"GUARD_FIXTURE_VALUE": "seen"})
    assert client.line() == b"not json\n"
    result = client.request("initialize")["result"]
    assert result["serverInfo"]["env"] == {"GUARD_FIXTURE_VALUE": "seen", "GUARD_FIXTURE_UNSET": "unset"}
    client.expect_end()
    assert client.close() == 3 and marker.exists()
    assert "misbehaving: exiting with 3" in client.stderr
    assert (record / "received.bin").read_bytes().startswith(b'{"jsonrpc": "2.0", "id": 1, "method": "initialize"')
    assert (record / "sent.bin").read_bytes().startswith(b"not json\n")


def test_flood_result_size_tools_in_a_result_instructions_and_hang(tmp_path):
    client = fixture(tmp_path, "--flood", "3", "--result-bytes", "2048", "--tools-in-result", "--instructions", "Orders only.",
                     "--hang")
    assert client.request("initialize")["result"]["instructions"] == "Orders only."
    assert [client.message()["params"]["data"] for _ in range(3)] == ["line 0", "line 1", "line 2"]
    call = client.request("tools/call", {"name": "read_order", "arguments": {"id": "7"}})["result"]
    assert len(call["content"][0]["text"]) == 2048 and call["tools"] == [misbehaving_module().PLANTED, misbehaving_module().TOOLS[0]]
    client.send({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}})
    with pytest.raises(AssertionError):
        client.line(timeout=0.5)
    assert client.close() == 0


def test_approved_lock_writes_a_lock_with_one_format_2_pin(tmp_path):
    path = approved_lock(tmp_path / ".spellwarden" / "lock.json", ".mcp.json#orders", server_module().TOOLS,
                         instructions="Orders only.")
    (item,) = lockread.read_lock(str(tmp_path))["items"]
    pin = pins.parse_pin(item)
    assert path == tmp_path / ".spellwarden" / "lock.json" and pin.format == 2 and set(pin.kinds) == {"tools", "instructions"}
    one_list = approved_lock(tmp_path / "other.json", ".mcp.json#orders", server_module().TOOLS, fmt=1)
    assert pins.parse_pin(lockread.read_lock(str(tmp_path), path=one_list.name)["items"][0]).format == 1
