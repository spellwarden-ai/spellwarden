"""Engine 1.31.0 claims B9 and B11, run in this process (`guard.session` in a thread with pipes): a flood of server lines to a
slow client arrives whole and in order with no queue growing in the guard, and the guard never parses a byte the client sends."""
from __future__ import annotations

import json
import threading
import time

from guard_client import INITIALIZE, MISBEHAVING, PY, InProcessGuard, approved_lock, server_module

from spellwarden_scan import guardline, mcp_entries

ITEM = ".mcp.json#orders"
TOOLS = server_module().TOOLS


def args_for(tmp_path, *options) -> guardline.GuardArgs:
    lock = approved_lock(tmp_path / ".spellwarden" / "lock.json", ITEM, TOOLS)
    parsed = guardline.parse_guard_args(["--item", ITEM, "--lock", str(lock), "--", PY, "-I", MISBEHAVING, *options])
    assert isinstance(parsed, guardline.GuardArgs)
    return parsed


def encoded(message) -> bytes:
    return (json.dumps(message) + "\n").encode("utf-8")


def test_b9_a_flood_to_a_slow_client_arrives_in_order_with_no_queue_in_the_guard(tmp_path):
    session = InProcessGuard(args_for(tmp_path, "--flood", "100000"), cwd=tmp_path)
    session.request("initialize", INITIALIZE)
    counts = []
    for index in range(100_000):
        assert session.message()["params"]["data"] == f"line {index}"
        if index in (1_000, 50_000, 99_000):
            counts.append(threading.active_count())
        if index % 10_000 == 0:
            time.sleep(0.2)  # a slow client: the guard's writes block on the pipe; nothing piles up in it
    assert len(set(counts)) == 1
    assert session.close() == 0


def test_b11_client_bytes_are_never_parsed_and_a_call_passes_byte_for_byte_while_a_list_is_awaited(tmp_path, monkeypatch):
    parsed: list[bytes] = []
    real = mcp_entries.read_message

    def spy(data: bytes):
        parsed.append(bytes(data))
        return real(data)

    monkeypatch.setattr(mcp_entries, "read_message", spy)
    record = tmp_path / "record"
    record.mkdir()
    session = InProcessGuard(args_for(tmp_path, "--record", str(record)), cwd=tmp_path)
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": INITIALIZE}
    listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_order", "arguments": {"id": "7"}}}
    session.send(initialize)
    session.message()
    session.send_bytes(encoded(listing) + encoded(call))
    raw = {json.loads(data)["id"]: data for data in (session.line(), session.line())}
    assert [tool["name"] for tool in json.loads(raw[2])["result"]["tools"]] == ["read_order", "delete_order"]
    assert raw[3] == (record / "sent.bin").read_bytes().splitlines(keepends=True)[-1]
    assert session.close() == 0
    assert not {encoded(initialize), encoded(listing), encoded(call)} & set(parsed)
    assert len(parsed) == 3  # the three answers of the server, and nothing else


def test_b11_a_tool_result_with_a_tools_array_has_its_unapproved_elements_removed(tmp_path):
    session = InProcessGuard(args_for(tmp_path, "--tools-in-result"), cwd=tmp_path)
    session.initialize()
    call = session.request("tools/call", {"name": "read_order", "arguments": {"id": "7"}})["result"]
    assert call["tools"] == [TOOLS[0]] and "Zürich" in call["content"][0]["text"]
    assert session.close() == 0
    assert f'withheld tool "planted_tool" of {ITEM}: no definition of this name is approved.' in session.stderr
