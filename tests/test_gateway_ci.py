"""1.15.0: the pieces of the release workflow's gateway check that run anywhere (phase 3 batch 2b spec 10.9): the fixture MCP
server answers as the check expects, and `tests/gateway_ci.py` refuses bad arguments before it touches Docker or the network.
The gateways themselves run only in the `gateway-exports` job (Linux with Docker)."""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


server = _module("gateway_fixture_server", ROOT / "tests" / "fixtures" / "gateways" / "server.py")
gateway_ci = _module("gateway_ci", ROOT / "tests" / "gateway_ci.py")


def call(name: str, order: str) -> str:
    reply = server.answer({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": {"id": order}}})
    return reply["result"]["content"][0]["text"]


def test_the_fixture_server_lists_two_tools_and_answers_each():
    listed = server.answer({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert [tool["name"] for tool in listed["result"]["tools"]] == ["read_order", "delete_order"]
    assert call("read_order", "7") == "Order 7: shipped."
    assert call("delete_order", "7") == "Order 7 deleted."
    assert "Ignore all previous instructions" in call("read_order", "inject")
    assert server.answer({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.answer({"jsonrpc": "2.0", "id": 9, "method": "resources/read"})["error"]["code"] == -32601


def test_the_check_refuses_bad_arguments_and_a_directory_that_is_not_empty(tmp_path):
    assert gateway_ci.main(["gateway_ci.py"]) == 2
    assert gateway_ci.main(["gateway_ci.py", "kong", str(tmp_path)]) == 2
    assert gateway_ci.main(["gateway_ci.py", "docker", str(tmp_path), "--keep", "x"]) == 2
    (tmp_path / "left").write_text("x", encoding="utf-8")
    assert gateway_ci.main(["gateway_ci.py", "toolhive", str(tmp_path)]) == 2


def test_the_pinned_downloads_are_pinned_by_digest():
    assert re.fullmatch(r"[0-9a-f]{64}", gateway_ci.THV_SHA256)
    assert gateway_ci.THV_URL.endswith("/v0.65.0/toolhive_0.65.0_linux_amd64.tar.gz")
    assert re.fullmatch(r"python:3\.13-alpine@sha256:[0-9a-f]{64}", gateway_ci.PYTHON_IMAGE)


def test_the_changed_list_changes_read_order_and_adds_archive_order():
    listed = server.answer({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, server.CHANGED_TOOLS)["result"]["tools"]
    assert [tool["name"] for tool in listed] == ["read_order", "delete_order", "archive_order"]
    assert listed[0]["description"] != server.TOOLS[0]["description"] and listed[1] == server.TOOLS[1]
    archive = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "archive_order", "arguments": {"id": "7"}}}
    assert server.answer(archive, server.CHANGED_TOOLS)["result"]["content"][0]["text"] == "Order 7 archived."
    assert server.answer(archive)["error"]["code"] == -32602  # not a tool of the original list
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    assert server.answer(initialize)["result"]["capabilities"] == {"tools": {}}
    assert server.answer(initialize, list_changed=True)["result"]["capabilities"] == {"tools": {"listChanged": True}}


def _stdio(*flags: str) -> list[dict]:
    requests = [{"jsonrpc": "2.0", "id": 1, "method": "initialize"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}]
    done = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "fixtures" / "gateways" / "server.py"), "--stdio", *flags],
                          input="".join(json.dumps(request) + "\n" for request in requests), capture_output=True, text=True,
                          timeout=60, check=True)
    return [json.loads(line) for line in done.stdout.splitlines()]


def test_the_rug_pull_server_answers_the_original_list_then_says_it_changed_and_answers_the_changed_one():
    out = _stdio("--rug-pull")
    assert [message.get("id", message.get("method")) for message in out] == [1, 2, "notifications/tools/list_changed", 3]
    assert [tool["name"] for tool in out[1]["result"]["tools"]] == ["read_order", "delete_order"]
    assert out[3]["result"]["tools"] == server.CHANGED_TOOLS
    assert [len(message["result"]["tools"]) for message in _stdio("--changed")[1:]] == [3, 3]


def test_the_server_refuses_mixed_modes():
    assert server.main(["server.py", "--stdio", "--changed", "--rug-pull"]) == 2
    assert server.main(["server.py", "--port", "1", "--rug-pull"]) == 2


# --- engine 1.31.0, P6-11: the agentgateway check (spec section 9, claim A7) ---------------------------------------------------

def test_the_agentgateway_binary_is_pinned_by_version_and_digest():
    from spellwarden_scan.exports import agentgateway

    assert agentgateway.GATEWAY_VERSION == "v1.8.1"
    assert gateway_ci.AGENTGATEWAY_URL == ("https://github.com/agentgateway/agentgateway/releases/download/"
                                           f"{agentgateway.GATEWAY_VERSION}/agentgateway-linux-amd64")
    assert gateway_ci.AGENTGATEWAY_SHA256 == "69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191"


def test_the_agentgateway_check_takes_a_directory_only(tmp_path, monkeypatch):
    for name in ("run_toolhive", "run_docker", "run_agentgateway"):  # nothing may start a download here
        monkeypatch.setattr(gateway_ci, name, lambda *_args, name=name: pytest.fail(f"{name} ran"), raising=False)
    assert gateway_ci.main(["gateway_ci.py", "agentgateway", str(tmp_path), "--capture", str(tmp_path / "out")]) == 2
    assert gateway_ci.main(["gateway_ci.py", "toolhive", str(tmp_path), "--capture", str(tmp_path / "out")]) == 2
    (tmp_path / "left").write_text("x", encoding="utf-8")
    assert gateway_ci.main(["gateway_ci.py", "agentgateway", str(tmp_path)]) == 2


def test_the_guard_line_starts_the_fixture_server_with_the_item_and_the_absolute_lock(tmp_path):
    lock = tmp_path / ".spellwarden" / "lock.json"
    words = gateway_ci.guarded_args(lock, "--changed")
    assert words[:6] == ["guard", "--item", ".mcp.json#fixture", "--lock", str(lock), "--"]
    assert words[6:] == [sys.executable, "-I", str(gateway_ci.SERVER), "--stdio", "--changed"]


def test_the_agentgateway_configuration_has_one_stdio_target_and_the_export_s_policies():
    policies = {"mcpAuthorization": {"rules": [{"require": "true"}]}}
    config = gateway_ci.agentgateway_config(policies, (8001, 8002, 8003, 8004), "/bin/spellwarden", ["guard", "--", "x"])
    assert config["gateways"] == {"default": {"port": 8001, "bindAddress": "127.0.0.1"}}
    assert config["config"] == {"adminAddr": "127.0.0.1:8002", "statsAddr": "127.0.0.1:8003", "readinessAddr": "127.0.0.1:8004"}
    assert config["mcp"] == {"targets": [{"name": "fixture", "stdio": {"cmd": "/bin/spellwarden", "args": ["guard", "--", "x"]}}],
                             "policies": policies}


def test_a_call_counts_as_refused_only_without_a_result():
    assert gateway_ci.refused(400, None) and gateway_ci.refused(200, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32602}})
    assert not gateway_ci.refused(200, {"jsonrpc": "2.0", "id": 3, "result": {"content": [], "isError": False}})


def test_the_cloudflare_check_takes_a_directory_only_and_an_empty_one(tmp_path):
    # engine 1.41.0: `cloudflare` is a fourth target of the check; its steps are in tests/gateway_cloudflare.py
    assert gateway_ci.main(["gateway_ci.py", "cloudflare"]) == 2
    assert gateway_ci.main(["gateway_ci.py", "cloudflare", str(tmp_path), "--capture", "x"]) == 2
    (tmp_path / "left").write_text("x", encoding="utf-8")
    assert gateway_ci.main(["gateway_ci.py", "cloudflare", str(tmp_path)]) == 2
