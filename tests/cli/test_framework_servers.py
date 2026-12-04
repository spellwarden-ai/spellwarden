"""Engine 1.31.0 (spec 6.5, 8.5, 11; claims B11, B12, B14 and B15): how the servers declared in framework code are judged and
used. Each finding has the entry's `mcp-server` item `<file>#<name>`, which is in `report.items`; the configuration files keep
their findings, caps and order; the lock holds an `mcp-server` item per declaration and none for the source file; the details
and the CycloneDX services carry them; `--probe` and `lock --probe` reach an `https://` code server under its item; and the
connected upload body stays inside the hosted field table."""
from __future__ import annotations

import json
from datetime import date

from conftest import scan_json
from test_connected_upload import DROPPED_BY_THE_SERVER, env_of, posts, serve, unlisted_fields, validate_fields
from test_probe_scan import RULES, Wire

from spellwarden_scan.codeservers import read_source
from spellwarden_cli import details, lockfile, probing, run
from spellwarden_cli.discover import Discovery
from spellwarden_cli.settings import Settings

PYPROJECT = '[project]\nname = "sw-fixture"\nversion = "0.1.0"\ndependencies = ["openai-agents>=0.26"]\n'
AGENT = ('from agents.mcp import MCPServerStdio, MCPServerStreamableHttp\n\n'
         'remote = MCPServerStreamableHttp(name="remote", params={"url": "http://api.example.com/mcp"})\n'
         'local = MCPServerStdio(name="local", params={"command": "npx", "args": ["-y", "sw-fixture-server"]})\n'
         'secure = MCPServerStreamableHttp(name="secure", params={"url": "https://mcp.example/mcp"})\n')
MCP_JSON = json.dumps({"mcpServers": {"plain": {"type": "http", "url": "http://plain.example.com/mcp"},
                                      "npx": {"command": "npx", "args": ["-y", "sw-fixture-config"]}}}, indent=2)
FILES = {"pyproject.toml": PYPROJECT, "src/agent.py": AGENT}


def test_every_finding_on_a_code_entry_names_its_mcp_server_item(make_repo, tmp_path, run_cli):
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "repo", FILES))
    assert code == 1, err
    rows = {(f["rule_id"], f["location"]["path"], f["location"]["line"], f["item"]) for f in report["findings"]}
    assert rows == {("SW-CFG-001", "src/agent.py", 3, "src/agent.py#remote"),
                    ("SW-CFG-003", "src/agent.py", 4, "src/agent.py#local")}
    items = {item["path"] for item in report["items"]}
    assert items == {"src/agent.py#remote", "src/agent.py#local", "src/agent.py#secure"}
    assert {f["item"] for f in report["findings"]} <= items


def test_the_configuration_files_keep_their_findings_with_framework_code_beside_them(make_repo, tmp_path, run_cli):
    alone = scan_json(run_cli, make_repo(tmp_path / "alone", {".mcp.json": MCP_JSON}))[1]
    beside = scan_json(run_cli, make_repo(tmp_path / "beside", {".mcp.json": MCP_JSON, **FILES}))[1]
    assert [f for f in beside["findings"] if f["location"]["path"] == ".mcp.json"] == alone["findings"]


def test_the_lock_holds_one_mcp_server_item_per_declaration_and_none_for_the_source_file(make_repo, tmp_path, run_cli):
    repo = make_repo(tmp_path / "repo", FILES)
    code, out, err = run_cli(["lock", str(repo)])
    assert code == 0, err
    lock = json.loads((repo / ".spellwarden" / "lock.json").read_text(encoding="utf-8"))
    entries = {(item["kind"], item["path"]) for item in lock["items"]}
    assert entries == {("mcp-server", "src/agent.py#remote"), ("mcp-server", "src/agent.py#local"),
                       ("mcp-server", "src/agent.py#secure")}
    document = read_source("src/agent.py", AGENT.encode()).document
    hashes = {item["path"]: item["sha256"] for item in lock["items"]}
    assert hashes == {f"src/agent.py#{server.name}": server.raw_sha256 for server in document.servers}
    (repo / "src" / "agent.py").write_text(AGENT + "\nprint('an unrelated edit')\n", encoding="utf-8")
    assert run_cli(["lock", "--check", str(repo)])[0] == 0  # D25: an edit elsewhere in the program leaves the lock as it was


def test_the_details_and_the_cyclonedx_services_carry_the_code_servers(make_repo, tmp_path, run_cli):
    repo = make_repo(tmp_path / "repo", FILES)
    code, out, err = run_cli(["scan", str(repo), "--format", "cyclonedx", "--no-telemetry"])
    assert code == 1, err
    document = json.loads(out)
    services = {service["bom-ref"]: service for service in document["services"]}
    assert set(services) == {"mcp-server:src/agent.py#remote", "mcp-server:src/agent.py#local", "mcp-server:src/agent.py#secure"}
    assert services["mcp-server:src/agent.py#remote"]["endpoints"] == ["http://api.example.com/mcp"]
    affected = {vulnerability["affects"][0]["ref"] for vulnerability in document["vulnerabilities"]}
    assert affected == {"mcp-server:src/agent.py#remote", "mcp-server:src/agent.py#local"}
    assert details.item_details(code_discovery())["src/agent.py#remote"] == {
        "document": "src/agent.py", "transport": "http", "endpoint": "http://api.example.com/mcp"}
    assert details.item_details(code_discovery())["src/agent.py#local"] == {
        "document": "src/agent.py", "transport": "stdio", "command_reason": "unpinned"}


def code_discovery() -> Discovery:
    document = read_source("src/agent.py", AGENT.encode()).document
    return Discovery(items=(), skills=(), documents=(), plugin_dirs=(), notices=(), errors=(), code_documents=(document,))


def test_probe_targets_include_an_https_code_server_under_its_item():
    targets, skipped = probing.probe_targets(code_discovery())
    assert [(target.item, target.path, target.line, target.url) for target in targets] == [
        ("src/agent.py#secure", "src/agent.py", 5, "https://mcp.example/mcp")]
    assert skipped == []


def test_probe_reaches_a_code_server_and_lock_probe_pins_its_tools(tmp_path, monkeypatch):
    wire = Wire(monkeypatch, {})
    options = run.ScanOptions(root=str(tmp_path), settings=Settings(probe=True), as_of=date(2026, 12, 3), env={})
    findings: list = []
    reports = run.run_probes(options, code_discovery(), RULES, findings, [])
    assert [(report.item, report.status) for report in reports] == [("src/agent.py#secure", "probed")] and wire.calls
    pins = lockfile.probe_pins(code_discovery(), {}, now_iso="2026-12-03T00:00:00Z")
    assert list(pins) == ["src/agent.py#secure"] and pins["src/agent.py#secure"]["kind"] == "mcp-tools"


def test_the_connected_upload_body_with_code_servers_stays_inside_the_field_table(make_repo, run_cli, tmp_path, api_double):
    fake, _ = api_double
    serve(fake)
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "repo", FILES), env_of())
    assert code == 1, err
    (request,) = posts(fake)
    body = request[3]
    assert validate_fields(body) == []
    assert unlisted_fields(body) <= DROPPED_BY_THE_SERVER, unlisted_fields(body) - DROPPED_BY_THE_SERVER
    assert {item["path"] for item in body["report"]["items"]} == {"src/agent.py#remote", "src/agent.py#local",
                                                                   "src/agent.py#secure"}
