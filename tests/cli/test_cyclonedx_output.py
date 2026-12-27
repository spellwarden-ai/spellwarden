"""Phase 3 batch 2a spec 7.3 (scanner column), 11.5 and T-8: `--format cyclonedx` writes the recorded documents of a repository,
of each system's fixture home and of an inventory; each validates against the vendored 1.7.2 schema, every reference resolves,
and the mapping holds for the objects of the repository."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from conftest import _RUNNER_VARIABLES, cyclonedx_problems
from golden_new_rules import with_1_33_0_titles
from homes import USER_VARIABLES

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "tests" / "golden" / "1.14.0"
_spec = importlib.util.spec_from_file_location("record_1_14_0", ROOT / "tests" / "golden" / "record_1_14_0.py")
record = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(record)
TAGS = "utm_source=scanner&utm_medium=cyclonedx&utm_campaign=ai-bom"
RECORDED_VERSION, RECORDED_RULES_VERSION = "1.14.0", "2026.11.6"


@pytest.fixture
def clean(monkeypatch):
    for name in (*_RUNNER_VARIABLES, *USER_VARIABLES):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def repository(tmp_path, clean) -> dict:  # noqa: ARG001 -- `clean` runs first
    return json.loads(record.repository_document(tmp_path))


def as_recorded(text: str) -> dict:
    """A document as 1.14.0 recorded it: the scanner version of the tool component and the rules version property set back
    to the recorded ones, and no serial number, which is derived from the content and so from both versions."""
    document = json.loads(with_1_33_0_titles(text))
    del document["serialNumber"]
    document["metadata"]["tools"]["components"][0]["version"] = RECORDED_VERSION
    for prop in document["metadata"].get("properties", []):
        if prop["name"] == "spellwarden:rules_version":
            prop["value"] = RECORDED_RULES_VERSION
    return document


@pytest.mark.usefixtures("clean")
def test_the_repository_document_is_the_recorded_one_and_valid(tmp_path):
    produced = record.repository_document(tmp_path)
    assert as_recorded(produced) == as_recorded((GOLDEN / "repo.cdx.json").read_bytes().decode("utf-8"))
    assert cyclonedx_problems(json.loads(produced)) == []


def _without_home(text: str) -> dict:
    """A home document as recorded (`as_recorded`) and without what depends on where the fixture home was copied:
    `~/.claude.json` names the home's own path (its projects), so its hash differs from copy to copy."""
    document = as_recorded(text)
    for component in document.get("components", []):
        if component["bom-ref"].startswith("document:~/.claude.json"):
            component.pop("hashes", None)
    return document


@pytest.mark.usefixtures("clean")
@pytest.mark.parametrize("system, inventory", record.HOME_DOCUMENTS)
def test_each_home_document_is_the_recorded_one_and_valid(tmp_path, system, inventory):
    produced = record.home_document(tmp_path, system, inventory)
    assert _without_home(produced) == _without_home((GOLDEN / record.home_name(system, inventory)).read_bytes().decode("utf-8"))
    document = json.loads(produced)
    assert cyclonedx_problems(document) == []
    assert document["metadata"]["component"] == {"type": "device", "name": "workstation"}
    assert ("vulnerabilities" in document) is not inventory


def test_the_repository_mapping(repository):
    by_ref = {entry["bom-ref"]: entry for key in ("components", "services") for entry in repository[key]}
    assert repository["metadata"]["component"] == {"type": "application", "name": "repo"}
    assert by_ref["skill:.claude/skills/deploy"]["type"] == "library" and by_ref["skill:.claude/skills/deploy"]["hashes"]
    assert by_ref["plugin:.claude-plugin/marketplace.json#lint"]["externalReferences"] == [
        {"type": "vcs", "url": "https://github.com/example/lint-plugin"}]
    assert by_ref["marketplace:.claude-plugin/marketplace.json"]["type"] == "data"
    assert by_ref["instructions:AGENTS.md"]["type"] == "file"
    assert by_ref["document:.mcp.json"]["type"] == "file" and by_ref["document:.claude/settings.json"]["type"] == "file"
    remote = by_ref["mcp-server:.mcp.json#remote"]
    assert remote["endpoints"] == ["https://mcp.example.com/mcp"]  # the query is gone
    files = {prop["name"]: prop["value"] for prop in by_ref["mcp-server:.mcp.json#files"]["properties"]}
    assert files["spellwarden:transport"] == "stdio" and files["spellwarden:command_reason"] == "unpinned"
    assert "/srv/data" not in json.dumps(repository)  # a stdio argument
    agent = by_ref["agent:a2a-card:.well-known/agent-card.json"]
    assert {prop["name"] for prop in agent["properties"]} >= {"spellwarden:kind", "spellwarden:card_format",
                                                              "spellwarden:protocol_version"}
    assert {"ref": "marketplace:.claude-plugin/marketplace.json", "dependsOn": ["plugin:.claude-plugin/marketplace.json#lint"]} \
        in repository["dependencies"]
    assert {"ref": "document:.mcp.json", "dependsOn": ["mcp-server:.mcp.json#files", "mcp-server:.mcp.json#remote"]} \
        in repository["dependencies"]


def test_findings_map_to_vulnerabilities_with_their_analysis(repository):
    vulnerabilities = {entry["id"]: entry for entry in repository["vulnerabilities"]}
    accepted = vulnerabilities["SW-CFG-009"]
    assert accepted["analysis"] == {"state": "exploitable", "response": ["will_not_fix"],
                                    "detail": "The lint plugin is reviewed at every release of the marketplace."}
    assert {"name": "spellwarden:expires", "value": "2027-05-01"} in accepted["properties"]
    assert accepted["affects"] == [{"ref": "marketplace:.claude-plugin/marketplace.json"}]
    opened = vulnerabilities["SW-SKL-007"]
    assert opened["analysis"] == {"state": "in_triage"} and opened["affects"] == [{"ref": "skill:.claude/skills/deploy"}]
    assert opened["source"]["url"] == f"https://spellwarden.ai/docs/rules/sw-skl-007?{TAGS}"
    assert opened["ratings"] == [{"source": opened["source"], "severity": "high", "method": "other"}]
    assert vulnerabilities["SW-A2A-002"]["affects"] == [{"ref": "agent:a2a-card:.well-known/agent-card.json"}]
    tool = repository["metadata"]["tools"]["components"][0]
    assert tool["externalReferences"] == [{"type": "website", "url": f"https://spellwarden.ai/?{TAGS}"}]


@pytest.mark.usefixtures("clean")
def test_the_same_scan_gives_the_same_bytes(tmp_path):
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    assert record.repository_document(first) == record.repository_document(second)


@pytest.mark.parametrize("auth_mode, authenticated", [("static-key", True), ("none", False), ("unknown", None)])
def test_a_probed_server_carries_its_tools_auth_mode_and_migration_status(auth_mode, authenticated):
    """Review r0:F5: the `--probe` part of the mapping (spec 7.3, 11.5): one `spellwarden:tool` per listed tool name, the
    auth mode and migration status, and `authenticated` only for an auth mode that says so."""
    from dataclasses import replace

    from spellwarden_scan import McpScanResult
    from test_outputs import make_report

    from spellwarden_cli.discover import Item
    from spellwarden_cli.output import cyclonedx
    from spellwarden_cli.report import ProbeReport

    result = McpScanResult(findings=(), truncated=0, spec_version="2026-07-28", transport="streamable-http",
                           auth_mode=auth_mode, deprecated_features=(), migration_status="ready", checklist=(),
                           rules_version="2026.12.1", scanner_version="0.3.0")
    probe = ProbeReport(".mcp.json#jira", "probed", None, result, tools=("search", "create_issue", "delete_issue"))
    report = replace(make_report(probes=[probe]), items=(Item("mcp-server", ".mcp.json#jira", "jira"),),
                     details={".mcp.json#jira": {"transport": "streamable-http", "endpoint": "https://mcp.example.com/mcp"}})
    document = json.loads(cyclonedx.render(report))
    assert cyclonedx_problems(document) == []
    (service,) = document["services"]
    properties = [(entry["name"], entry["value"]) for entry in service["properties"]]
    assert [value for name, value in properties if name == "spellwarden:tool"] == ["search", "create_issue", "delete_issue"]
    assert ("spellwarden:auth_mode", auth_mode) in properties
    assert ("spellwarden:migration_status", "ready") in properties
    assert service.get("authenticated") is authenticated
    assert service["endpoints"] == ["https://mcp.example.com/mcp"]



@pytest.mark.usefixtures("clean")
def test_urls_holding_iri_breaking_characters_give_a_valid_document(make_repo, run_cli, tmp_path):
    """1.16.2: an endpoint and a marketplace plugin source whose path holds `<{|^"` are percent-encoded (`reduce_url`), so the
    document still validates with the `iri-reference` format checked."""
    mcp = {"mcpServers": {"odd": {"type": "http", "url": 'https://mcp.example.com/a<{|^"b/mcp'}}}
    marketplace = {"name": "tools", "owner": {"name": "o"}, "plugins": [
        {"name": "lint", "source": {"source": "url", "url": 'https://git.example.com/acme/li<{|^"nt.git'}}]}
    repo = make_repo(tmp_path / "repo", {".mcp.json": json.dumps(mcp), ".claude-plugin/marketplace.json": json.dumps(marketplace)})
    out = tmp_path / "bom.cdx.json"
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--format", "cyclonedx", "--output", str(out)])
    assert code in (0, 1), err
    document = json.loads(out.read_text(encoding="utf-8"))
    assert cyclonedx_problems(document) == []
    endpoints = [url for service in document.get("services", []) for url in service.get("endpoints", [])]
    assert "https://mcp.example.com/a%3C%7B%7C%5E%22b/mcp" in endpoints
    references = [ref["url"] for component in document.get("components", []) for ref in component.get("externalReferences", [])]
    assert "https://git.example.com/acme/li%3C%7B%7C%5E%22nt" in references


@pytest.mark.usefixtures("clean")
def test_plugin_repository_links_are_kept_whole(make_repo, run_cli, tmp_path):
    """Review of 1.16.2, Major 2: a canonical repository URL is only escaped, never masked, so a long name with letters and
    digits stays the link 1.16.1 wrote."""
    links = ["https://github.com/acme/mcp-server-2024-edition-v2", "https://git.example.com/acme/Tools2024ForTheWholeTeamV3"]
    marketplace = {"name": "tools", "owner": {"name": "o"}, "plugins": [
        {"name": f"p{index}", "source": {"source": "url", "url": link}} for index, link in enumerate(links)]}
    repo = make_repo(tmp_path / "repo", {".claude-plugin/marketplace.json": json.dumps(marketplace)})
    out = tmp_path / "bom.cdx.json"
    code, _out, err = run_cli(["scan", str(repo), "--no-telemetry", "--format", "cyclonedx", "--output", str(out)])
    assert code in (0, 1), err
    document = json.loads(out.read_text(encoding="utf-8"))
    assert cyclonedx_problems(document) == []
    references = [ref["url"] for component in document.get("components", []) for ref in component.get("externalReferences", [])]
    assert all(link in references for link in links), references


def test_two_agents_whose_masked_addresses_read_alike_keep_two_references():
    """The second gets a number, as a repeated finding does, so a `bom-ref` stays unique and a finding names its own agent."""
    from dataclasses import replace

    from test_outputs import make_finding, make_report

    from spellwarden_cli.output import cyclonedx
    from spellwarden_cli.report import AgentReport

    agents = tuple(AgentReport(f"a2a-agent:https://h.example/basic+{name}/card.json", "remote", "plain", "skipped", skip_reason="probe_off")
                   for name in ("a", "b"))
    report = make_report([make_finding()])
    finding = replace(report.findings[0], item=agents[1].item)
    document = json.loads(cyclonedx.render(replace(report, agents=agents, findings=(finding,))))
    assert cyclonedx_problems(document) == []
    refs = [service["bom-ref"] for service in document["services"] if service["bom-ref"].startswith("agent:")]
    assert refs == ["agent:a2a-agent:https://h.example/basic+***/card.json", "agent:a2a-agent:https://h.example/basic+***/card.json:2"]
    assert document["vulnerabilities"][0]["affects"] == [{"ref": refs[1]}]
