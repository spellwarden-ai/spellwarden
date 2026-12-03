"""Engine 1.31.0 (spec 6.4, decision D36; claim B7 at the engine): SW-CFG-013 fires on what a server lacks (its read-only switch),
so it makes no finding on an entry part of which was computed at run time (`options["computed"]`, which only framework code
gives): the switch may be in the part that was not read. Every configuration file is judged as before."""
from __future__ import annotations

import json

from conftest import CONFIG_FIXTURES, config_documents, load_config_fixture

from spellwarden_scan import RuleSet, parse_mcp_config, scan_agent_config
from spellwarden_scan.codeservers import read_source
from spellwarden_scan.rules import growth_cfg_013
from spellwarden_scan.rules.config import AgentConfig

RULES = RuleSet.baseline()
SOURCE = '''import os
from pathlib import Path

from agents.mcp import MCPServerStdio

ref = Path("ref")
supabase = MCPServerStdio(name="supabase", params={"command": "npx", "args": [
    "-y", "@supabase/mcp-server-supabase@0.5.0", f"--project-ref={ref}", "--read-only"]})
kubernetes = MCPServerStdio(name="kubernetes", params={"command": "npx", "args": ["-y", "mcp-server-kubernetes@2.0.0"],
                                                       "env": {"ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS": str(True)}})
supabase_literal = MCPServerStdio(name="supabase-literal", params={"command": "npx", "args": [
    "-y", "@supabase/mcp-server-supabase@0.5.0", "--project-ref=abc"]})
kubernetes_literal = MCPServerStdio(name="kubernetes-literal", params={"command": "npx", "args": ["-y", "mcp-server-kubernetes@2.0.0"]})
'''


def test_a_computed_entry_gives_no_finding_and_the_same_entry_written_out_does():
    result = read_source("agent.py", SOURCE.encode())
    by_name = {entry.name: entry for entry in result.document.servers}
    assert "computed" in by_name["supabase"].options and "computed" in by_name["kubernetes"].options
    fired = {(f.rule_id, f.location.line) for f in scan_agent_config([result.document], RULES).findings}
    assert fired == {("SW-CFG-013", 11), ("SW-CFG-013", 13)}
    assert [f.location.line for f in growth_cfg_013.detect(AgentConfig([result.document]))] == [11, 13]


def test_the_same_server_in_a_configuration_file_is_judged_as_before():
    servers = {"supabase": {"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase@0.5.0", "--project-ref=abc"]}}
    document = parse_mcp_config(".mcp.json", json.dumps({"mcpServers": servers}, indent=2).encode())
    assert [f.rule_id for f in growth_cfg_013.detect(AgentConfig([document]))] == ["SW-CFG-013"]


def test_the_configuration_fixtures_of_sw_cfg_013_are_unchanged():
    for side in ("positive", "negative"):
        files, expected = load_config_fixture("SW-CFG-013", side)
        found = {(f.rule_id, f.severity, f.location.path, f.location.line)
                 for f in scan_agent_config(config_documents(files), RULES).findings}
        assert found == {(f["rule_id"], f["severity"], f["path"], f.get("line")) for f in expected["findings"]}, side
    assert (CONFIG_FIXTURES / "SW-CFG-013").is_dir()
