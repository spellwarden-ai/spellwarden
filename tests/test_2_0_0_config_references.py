"""2.0.0: a reference to a plugin's own setting and a braced placeholder are no written secret (SW-CFG-002, SW-CFG-010)."""
import json

import pytest

from spellwarden_scan.agentconfig import parse_mcp_config
from spellwarden_scan.rules import RuleSet
from spellwarden_scan.scan import scan_agent_config

FAKE = "q7Zk2" + "Vw9Lx4Rt8Bn1"


def _rules(where: str, name: str, value: str) -> set[str]:
    server = {"type": "http", "url": "https://api.example.com/mcp", "headers": {name: value}} if where == "headers" \
        else {"command": "node", "args": ["server.js"], "env": {name: value}}
    document = parse_mcp_config(".mcp.json", json.dumps({"mcpServers": {"one": server}}).encode())
    findings = scan_agent_config([document], RuleSet.baseline()).findings
    return {finding.rule_id for finding in findings} & {"SW-CFG-002", "SW-CFG-010"}


@pytest.mark.parametrize(("where", "name", "value"), [
    ("env", "GOOGLE_API_KEY", "${user_config.GOOGLE_API_KEY}"),
    ("headers", "Authorization", "Bearer ${user_config.api_token}"),
    ("headers", "Authorization", "Bearer {your-token}"),
    ("headers", "Authorization", "Bearer {{API_KEY}}"),
    ("headers", "Authorization", "Token <your-token>"),
    ("headers", "Authorization", "Token ${GITHUB_TOKEN}"),
    ("headers", "X-Api-Key", "{your-api-key}"),
])
def test_a_reference_or_a_placeholder_is_no_written_secret(where: str, name: str, value: str) -> None:
    assert _rules(where, name, value) == set()


@pytest.mark.parametrize(("where", "name", "value", "rule"), [
    ("env", "GOOGLE_API_KEY", FAKE, "SW-CFG-010"),
    ("env", "GOOGLE_API_KEY", "${user_config.KEY}" + FAKE, "SW-CFG-010"),
    ("env", "GOOGLE_API_KEY", "${user_config.KEY:-" + FAKE + "}", "SW-CFG-010"),
    ("env", "GOOGLE_API_KEY", "{" + FAKE + "}", "SW-CFG-010"),
    ("env", "GOOGLE_API_KEY", "{your-token}" + FAKE, "SW-CFG-010"),
    ("headers", "Authorization", "Token " + FAKE, "SW-CFG-010"),
    ("headers", "Authorization", "Token <your-token> " + FAKE, "SW-CFG-010"),
    ("headers", "Authorization", "Bearer " + FAKE, "SW-CFG-002"),
    ("headers", "Authorization", "Bearer {" + FAKE + "}", "SW-CFG-002"),
])
def test_a_value_beside_or_inside_one_is_reported_as_before(where: str, name: str, value: str, rule: str) -> None:
    assert _rules(where, name, value) == {rule}
