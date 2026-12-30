"""2.0.0: a reference to a plugin's own setting and a braced placeholder are no written secret (SW-CFG-002, SW-CFG-010)."""
import json

import pytest

from spellwarden_scan.agentconfig import parse_mcp_config
from spellwarden_scan.rules import RuleSet
from spellwarden_scan.scan import scan_agent_config

FAKE = "q7Zk2" + "Vw9Lx4Rt8Bn1"


def _found(where: str, name: str, value: str) -> list:
    server = {"type": "http", "url": "https://api.example.com/mcp", "headers": {name: value}} if where == "headers" \
        else {"command": "node", "args": ["server.js"], "env": {name: value}}
    document = parse_mcp_config(".mcp.json", json.dumps({"mcpServers": {"one": server}}).encode())
    findings = scan_agent_config([document], RuleSet.baseline()).findings
    return [finding for finding in findings if finding.rule_id in ("SW-CFG-002", "SW-CFG-010")]


def _rules(where: str, name: str, value: str) -> set[str]:
    return {finding.rule_id for finding in _found(where, name, value)}


@pytest.mark.parametrize(("where", "name", "value"), [
    ("env", "GOOGLE_API_KEY", "${user_config.GOOGLE_API_KEY}"),
    ("headers", "Authorization", "Bearer ${user_config.api_token}"),
    ("headers", "Authorization", "Token <your-token>"),
    ("headers", "Authorization", "Token ${GITHUB_TOKEN}"),
])
def test_a_reference_or_a_placeholder_is_no_written_secret(where: str, name: str, value: str) -> None:
    assert _rules(where, name, value) == set()


@pytest.mark.parametrize(("name", "value", "rule", "before"), [
    ("Authorization", "Bearer {your-token}", "SW-CFG-002", "critical"), ("Authorization", "Bearer {{API_KEY}}", "SW-CFG-002", "critical"),
    ("Authorization", "Token {your-token}", "SW-CFG-010", "high"), ("X-Api-Key", "{your-api-key}", "SW-CFG-010", "high"), ("X-Api-Key", "{HarbourSharedKey}", "SW-CFG-010", "high"),
])
def test_a_name_in_braces_is_shown_at_low_and_judged_as_before(name: str, value: str, rule: str, before: str) -> None:
    """A secret of letters can stand in braces too."""
    assert [(finding.rule_id, finding.severity, finding.lowered_from) for finding in _found("headers", name, value)] == [(rule, "low", before)]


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
