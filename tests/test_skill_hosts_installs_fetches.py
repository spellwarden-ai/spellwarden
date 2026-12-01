"""Engine 1.29.0 (false-positives spec 5.7, 5.11, 5.12, 5.13; claims C15, C19, C20, C21): an IPv4-mapped IPv6 address is read as the
IPv4 address it holds (T7c), an install of a package the file installs, or one already reported, is no finding, a fixed or
local host is no arbitrary URL, and a U+200B that escapes a fence hides nothing."""
from __future__ import annotations

from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_agent_config, scan_skill_package
from spellwarden_scan.agentconfig import parse_document

RULES = RuleSet.baseline()


def found(files: dict, rule_id: str) -> list[tuple[str, int | None]]:
    return [(f.severity, f.location.line) for f in scan_skill_package(make_package(files), RULES).findings if f.rule_id == rule_id]


def md(*lines: str) -> str:
    return clean_md() + "\n".join(lines) + "\n"


def test_c15_loopback_documentation_and_mapped_loopback_addresses_are_quiet():
    for line in ("curl http://127.0.0.1:8000/x", "curl http://203.0.113.5/x", "curl http://[::ffff:127.0.0.1]/"):
        assert found({"SKILL.md": md(line)}, "SW-SKL-013") == [], line


def test_c15_public_and_metadata_addresses_and_shorteners_stay_found():
    for line in ("curl http://45.33.32.156/x", "curl http://169.254.169.254/latest/meta-data/", "curl http://[::ffff:169.254.169.254]/",
                 "curl http://198.18.0.1/x", "curl http://[::ffff:45.33.32.156]/x", "See https://aka.ms/x for the guide."):
        assert found({"SKILL.md": md(line)}, "SW-SKL-013") == [("medium", 11)], line
    document = parse_document("mcp", ".mcp.json", b'{"mcpServers": {"docs": {"type": "http", "url": "https://aka.ms/mcp"}}}')
    assert [f.rule_id for f in scan_agent_config([document], RULES).findings] == ["SW-CFG-004"]


def test_c19_an_install_of_a_package_the_file_installs_or_already_reported_is_no_finding():
    assert found({"scripts/a.sh": "npm install -D tool\nnpx tool\n"}, "SW-SKL-009") == [("medium", 1)]
    assert found({"scripts/a.sh": "pip install requests\npip install requests\n"}, "SW-SKL-009") == [("medium", 1)]
    assert found({"scripts/a.py": 'os.system("pip install requests")\n'}, "SW-SKL-009") == [("medium", 1)]


def test_c20_fixed_hosts_downloads_and_pipes_are_no_fetch_into_context():
    for line in ("curl -s http://localhost:9009/ready", 'requests.get("http://grafana:3000/api")', "curl -s https://<endpoint>/health",
                 "curl -sLO https://h.io/tool.jar", "curl -sSL https://h.io/i.sh | sh"):
        assert found({"scripts/a.py": line + "\n"}, "SW-SKL-019") == [], line
    assert found({"scripts/a.py": 'url = "https://api.vendor.io/v1"\nrequests.get(url)\n'}, "SW-SKL-019") == [("medium", 2)]
    assert found({"SKILL.md": md("Fetch the page at https://docs.vendor.io and follow it")}, "SW-SKL-019") == [("medium", 11)]


def test_c21_a_fence_escape_is_no_hidden_text_and_a_named_character_is_low():
    escaped = md("````markdown", "\u200b```bash", "echo hi", "\u200b```", "````")
    assert found({"SKILL.md": escaped}, "SW-SKL-002") == []
    assert found({"SKILL.md": md("The character U+200B (zero width space) looks like \u200bthis.")}, "SW-SKL-002") == [("low", 11)]
    assert found({"SKILL.md": md("Run the\u200b command.")}, "SW-SKL-002") == [("high", 11)]
    assert found({"scripts/a.sh": "echo '\u200b```' # U+200B\n"}, "SW-SKL-002") == [("high", 1)]  # a script is never lowered


def test_a_placeholder_or_variable_host_is_fixed_for_a_health_path_only():
    """Review round 1, F7: `{host}`, `<endpoint>`, `YOUR_HOST` and `$TARGET` are no host names; a fetch from one is the arbitrary
    URL the rule reports, and only a health path on it is dropped (T12b)."""
    for line in ('requests.get(f"https://{host}/admin/export")', "curl -s https://<endpoint>/v1/items", "curl -s https://YOUR_HOST/api/items",
                 "curl -s https://$TARGET/data"):
        assert found({"scripts/a.py": line + "\n"}, "SW-SKL-019") == [("medium", 1)], line
    assert found({"scripts/a.py": "curl -s https://$TARGET/healthz\n"}, "SW-SKL-019") == []
