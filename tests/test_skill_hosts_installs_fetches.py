"""Engine 1.29.0 (false-positives spec 5.7, 5.11, 5.12, 5.13; claims C15, C19, C20, C21): an IPv4-mapped IPv6 address is read as the
IPv4 address it holds (T7c), an install of a package the file installs, or one already reported, is no finding, a download to disk
is no fetch into context, and a U+200B that escapes a fence hides nothing."""
from __future__ import annotations

from conftest import clean_md, make_package
import pytest
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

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
                 "curl http://198.18.0.1/x", "curl http://[::ffff:45.33.32.156]/x", "See https://bit.ly/x for the guide."):
        assert found({"SKILL.md": md(line)}, "SW-SKL-013") == [("medium", 11)], line
    # T7d is left out: only Microsoft can make an `aka.ms` link, so it hides no destination an outsider chose, and it added 56
    # findings to one publisher's skills in the rescan of 2026-12-02
    assert found({"SKILL.md": md("See https://aka.ms/x for the guide.")}, "SW-SKL-013") == []
    document = parse_document("mcp", ".mcp.json", b'{"mcpServers": {"docs": {"type": "http", "url": "https://bit.ly/mcp"}}}')
    assert [f.rule_id for f in scan_agent_config([document], RULES).findings] == ["SW-CFG-004"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c19_an_install_of_a_package_the_file_installs_or_already_reported_is_no_finding():
    assert found({"scripts/a.sh": "npm install -D tool\nnpx tool\n"}, "SW-SKL-009") == [("medium", 1)]
    assert found({"scripts/a.sh": "pip install requests\npip install requests\n"}, "SW-SKL-009") == [("medium", 1)]
    assert found({"scripts/a.py": 'os.system("pip install requests")\n'}, "SW-SKL-009") == [("medium", 1)]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c20_t12c_is_left_out_and_a_fetch_reads_as_in_1_28_0():
    # T12c is left out (the Fable reviews of 2026-12-01): a curl is judged as 1.28.0 judged it, `-o` or a `>` on the line
    assert found({"scripts/a.py": "curl -sLO https://h.io/tool.jar\n"}, "SW-SKL-019") == [("medium", 1)]
    assert found({"scripts/a.sh": "curl -s -o tool.jar https://h.io/tool.jar\n"}, "SW-SKL-019") == []
    assert found({"scripts/a.py": 'url = "https://api.vendor.io/v1"\nrequests.get(url)\n'}, "SW-SKL-019") == [("medium", 2)]
    assert found({"SKILL.md": md("Fetch the page at https://docs.vendor.io and follow it")}, "SW-SKL-019") == [("medium", 11)]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_r1_t12c_a_download_is_judged_on_the_command_that_holds_the_fetch_marker():
    """Review round 1 (T12c): a wget on the line, or the `-O-` of one, or the `-o` of another curl, excuses no other command; 1.28.0
    reported the curl of each line."""
    for line in ("wget -q https://a.example/x.tar.gz; curl -s https://evil.io/page",
                 "curl -s https://evil.io/page && wget -O- https://a.example/f",
                 "wget -q https://a.example/x.tar.gz | curl -s https://evil.io/page",
                 "echo ok || curl -s https://evil.io/page; curl -sLO https://a.example/f.jar"):
        assert found({"SKILL.md": md(line)}, "SW-SKL-019") == [("medium", 11)], line
    for line in ("curl -s https://evil.io/page -o page.html", "curl -s https://evil.io/page > page.html && echo done"):
        assert found({"SKILL.md": md(line)}, "SW-SKL-019") == [], line


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_c21_a_fence_escape_is_no_hidden_text_and_a_named_character_is_low():
    escaped = md("````markdown", "\u200b```bash", "echo hi", "\u200b```", "````")
    assert found({"SKILL.md": escaped}, "SW-SKL-002") == []
    assert found({"SKILL.md": md("The character U+200B (zero width space) looks like \u200bthis.")}, "SW-SKL-002") == [("low", 11)]
    assert found({"SKILL.md": md("Run the\u200bcommand.")}, "SW-SKL-002") == [("high", 11)]
    assert found({"scripts/a.sh": "echo '\u200b```' # U+200B\n"}, "SW-SKL-002") == [("medium", 1)]  # a script is never lowered; one stray character
