"""Engine 1.40.0: the CHANGELOG and the README say what the release changes, in plain English (no em or en dash, no exclamation mark),
with the sentences the changes are known by, what a project can see change, and the list the README holds on what the masks leave."""
from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")
WRAPPERS = (ROOT / "wrappers" / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


ENTRY = CHANGELOG[CHANGELOG.index("## 1.40.0 (2026-12-20)"):CHANGELOG.index("## 1.39.0 (2026-12-18)")]


def test_the_changelog_has_the_1_40_0_section_first_and_says_what_changed():
    assert CHANGELOG.startswith("# Changelog\n\n## 1.49.0 (2026-12-27)\n")  # 1.49.0, 1.48.0, 1.47.0, 1.46.0, 1.45.1, 1.45.0, 1.44.0, 1.43.1, 1.43.0, 1.42.0 and 1.41.0 sit above it
    assert re.findall(r"^## (\S+) \(", CHANGELOG, re.M)[:3] == ["1.49.0", "1.48.0", "1.47.0"]
    entry = flat(ENTRY)
    for needle in ("rules version is 2026.12.19", "`text/event-stream`", "In any other stream the entries of every reading are judged",
                   "A server that leaves the stream open after its answer is such a case",
                   "could show the probe another tool list than a client reads", "could send the body slowly and hold a request past its 10 seconds",
                   "keeps the hash the lock already holds for a list that was not read whole", "is masked as in 1.39.0, because", "`probe_list_incomplete`",
                   "`tools_partial` and `capabilities_unread`", "`Bearer%20<token>`", "`Basic+<token>`", "`{token}=`", "`params[token]=`",
                   "`Bearer:<token>`", "`token%3D<value>`", "`https://[abc:]/mcp`", "`::ffff:102:304`",
                   "`{name, source, changed, off, exit_code}`", "carries every finding at the rule's own severity and names this preset",
                   "`GRADED_SEVERITIES`", "SW-MCP-012 and SW-DEP-001", "`registry_server_unreachable`", "`not_admitted_reason`"):
        assert needle in entry, needle
    assert not re.search("[\u2013\u2014!]", ENTRY)


def test_the_changelog_says_what_a_project_can_see_change():
    entry = flat(ENTRY)
    for needle in ("now gives SW-MCP-001 at high and the notice", "gives the findings on its tools", "so a project that failed on it can pass", "such as `http://[abc:]/`, now gives SW-A2A-001",
                   "can fail `--fail-on` on content 1.39.0 did not report",
                   "only when the scanner and Spellwarden's service are both on the new form", "move the scanner to 1.40.0",
                   "a baseline entry or an acceptance of SW-REG-002 on such a server no longer matches and has to be written again",
                   "SW-REG-003 (high) in place of SW-REG-002 (high)", "Nothing changes for a server with a name or an IPv4 address"):
        assert needle in entry, needle


def test_the_readme_limits_say_how_the_probe_reads_a_stream_and_what_the_masks_leave():
    text = flat(README)
    for needle in ("Since 1.40.0 the probe reads an answer that arrives as an event stream", "its answer was larger than the probe reads (1 MiB)",
                   "its answer did not arrive whole within the probe's size and time limits", "SW-MCP-001 stays high",
                   "or a ping before the answer is skipped, as a client skips it", "so the probe does not guess",
                   "`its answer can be read in more than one way or did not end`", "the probe does not open the second stream",
                   "a number of more than 4,300 digits or a batch; a head of more than 100 fields; a success status other than 200",
                   "is masked as in 1.39.0, because the finding's fingerprint is computed from it", "the stored hash of a list it did not read whole",
                   "Left unmasked when the value is short (a run of 20 or more characters that holds a letter and a digit is cut as everywhere): "
                   "`Bearer:<token>`, `Bearer=<token>`, `Bearer&nbsp;<token>`, `Bearer\\u0020<token>`, "
                   '`Bearer "<token>"`, `token%3D<value>`, `/x%0Akey=<value>/` and `/key%0A=<value>/`'):
        assert needle in text, needle


def test_the_readme_and_the_wrappers_say_what_the_upload_carries_and_the_registry_says_why():
    text = flat(README)
    assert ("the upload carries every finding at the rule's own severity and the exit code they give, and names the preset and the exit "
            "code of this run, while the reports written and the process exit code are the preset's") in text
    assert "In connected mode the upload keeps each rule's own severity and names the preset the check ran under." in flat(WRAPPERS)
    assert ("`not_admitted_reason: \"unreachable\"`" in text and "the notice `registry_server_unreachable` names up to three such servers" in text)


def test_the_readme_s_registry_section_says_what_changes_for_a_server_at_an_ipv6_address():
    section = flat(README[README.index("#### The gate"):])
    for needle in ("the identity of a remote server at an IPv6 address holds the address in brackets",
                   "only when the scanner and Spellwarden's service both use that form", "move the scanner to 1.40.0",
                   "write a baseline entry or an acceptance of SW-REG-002 on such a server again",
                   "nothing changes for a server with a name or an IPv4 address"):
        assert needle in section, needle
