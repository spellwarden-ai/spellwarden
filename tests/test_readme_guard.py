"""Engine 1.31.0 spec 10 and claim B18, the P6-12 half (plan 2 adds the runtime table, the exports and P6-11): the README says
what `spellwarden guard` does and never does, how to configure it in Claude Code and Cursor, what the client and its log see,
its exit codes, its limits and the start time measured with tests/guard_timing.py; the lock file, probing, exit codes, limits,
connected mode and compatibility sections name the change; the CHANGELOG has the P6-12 sub-section under the one 1.31.0
heading. Plain English: no em dash, no en dash, no exclamation mark in the new text."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")
GUARD_HEADING = "### `spellwarden guard`: a pin guard when an MCP server starts"


def flat(text: str) -> str:
    return " ".join(text.split())


def section(heading: str) -> str:
    start = README.index(heading)
    end = README.find("\n### ", start + len(heading))
    return README[start:end if end != -1 else len(README)]


def paragraph(start: str) -> str:
    begin = README.index(start)
    return flat(README[begin:README.index("\n\n", begin)])


def plain(text: str) -> None:
    for character in ("\u2014", "\u2013", "!"):
        assert character not in text, character


def p6_12() -> str:
    return CHANGELOG[CHANGELOG.index("### P6-12: spellwarden guard"):CHANGELOG.index("### P5-2: the analyzer measured")]


def test_the_usage_block_lists_the_approval_and_the_guard_after_the_lock_line():
    assert ("spellwarden lock [PATH] [--check | --probe] [--follow-links]\n"
            "spellwarden lock [PATH] --approve ITEM [--approve ITEM]... [--probe] [--follow-links]\n"
            "spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...\n") in README


def test_the_guard_section_holds_the_configurations_the_promises_the_exit_codes_and_the_measured_time():
    raw = section(GUARD_HEADING)
    text = flat(raw)
    assert README.index("### Probing: `--probe`") < README.index(GUARD_HEADING) < README.index("### Known vulnerabilities")
    for needle in ("claude mcp add --scope project orders -- spellwarden guard --item .mcp.json#orders -- npx -y orders-mcp@1.4.2",
                   '"args": ["guard", "--item", ".mcp.json#orders", "--", "npx", "-y", "orders-mcp@1.4.2"]',
                   '"--item", ".cursor/mcp.json#orders", "--lock", "${workspaceFolder}/.spellwarden/lock.json"',
                   "It makes no network call of its own", "holds no credential",
                   "never reads, changes or logs a tool call, a tool result, a prompt body or a resource's contents",
                   "`spellwarden lock --approve .mcp.json#orders`", "nothing is approved on first use",
                   'withheld tool "read_order" of .mcp.json#orders: it differs from the approved definition in its description or input '
                   'schema.', "it differs from the approved definition only in members the probe does not compare",
                   "| 2 | The guard did not start the server", "`128 + n`", "`cmd /c npx ...`",
                   "follow each client's documentation"):
        assert needle in text, needle
    assert re.search(r"the guard adds about \d+ ms to a server's start \(median of 20 starts of the fixture server, "
                     r"Python 3\.1[1-3], on [^,()]+, measured on 2026-12-\d\d\) and about \d+ ms to a 1 MiB tool result", text)
    plain(raw)


def test_the_guard_section_lists_what_the_guard_does_not_do():
    text = flat(section(GUARD_HEADING))
    for needle in ("a tool whose title, annotations (`readOnlyHint`, `destructiveHint`), output schema or `_meta` changes after "
                   "approval is withheld too", "That second hash ignores no line ending and no Unicode form",
                   "does not refuse a call that names it", "passes tool results, prompt bodies and resource contents as the "
                   "bytes the server sent", "longer than 16 MiB", "(sampling, elicitation)", "could rewrite the lock file",
                   "the lock's diff in version control", "`claude mcp add --scope project`",
                   "`python -m spellwarden_cli guard`", "`uvx spellwarden guard`", "It guards stdio servers only"):
        assert needle in text, needle


def test_the_lock_probing_limits_exit_codes_connected_and_compatibility_sections_name_the_change():
    lock = paragraph("Since 1.31.0 `spellwarden lock --approve ITEM`")
    for needle in ('"format": 2', "all or nothing", "60 seconds", "`${NAME:-default}`", "`${workspaceFolder}`",
                   "`cwd` and `envFile` keys are not read", "`tools_not_compared`",
                   "A scanner older than 1.31.0 refuses a lock that holds a format 2 item",
                   "upgrade every scanner that reads the lock before approving a stdio server",
                   "Approve only a server you would start yourself"):
        assert needle in lock, needle
    assert "A stdio server is never probed" in flat(section("### Probing: `--probe`"))
    limits = paragraph("Since 1.31.0 `spellwarden guard` follows the same rule.")
    for needle in ("16 MiB", "10,000 definitions", "fails closed", "is withheld, never passed", "copied as bytes", "10 MiB",
                   "60 seconds a server", "2,000 characters"):
        assert needle in limits, needle
    assert "`spellwarden guard` has exit codes of its own" in flat(section("### Exit codes"))
    assert "**Guard lines.** Since 1.31.0" in README
    assert ("Since 1.31.0 the lock schema's `mcp-tools` item also has format 2, written only by `lock --approve`; a scanner older "
            "than 1.31.0 refuses a lock that holds one (exit 2).") in flat(section("### Schemas and compatibility"))
    for text in (lock, limits, paragraph("**Guard lines.** Since 1.31.0")):
        plain(text)


def test_the_changelog_has_the_p6_12_sub_section_under_the_one_1_31_0_heading():
    assert CHANGELOG.count("## 1.31.0 (unreleased)") == 1
    head = flat(CHANGELOG[CHANGELOG.index("## 1.31.0 (unreleased)"):CHANGELOG.index("### P6-8:")])
    assert "(P6-12)" in head
    assert CHANGELOG.index("### P6-13:") < CHANGELOG.index("### P6-12: spellwarden guard") < CHANGELOG.index("### P5-2:")
    body = flat(p6_12())
    for needle in ("`spellwarden guard --item ITEM [--lock PATH] -- COMMAND [ARG]...`", "`spellwarden lock --approve ITEM`",
                   "A scanner older than 1.31.0 refuses a lock that holds an `mcp-tools` item of format 2 (exit 2)",
                   "`tools_not_compared`", "read the command inside a guard line", "`spellwarden_scan.mcp_entries`"):
        assert needle in body, needle
    plain(p6_12())


def test_the_changelog_and_sw_cfg_015_say_that_sw_cfg_015_reads_a_guard_line():
    body = flat(p6_12())
    assert "The configuration rules (`SW-CFG-003`, `SW-CFG-015` and the packages a server launches)" in body
    from spellwarden_scan.rules import growth_cfg_015

    doc = flat(growth_cfg_015.__doc__)
    assert ("For a guard line (`spellwarden guard ... -- COMMAND`, engine 1.31.0 spec 6.10) the command after `--` is the launch, "
            "each argument reported at its own `args` index; a guard started through another program is not read through "
            "(decision D34).") in doc


def test_m7_the_readme_and_the_spec_say_a_spellwarden_program_at_any_path_is_read_as_the_guard():
    """1.31.0 review m7: `command_identity("./spellwarden", guard line)` takes the identity of the command after `--`, as
    `./npx` is read as npx; the README says so where it describes the entry, and the spec's security flag 5 no longer says a
    program at another path never takes on that identity."""
    from spellwarden_scan import identity

    words = ["guard", "--item", ".mcp.json#o", "--", "npx", "-y", "orders-mcp@1.4.2"]
    assert identity.command_identity("./spellwarden", words, {}) == identity.command_identity("npx", words[5:], {})
    text = flat(section(GUARD_HEADING))
    assert ("A program named `spellwarden` at any path is read as the guard, as `./npx` is read as npx, so a script of that "
            "name in the repository passes as the server after its `--`") in text
    plain(text)
    spec = flat((ROOT / "docs" / "specs" / "2026-12-03-engine-1-31-0-runtime-wrappers-and-guard.md").read_text(encoding="utf-8"))
    assert "a program named exactly `spellwarden` at any path (`./spellwarden`, `/tmp/x/spellwarden.bat`) does" in spec
