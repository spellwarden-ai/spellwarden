"""Engine 1.31.0 (spec section 9 for P6-13, 8.5; roadmap P6-13 "Update the scope page source"): the README says per framework,
per file and per form what a scan reads in framework code, what it does not read, the computed-value notice, the limits and exit
code, the lock, the probe and the compatibility statement; the CHANGELOG has the P6-13 sub-section under one 1.31.0 (2026-12-04)
heading. Plain English: no em dash, no en dash, no exclamation mark in the new text."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8").replace("\r\n", "\n")
CHANGELOG = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8").replace("\r\n", "\n")


def flat(text: str) -> str:
    return " ".join(text.split())


def section(heading: str) -> str:
    start = README.index(heading)
    end = README.find("\n### ", start + len(heading))
    return flat(README[start:end if end != -1 else len(README)])


def paragraph(start: str) -> str:
    begin = README.index(start)
    return flat(README[begin:README.index("\n\n", begin)])


def _plain(text: str) -> None:
    for character in ("—", "–", "!"):
        assert character not in text, character


def test_the_scope_says_what_is_checked_and_what_is_not():
    head = flat(README[README.index("## What it checks and what it does not"):README.index("## Report a miss")])
    assert ("since 1.31.0, the MCP servers that LangChain and LangGraph code and OpenAI Agents SDK code declare, in Python, "
            "notebooks, JavaScript and TypeScript") in head
    assert "look for MCP servers declared in program code other than the forms of the two frameworks it reads" in head


def test_what_a_scan_reads_has_the_row_and_the_paragraph_per_framework_file_and_form():
    text = section("### What a scan reads")
    assert "| MCP server in framework code | since 1.31.0, in a framework project" in text
    for needle in ("`langchain-mcp-adapters`, `langchain`, `openai-agents`, `@langchain/mcp-adapters` or `@openai/agents`",
                   "`.py`, `.ipynb`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx`",
                   "`SW-CFG-001` to `004`, `010`, `013`, `015`; `SW-MCP` rules under `--probe`"):
        assert needle in text, needle
    body = paragraph("MCP servers in framework code. Since 1.31.0")
    for needle in ("`MultiServerMCPClient` of `langchain_mcp_adapters`", "`MCPAdapter` of `langchain.mcp`",
                   "`MCPServerStdio`, `MCPServerSse` and `MCPServerStreamableHttp` of `agents.mcp`", "`HostedMCPTool` of `agents`",
                   "`MultiServerMCPClient` and `MCPAdapter` of `@langchain/mcp-adapters`", "`fullCommand`",
                   "`MCPServerStreamableHttp`, `MCPServerSSE` and `hostedMcpTool` of `@openai/agents` or `@openai/agents-core`",
                   "the standard `ast` module", "tree-sitter", "Nothing is imported or run", "through at most 8 names",
                   "never changed in place", "a name bound twice or changed in place",
                   "not passed to a call that may change it", "the field `the declaration class`",
                   "the reference `${X}`", "a hard-coded fallback secret is judged", "`framework_declaration_computed`",
                   "`SW-CFG-013` makes no finding on a server part of which is computed", "`<form>#N`",
                   "the connected registry gate does not judge them", "Not read:", "`.pyi` and `.d.ts` files", "`*.min.js`",
                   "FastMCP's `Client`", "`StdioServerParameters`", "`load_mcp_tools`", "`require_approval`",
                   "so `SW-CFG-012` judges no server declared in code",
                   "Precision of the configuration rules on framework declarations has not been measured"):
        assert needle in body, needle
    _plain(body)


def test_exit_codes_limits_lock_probe_and_compatibility():
    assert ("a framework source file that names a framework module in an import and does not parse, declares more than 200 servers "
            "or is over 10 MiB, or more framework source than 20,000 files or 256 MiB (since 1.31.0)") in section("### Exit codes")
    limits = section("### Limits")
    for needle in ("Since 1.31.0 the source files of a framework project are repository content too", "the error `unreadable`",
                   "a part that names a declaration class or lies inside a declaration",
                   "the error `truncated` (the first 200 are judged)", "the error `framework_code_limit`",
                   "at most 50 notices per file and then one with the count left out, an output cap",
                   "Since 1.31.0 the limit also covers the reading of framework source files"):
        assert needle in limits, needle
    lock = section("### The lock file: `.spellwarden/lock.json`")
    assert "Since 1.31.0 an MCP server declared in framework code is an `mcp-server` item `<file>#<name>`" in lock
    assert "the source file itself is no item" in lock
    assert ("Since 1.31.0 a server declared in framework code is probed the same way, under its item `<file>#<name>`, and "
            "`lock --probe` pins its tools under that path.") in section("### Probing: `--probe`")
    compatibility = section("### Schemas and compatibility")
    assert ("Since 1.31.0 a repository with framework code has new `mcp-server` items, new lock items (a stale lock, exit 3, until "
            "`spellwarden lock` runs once) and possibly new `SW-CFG` findings at the source file and line; the error code "
            "`framework_code_limit` and the notice code `framework_declaration_computed` are new") in compatibility
    for text in (limits, lock, compatibility):
        _plain(text)


def test_the_changelog_has_one_unreleased_heading_with_the_p6_13_sub_section():
    # 1.31.1: the patch's entry sat on top; 1.32.0 (reviewed lines) is above it now, and 1.31.1 stays right above 1.31.0
    assert CHANGELOG.startswith("# Changelog\n\n## ")
    assert CHANGELOG.index("\n## 1.31.0 (2026-12-04)\n") < CHANGELOG.index("\n## 1.30.1 (2026-12-04)\n")
    headings = [part.split("\n", 1)[0] for part in CHANGELOG.split("\n## ")[1:]]
    assert headings.index("1.31.1 (2026-12-05)") + 1 == headings.index("1.31.0 (2026-12-04)")
    assert CHANGELOG.count("## 1.31.0") == 1
    entry = CHANGELOG[CHANGELOG.index("## 1.31.0 (2026-12-04)"):CHANGELOG.index("## 1.30.1 (2026-12-04)")]
    assert "### P6-13: MCP servers declared in agent framework code" in entry
    text = flat(entry)
    for needle in ("Rules version 2026.12.5", "`framework_code_limit`", "`framework_declaration_computed`", "`tree-sitter`",
                   "needs a C compiler there", "`spellwarden_scan.codeservers`", "SW-CFG-013 makes no finding",
                   "never changed in place",
                   "Precision of the configuration rules on framework declarations has not been measured"):
        assert needle in text, needle
    _plain(entry)
