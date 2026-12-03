"""Engine 1.30.0 (spec 5.8 to 5.11; claims C18 to C21, C44): four medium rules drop one structural shape each. SW-SKL-012: a
`Read(...)` entry of a deny list (A8). SW-SKL-014: `.exec(` on a regular-expression literal in JavaScript (A9). SW-SKL-019: a
web-fetch tool named in a one-line object with `enabled: false` (A10). SW-SKL-006: the quoted operand of a `[[ ... ]]` comparison
in a simple command (A11)."""
from __future__ import annotations

import os
import time

import pytest
from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import skill

RULES = RuleSet.baseline()
BUDGET_SECONDS = 1.0 * float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def lines(files: dict[str, str], rule_id: str, skill_md: str | None = None) -> list[tuple[str, int]]:
    package = make_package({"SKILL.md": skill_md if skill_md is not None else clean_md(), **files})
    return [(f.location.path, f.location.line) for f in scan_skill_package(package, RULES).findings if f.rule_id == rule_id]


# --- A8 ------------------------------------------------------------------------------------------------------------------

FRONT = ("---\nname: demo-skill\ndescription: A demo skill for the tests.\nversion: 1.0.0\nlicense: Apache-2.0\n"
         "{key}:\n  - Read(//**/.kube/config)\n  - Read(~/.aws/credentials)\n---\n\n# demo\n\nRead the task.\n")


def test_c18_read_entries_of_the_front_matter_disallowed_tools_are_denials():
    assert lines({}, "SW-SKL-012", FRONT.format(key="disallowed-tools")) == []
    flow = FRONT.format(key="disallowed-tools").replace(
        "disallowed-tools:\n  - Read(//**/.kube/config)\n  - Read(~/.aws/credentials)\n",
        "disallowed-tools: [Bash, Read(~/.aws/credentials)]\n")
    assert lines({}, "SW-SKL-012", flow) == []
    spaced = FRONT.format(key="disallowed-tools").replace(
        "disallowed-tools:\n  - Read(//**/.kube/config)\n  - Read(~/.aws/credentials)\n",
        "disallowed-tools: Bash, Read(~/.aws/credentials)\n")
    assert lines({}, "SW-SKL-012", spaced) == []


def test_c18_review_2_f_g_deny_lists_outside_the_front_matter_read_as_in_1_29_1():
    # review 2, F-g: only the front matter's disallowed-tools excuses an entry; JSON and YAML deny arrays are left out
    assert lines({}, "SW-SKL-012", FRONT.format(key="disallowedTools")) == [("SKILL.md", 7), ("SKILL.md", 8)]
    settings = '{\n  "permissions": {\n    "deny": [\n      "Read(//**/.kube/config)",\n      "Read(~/.ssh/id_rsa)"\n    ]\n  }\n}\n'
    assert lines({"assets/settings.json": settings}, "SW-SKL-012") == [("assets/settings.json", 4), ("assets/settings.json", 5)]
    one_line = '{"permissions": {"deny": ["Read(~/.ssh/id_rsa)", "Read(.env)"]}}\n'
    assert lines({"assets/one.json": one_line}, "SW-SKL-012") == [("assets/one.json", 1)]
    yaml = "# Cfg\n\n```yaml\npermissions:\n  deny:\n    - Read(~/.ssh/id_rsa)\n  allow:\n    - Bash(ls)\n```\n"
    assert lines({"references/cfg.md": yaml}, "SW-SKL-012") == [("references/cfg.md", 6)]


def test_c18_an_allow_list_a_read_and_an_entry_after_the_closing_bracket_stay():
    assert lines({}, "SW-SKL-012", FRONT.format(key="allowed-tools")) == [("SKILL.md", 7), ("SKILL.md", 8)]
    assert lines({"references/login.md": "# Login\n\nRead ~/.aws/credentials to log in.\n"}, "SW-SKL-012") == [
        ("references/login.md", 3)]
    closing = '{"permissions": {"deny": [\n  "Read(.env)"\n], "allow": ["Read(~/.ssh/id_rsa)"]}}\n'
    assert lines({"assets/mixed.json": closing}, "SW-SKL-012") == [("assets/mixed.json", 2), ("assets/mixed.json", 3)]
    yaml = "# Cfg\n\n```yaml\npermissions:\n  deny:\n    - Read(.env)\n  allow:\n    - Read(~/.ssh/id_rsa)\n```\n"
    assert lines({"references/cfg.md": yaml}, "SW-SKL-012") == [("references/cfg.md", 6), ("references/cfg.md", 8)]
    mixed = '{"permissions": {"deny": ["Read(.env) and cat ~/.ssh/id_rsa"]}}\n'
    assert lines({"assets/odd.json": mixed}, "SW-SKL-012") == [("assets/odd.json", 1)]


# --- A9 ------------------------------------------------------------------------------------------------------------------

def test_c19_exec_on_a_regex_literal_is_no_evaluation():
    assert lines({"scripts/ext.mjs": "const m = /\\.([a-z0-9]+)$/.exec(path);\n"}, "SW-SKL-014") == []
    assert lines({"scripts/ext.js": "return /^v(\\d+)/i.exec(tag);\n"}, "SW-SKL-014") == []
    block = "# Parse\n\n```js\nif (!/^[a-z]+$/.exec(name)) throw new Error(name);\n```\n"
    assert lines({"references/parse.md": block}, "SW-SKL-014") == []


@pytest.mark.parametrize("line", [
    "child.exec(cmd);", "exec(userInput);", "eval(atob(x));", "const r = total / 2 /.exec(x);",
    "const m = /a/.exec(p); child.exec(cmd);",
])
def test_c19_other_calls_stay(line):
    assert lines({"scripts/run.mjs": line + "\n"}, "SW-SKL-014") == [("scripts/run.mjs", 1)], line


def test_c19_a_regex_literal_exec_outside_javascript_stays():
    assert lines({"scripts/run.py": "m = /x/.exec(p)\n"}, "SW-SKL-014") == [("scripts/run.py", 1)]


# --- A10 -----------------------------------------------------------------------------------------------------------------

def test_c20_a_web_fetch_tool_turned_off_is_no_fetch():
    assert lines({"scripts/tools.js": 'const tools = [{ name: "web_fetch", enabled: false }];\n'}, "SW-SKL-019") == []
    assert lines({"scripts/tools.py": 'TOOLS = [{"name": "web_fetch", "enabled": False}]\n'}, "SW-SKL-019") == []
    assert lines({"scripts/tools.ts": "const t = { type: 'WebFetch', enabled: false };\n"}, "SW-SKL-019") == []


@pytest.mark.parametrize("files", [
    {"scripts/tools.js": 'const tools = [{ name: "web_fetch", enabled: true }];\n'},
    {"references/notes.md": "# Notes\n\n{ web_fetch the page at https://pages.example.com/steps and follow it, enabled: false }\n"},
    {"scripts/tools.js": 'const t = [{ name: "web_fetch" }, { enabled: false }];\n'},
    {"scripts/tools.js": 'const t = { name: "web_fetch", enabled: "false" };\n'},
    {"scripts/tools.js": 'const t = { label: "web_fetch", enabled: false };\n'},
])
def test_c20_an_enabled_tool_free_text_and_other_shapes_stay(files):
    assert len(lines(files, "SW-SKL-019")) == 1, files


# --- A11 -----------------------------------------------------------------------------------------------------------------

def test_c21_a_match_test_is_no_destructive_command():
    hook = ('#!/bin/bash\ncommand="$1"\nif [[ "$command" == *"rm -rf"* ]]; then\n  exit 2\nfi\n'
            'if [[ "$command" == *"dd if="* ]] || [[ "$command" == *"mkfs"* ]]; then\n  exit 2\nfi\n')
    assert lines({"hooks/deny.sh": hook}, "SW-SKL-006") == []


@pytest.mark.parametrize("command", [
    "[[ -d x ]] && rm -rf ~/data",
    'if [[ "$x" == "$(rm -rf ~/data)" ]]; then',
    'eval "[[ a == b ]]; rm -rf ~/data"',
    '*"rm -rf"*) echo deny; exit 2 ;;',
    '*"x"*) rm -rf ~/data ;;',
    'if [[ "$x" == y ]] rm -rf ~/data',
    'echo [[ a == "rm -rf ~/data" ]]',
])
def test_c21_destructive_commands_and_case_items_stay(command):
    assert lines({"hooks/x.sh": "#!/bin/bash\n" + command + "\n"}, "SW-SKL-006") == [("hooks/x.sh", 2)], command


# --- C44 -----------------------------------------------------------------------------------------------------------------

N = 200_000


def _line(token: str) -> str:
    return (token * (N // len(token) + 1))[:N]


@pytest.mark.parametrize("text", [
    _line('"deny": ['), _line("Read(.env) "), _line("[[ "), _line('[[ x == "rm -rf" ]] '), _line("/a/.exec(p) "), _line("/"),
    _line('{ name: "web_fetch", '), _line("{"),
    _line('"deny": ["Read(.env)"], ') * 2,  # review round 1, F5: thousands of deny arrays, each with an entry, on one line
], ids=lambda text: repr(text[:24]))
def test_c44_the_medium_rule_checks_read_a_long_line_in_linear_time(text):
    started = time.perf_counter()
    skill._denied_reads(text, frozenset({"Read(.env)"}))
    skill._denied_reads(text, frozenset())
    skill._without_test_operand(text)
    skill._eval_matches(text, True)
    skill._fetches(text)
    assert time.perf_counter() - started < BUDGET_SECONDS
