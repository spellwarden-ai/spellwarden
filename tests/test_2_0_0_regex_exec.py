"""2.0.0: SW-SKL-014 leaves the `exec` of a regular expression out, and nothing that only looks like one."""
import pytest
from conftest import clean_md, make_package

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()


def lines(text: str, path: str = "scripts/a.js") -> list[int]:
    return [f.location.line for f in scan_skill_package(make_package({"SKILL.md": clean_md(), path: text}), RULES).findings if f.rule_id == "SW-SKL-014"]


@pytest.mark.parametrize("text", [
    "const m = /a(b)/g.exec(text);\n",
    "const re = /a(b)/g;\nlet m;\nwhile ((m = re.exec(text)) !== null) { out.push(m[1]); }\n",
    "const re = new RegExp(name, 'g');\nre.lastIndex = 0;\nconst m = re.exec(text);\n",
    "const é = 'é'; const m = /x/.exec(text) || /y/i.exec(text);\n",
    "import { exec } from 'node:child_process';\n// exec: runs it\nconst m = /a/.exec(text);\n",
    "const { exec: run } = require('child_process');\nconst m = /a/.exec(text);\n",
    "const has = Object.prototype.hasOwnProperty;  // with (some) care\nconst m = /\\u00e9/.exec(text);\n",
    "const [, a] = /x=(\\w+)/.exec(line) ?? [];\n",
])
def test_the_exec_of_a_regular_expression_runs_nothing(text):
    assert lines(text) == []
    assert lines("```js\n" + text + "```\n", "docs/a.md") == []
    assert lines(text, "scripts/a.ts") == []


@pytest.mark.parametrize("text", [
    "const i = require('child_process');\n0/1/i.exec(payload);\n",
    "const cp = require('child_process');\nconst m = /x/.exec(text); cp.exec(payload);\n",
    "const cp = require('child_process');\nconst m = /x/.exec('s'); cp.exec(payload);\n",
    "require('child_process').exec(payload);\n",
    "let re = /a/;\nre = require('child_process');\nre.exec(payload);\n",
    "let re = /a/;\nre.exec(payload);\n",
    "const re = /a/;\nfunction f(re) { re.exec(payload); }\n",
    "const { exec } = require('child_process');\nconst re = /a/;\nObject.assign(re, { exec });\nre.exec(payload);\n",
    "const re = /a/;\nre.exec = require('child_process').execSync;\nre.exec(payload);\n",
    "import { exec } from 'node:child_process';\nObject.assign(re, { exec });\nconst m = /a/.exec(payload);\n",
    "const o = { exec: run };\n/a/.exec(payload);\n",
    "class A extends RegExp { exec(x) { return run(x); } }\n/a/.exec(payload);\n",
    "for (re.exec of [run]) /a/.exec(payload);\n",
    "with (o) { i = /a/.exec(payload); }\n",
    "const o = { \\u0065xec: run };\n/a/.exec(payload);\n",
    "[/a/.exec] = [run];\n/a/.exec(payload);\n",
    "RegExp.prototype.exec = require('child_process').execSync;\n/a/.exec(payload);\n",
    "/a/.constructor.prototype['exec'] = run;\n/a/.exec(payload);\n",
    "const re = new RegExp('a');\nclass RegExp { }\nre.exec(payload);\n",
    "const m = /a/.exec(text); eval(m[1]);\n",
    "const m = /a/.exec(text;\ncp.exec(payload);\n",
])
def test_what_can_run_a_value_is_still_reported(text):
    assert lines(text)


def test_only_javascript_has_such_an_exec():
    assert lines("re = 1\nre.exec(payload)\n", "scripts/a.py") == [2]


def test_a_bundle_on_one_line_keeps_its_finding():
    assert lines("const m = /a/.exec(text);" + "x();" * 3000 + "\n") == [1]


@pytest.mark.parametrize("text", [
    "x\n--> ;\n/ 2 /s.exec(payload);\n",  # `-->` at the start of a line opens a comment, so the line above goes on: a division
    "x /* a\n*/ --> ;\n/ 2 /s.exec(payload);\n", "x\r--> const re = /a/;\nre.exec(payload);\n", "x\n--> const re = /a/;\nre.exec(payload);\n",
    "x++\n\u00a0/ 2 /s.exec(payload);\n", "const v = x\n\ufeff/2/s.exec(payload);\n", "/a/\u2028/ 2 /s.exec(payload);\n",
    "x\n/ 2 /s.exec(payload);\n", "x = 4 // (\n/ 2 /s.exec(payload);\n", "x.return / 2 /s.exec(payload);\n", "x! / 2 /s.exec(payload);\n", "f(x) / 2 /s.exec(payload);\n",
    "a\rb\r/ 2 /s.exec(payload);\n",
])
def test_a_division_is_no_regular_expression_however_the_lines_above_it_are_read(text):
    """Each shape comes from a comparison with Node 2026-12-26: 41,462 small programs it could read, 21,436 of which called the name behind the slash."""
    assert lines("const s = require('child_process');\n" + text)
    assert lines("const s = require('child_process');\n" + text, "scripts/a.ts")
