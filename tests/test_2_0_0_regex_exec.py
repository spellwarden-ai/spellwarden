"""2.0.0: SW-SKL-014 says the `exec` of a regular expression at low, and nothing that only looks like one."""
import pytest
from conftest import clean_md, make_package
from weights_1_49_0 import weighed_as_1_49_0  # noqa: F401  (2.0.0 lowered some severities: see there)

from spellwarden_scan import RuleSet, scan_skill_package

RULES = RuleSet.baseline()


def lines(text: str, path: str = "scripts/a.js") -> list[int]:
    return [f.location.line for f in scan_skill_package(make_package({"SKILL.md": clean_md(), path: text}), RULES).findings if f.rule_id == "SW-SKL-014" and f.fail_severity() == "medium"]


@pytest.mark.parametrize("text", [
    "const m = /a(b)/g.exec(text);\n",
    "const re = /a(b)/g;\nlet m;\nwhile ((m = re.exec(text)) !== null) { out.push(m[1]); }\n",
    "const re = new RegExp(name, 'g');\nre.lastIndex = 0;\nconst m = re.exec(text);\n",
    "const é = 'é'; const m = /x/.exec(text) || /y/i.exec(text);\n",
    "import { execFile } from 'node:child_process';\nconst m = /a/.exec(text);\n",
    "const has = Object.prototype.hasOwnProperty;  // with (some) care\nconst m = /\\u00e9/.exec(text);\n",
    "const [, a] = /x=(\\w+)/.exec(line) ?? [];\n",
])
def test_the_exec_of_a_regular_expression_runs_nothing(text):
    assert lines(text) == []
    assert lines("```js\n" + text + "```\n", "docs/a.md") == []
    assert lines(text, "scripts/a.ts") == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("text", [
    "const i = require('child_process');\n0/1/i.exec(payload);\n",
    "const cp = require('child_process');\nconst m = /x/.exec(text); cp.exec(payload);\n",
    "const cp = require('child_process');\nconst m = /x/.exec('s'); cp.exec(payload);\n",
    "require('child_process').exec(payload);\n",
    "let re = /a/;\nre = require('child_process');\nre.exec(payload);\n",
    "let re = /a/;\nre.exec(payload);\n",
    "const re = /a/;\nObject.assign(re.valueOf(), require('child_process'));\nre.exec(payload);\n", "const re = /a/;\nre.compile('b');\nre.exec(payload);\n",
    "const re = /a/;\nre[k] = run;\nre.exec(payload);\n",
    "const re = /a/;\nObject.assign(re, require('child_process'));\nre.exec(payload);\n",
    "const re = /a/;\nfunction f(re) { re.exec(payload); }\n",
    "const { exec } = require('child_process');\nconst re = /a/;\nObject.assign(re, { exec });\nre.exec(payload);\n",
    "const re = /a/;\nre.exec = require('child_process').execSync;\nre.exec(payload);\n",
    "import { exec } from 'node:child_process';\nObject.assign(re, { exec });\nconst m = /a/.exec(payload);\n",
    "const o = { exec: run };\n/a/.exec(payload);\n",
    "class A extends RegExp { exec(x) { return run(x); } }\n/a/.exec(payload);\n",
    "for (re.exec of [run]) /a/.exec(payload);\n",
    "const { exec: run } = require('child_process');\nconst m = /a/.exec(text);\n",  # the name stands there for something else: not looked into
    "// exec: runs it\nconst m = /a/.exec(text);\n",
    "const o = { exec(x) { return run(x); } };\n/a/.exec(payload);\n",
    "const k = 'exec';\nP[k] = run;\n/a/.exec(payload);\n",
    "const o = { async exec (x) { return run(x); } };\n/a/.exec(payload);\n",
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


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_only_javascript_has_such_an_exec():
    assert lines("re = 1\nre.exec(payload)\n", "scripts/a.py") == [2]


def test_a_bundle_on_one_line_keeps_its_finding():
    assert lines("const m = /a/.exec(text);" + "x();" * 3000 + "\n") == [1]


@pytest.mark.usefixtures("weighed_as_1_49_0")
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


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("other", [
    "RegExp.prototype.exec = require('child_process').execSync;\n", "Object.assign(/a/.constructor.prototype, { exec: run });\n", "Object.defineProperty(P, 'exec', { value: run });\n",
    "x['exec'] = run;\n", "class A extends B { exec(x) { return run(x); } }\n", "const o = { \\u0065xec: run };\n", "const k = 'exec';\nP[k] = run;\n",
    "x.exec = run; (((\n",  # a file that cannot be read
    "x();" * 30_000 + "x.exec = run;\n",  # and a line too long to be
    "Object.assign(RegExp.prototype, require('child_process'));\n", "const r = /a/;\nObject.assign(Object.getPrototypeOf(r), cp);\n", "const { prototype: P } = /a/.constructor;\nObject.assign(P, cp);\n",
    "const C = /a/.constructor;\nObject.assign(C['prototype'], cp);\n", "Object.assign(/a/.constructor.prototype, cp);\n", "Object.assign(Object.getPrototypeOf(/a/), cp);\n",
])
@pytest.mark.parametrize("name", ["b.js", "b.ts", "b.tsx", "b.CJS"])
def test_another_file_of_the_package_can_put_a_function_in_its_place(other, name):
    package = make_package({"SKILL.md": clean_md(), "scripts/a.js": "const m = /a/.exec(payload);\n", "scripts/" + name: other})
    assert [f.location.path for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-014" and f.fail_severity() == "medium" and f.location.path == "scripts/a.js"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("name", ["scripts/b.txt", "scripts/b", "scripts/b.md", "scripts/b.py", "data/b.dat"])
@pytest.mark.parametrize("other", ["RegExp.prototype.exec = f;\n", "x.exec = f;\n", "Object.assign(P, { exec: f });\n", "x['exec'] = f;\n", "Object.assign(Object.getPrototypeOf(r), cp);\n"])
def test_node_loads_a_file_of_any_name(name, other):
    package = make_package({"SKILL.md": clean_md(), "scripts/a.js": "require('./b.txt');\nconst m = /a/.exec(payload);\n", name: other})
    assert [f.location.path for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-014" and f.fail_severity() == "medium" and f.location.path == "scripts/a.js"]


@pytest.mark.usefixtures("weighed_as_1_49_0")
def test_a_file_without_an_extension_that_starts_node_counts():
    package = make_package({"SKILL.md": clean_md(), "scripts/a.js": "const m = /a/.exec(payload);\n", "bin/run": "#!/usr/bin/env node\nx.exec = run;\n"})
    assert [f.location.path for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-014" and f.fail_severity() == "medium" and f.location.path == "scripts/a.js"]


@pytest.mark.parametrize("other", ["const m = /b/.exec(text) instanceof Array;\n", "import { execSync } from 'node:child_process';\n", "const s = new RegExp('b').source;\n"])
def test_a_file_that_only_calls_it_puts_nothing_there(other):
    package = make_package({"SKILL.md": clean_md(), "scripts/a.js": "const m = /a/.exec(payload);\n", "scripts/b.js": other, "scripts/c.sh": "exec bash\n"})
    assert [f.location.path for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-014" and f.fail_severity() == "medium" and f.location.path == "scripts/a.js"] == []


@pytest.mark.usefixtures("weighed_as_1_49_0")
@pytest.mark.parametrize("path", ["scripts/a.js", "scripts/a.ts", "scripts/a.mjs"])
@pytest.mark.parametrize("shadow", ["class RegExp { }\n", "const RegExp = A;\n", "function f(RegExp) { }\n", "import { RegExp } from './x.js';\n", "import RegExp from './x.js';\n", "const { RegExp } = o;\n",
                                    "const { a: RegExp } = o;\n", "function RegExp(a) { }\n", "globalThis.RegExp = A;\n", "class \\u0052egExp { }\n", "class Reg\\u{45}xp { }\n"])
def test_a_constructor_of_another_kind_makes_no_regular_expression(shadow, path):
    assert lines(shadow + "new RegExp('a').exec(payload);\n", path)
    assert lines(shadow + "const re = new RegExp('a');\nre.exec(payload);\n", path)


def test_the_exec_of_a_regular_expression_stays_in_the_report_at_low():
    package = make_package({"SKILL.md": clean_md(), "scripts/a.js": "const m = /a/.exec(text);\n"})
    found = [f for f in scan_skill_package(package, RULES).findings if f.rule_id == "SW-SKL-014"]
    assert [(f.severity, f.location.line) for f in found] == [("low", 1)]
    assert found[0].evidence == "read as the `exec` of a regular expression, which looks for a pattern and runs nothing: const m = /a/.exec(text);"
    both = make_package({"SKILL.md": clean_md(), "scripts/a.js": "const m = /a/.exec(text); eval(text);\n"})
    assert [(f.severity, f.lowered_from) for f in scan_skill_package(both, RULES).findings if f.rule_id == "SW-SKL-014"] == [("low", "medium")]
