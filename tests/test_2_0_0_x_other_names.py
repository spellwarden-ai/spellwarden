"""Engine 2.0.0: SW-SKL-051 reads `exec`, `eval`, `Function` and the functions of `vm` under other names, and where a program gives them to another function."""
from __future__ import annotations

import pytest

from spellwarden_scan import RuleSet, scan_skill_package
from spellwarden_scan.rules import program_values, textmap

RULES = RuleSet.baseline()
HEAD = b"---\nname: tidy\ndescription: Keeps notes tidy.\n---\n\nRun the script.\n"


def found(path: str, text: str, rule_id: str = "SW-SKL-051") -> list[str]:
    result = scan_skill_package({"SKILL.md": HEAD, path: text.encode("utf-8")}, RULES)
    return [finding.severity for finding in result.findings if finding.rule_id == rule_id]


@pytest.mark.parametrize("text", [
    "e = exec\ne(c)\n",
    "from builtins import exec as go\ngo(c)\n",
    "(go := exec)(c)\n",
    "go, _ = exec, 0\ngo(c)\n",
    "def go(x, run=exec):\n    run(x)\ngo(c)\n",
    "class A:\n    run = exec\nA.run(c)\n",
    "class A:\n    def __init__(self):\n        self.r = eval\n    def go(self, c):\n        return self.r(c)\n",
    "sorted([c], key=eval)\n",
    "import functools\nfunctools.partial(exec, c)()\n",
    "(lambda f: f(c))(exec)\n",
    "T = {'r': exec}\nT['r'](c)\n",
    "{'r': exec}['r'](c)\n",
    "[print, exec][1](c)\n",
    "list(map(exec, [c]))\n",
    "exec.__call__(c)\n",
    "def pick():\n    return exec\npick()(c)\n",
    "for go in (exec,):\n    go(c)\n",
    "exec (c)\n",
    "exec(\n    c,\n    {},\n)\n",
])
def test_python_code_under_another_name_is_medium(text):
    assert found("a.py", text) == ["medium"]


@pytest.mark.parametrize("text", [
    "const run = Function;\nrun(c)();\n",
    "const o = {e: eval};\no.e(c);\n",
    "Reflect.apply(eval, null, [c]);\n",
    "Reflect.construct(Function, [c])();\n",
    "const {eval: go} = globalThis;\ngo(c);\n",
    "const [go] = [Function];\ngo(c)();\n",
    "(0, eval)(c);\n",
    "eval?.(c);\n",
    "eval.call(null, c);\n",
    "[c].forEach(eval);\n",
    "Promise.resolve(c).then(eval);\n",
    "const F = Object.getPrototypeOf(async function () {}).constructor;\nnew F(c)();\n",
    "class A { constructor() { this.f = Function; }\n go(c) { return this.f(c)(); } }\n",
    "const go = x ? eval : null;\ngo(c);\n",
    "function go(c, F = Function) { return new F(c)(); }\n",
    "const go = eval.bind(null);\ngo(c);\n",
    "const {runInThisContext: go} = require('vm');\ngo(c);\n",
    "new Function(c)();\n",
])
def test_javascript_code_under_another_name_is_medium(text):
    assert found("a.js", text) == ["medium"]


@pytest.mark.parametrize("text", ["globalThis[atob('ZXZhbA==')](x);\n", "(() => {}).constructor(c)();\n", "[].map.constructor(c)();\n", "''.sub['constructor'](c)();\n"])
def test_a_function_reached_through_a_text_or_a_constructor_is_high(text):
    assert found("a.js", text) == ["high"]


@pytest.mark.parametrize(("path", "text"), [
    ("a.py", "def exec(x):\n    return x\nhook = exec\nhook(c)\n"),
    ("a.py", "run(eval=True, mode='exec')\nmodel.eval()\n"),
    ("a.py", "import ast\nev = ast.literal_eval\nev(c)\n"),
    ("a.py", "e = eval\nprint(e('1 + 1'))\n"),
    ("a.js", "const m = /a/;\nconst go = m.exec;\n"),
    ("a.js", "export default { props: { fn: Function, both: [String, Function] } };\n"),
    ("a.js", "if (typeof eval === 'function' && f.constructor === Function) ok();\n"),
    ("a.js", "const {exec} = require('child_process');\nmodule.exports = {exec};\n"),
    ("a.js", "const b = new a.constructor(a.length);\nclass B extends A { constructor(x) { super(x); } }\n"),
    ("a.js", "try { new Function(c); } catch (e) { bad(e); }\n"),
])
def test_other_functions_and_mentions_are_no_finding(path, text):
    assert found(path, text) == []


def test_many_mentions_are_said_so_often_and_then_once():
    """Many mentions of one name in one text: 64 of them, and that the rest was not read."""
    assert sorted(found("a.py", "T = [\n" + "exec,\n" * 20_000 + "]\n")) == ["low"] + ["medium"] * 64


def test_a_name_with_many_values_that_are_no_table_is_read_in_full() -> None:
    """`lines` holds texts and no functions, so there is nothing to look for in it and no line is said to be past a bound."""
    text = "def out(a):\n    lines = []\n" + "    lines = lines + [a]\n" * 100 + "    lines.append('x')\n    return lines[len(a) - 1].strip()\n"
    assert found("a.py", text) == []


def test_the_tables_of_a_name_are_looked_for_once(monkeypatch):
    """A file may give one name a value on every line and call it on each: the values are gone through once a name, not once a call."""
    class Counted(list):
        read = 0

        def __iter__(self):
            for one in super().__iter__():
                Counted.read += 1
                yield one

    collect = program_values.Program._collect

    def counted(program):
        collect(program)
        program.defs = {name: Counted(made) for name, made in program.defs.items()}

    monkeypatch.setattr(program_values.Program, "_collect", counted)
    work = []
    for lines in (200, 400):
        Counted.read = 0
        found("a.js", "const a = /a/; a.exec(t);\n" * lines)
        work.append(Counted.read)
    assert 0 < work[1] <= 2 * work[0] + 10, work


def _program(text: str) -> program_values.Program:
    return program_values.Program(textmap.Source("a.js", "javascript", "javascript", text, 1))


def _look(program: program_values.Program) -> None:
    call, func = program.calls[0]
    called = call.child_by_field_name("function")
    program._entry(called.child_by_field_name("object"), "run", program.frame(func), 0)


def test_a_look_for_a_table_is_paid_for_and_keeps_nothing_for_a_name_without_a_value():
    deep = "function f() { " * 30 + "unknown.run(c);" + " }" * 30 + "\n"
    program = _program(deep)
    left = program.left
    _look(program)
    assert program.tables_of == {} and left - program.left >= 31  # each function around the call, and the file
    program = _program("a = 1;\n" * 50 + "a.run(c);\n")
    left = program.left
    _look(program)
    assert list(program.tables_of.values()) == [[]] and left - program.left >= 50
    _look(program)
    assert left - program.left < 100  # the second look goes through no value again


@pytest.mark.parametrize("left", [0, 1, 20])
def test_a_look_for_a_table_stops_where_the_budget_ends(left):
    program = _program("a = 1;\n" * 50 + "a.run(c);\n")
    program.left, program.missed = left, False
    _look(program)
    assert program.missed and program.tables_of == {}
