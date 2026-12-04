"""Engine 1.31.0, the review of the framework-code reader (P6-13, findings F1 to F10): each test pins one finding's fix at the
engine. Every source is written for the test; packages are fictitious, hosts reserved."""
from __future__ import annotations

import time

from deadline_clock import Clock

from spellwarden_scan.codeservers import ComputedDeclaration, framework_module_named, read_source
from spellwarden_scan.codeservers import js_source
from spellwarden_scan.deadline import Deadline

HEAD = 'import { MCPServerStdio } from "@openai/agents";\n'
BOUND = 2.0  # seconds; each shape below took 9 to 22 seconds before F1


def timed(path: str, source: str, deadline: Deadline | None = None):
    started = time.perf_counter()
    result = read_source(path, source.encode("utf-8"), deadline=deadline)
    return result, time.perf_counter() - started


# --- F1: the JS/TS reader is linear on deep and chained shapes, and reads the deadline inside one file ---------------------

def deep_return(n: int) -> str:
    return HEAD + "function f(x) {" + "{" * n + "return x;" * n + "}" * n + "}\n"


def assignment_chain(n: int) -> str:
    return HEAD + "let " + ",".join(f"a{i}" for i in range(n)) + ";\n" + " = ".join(f"a{i}" for i in range(n)) + " = 1;\n"


def nested_literals(n: int) -> str:
    return HEAD + "".join(f"const a{i} = [() => {{ " for i in range(n)) + "}];" * n + "\n"


def test_f1_nested_blocks_with_returns_are_read_in_linear_time():
    result, seconds = timed("a.js", deep_return(1000))
    assert result.error is None and seconds < BOUND, seconds


def test_f1_an_assignment_chain_is_read_in_linear_time():
    result, seconds = timed("a.js", assignment_chain(4000))
    assert result.error is None and seconds < BOUND, seconds


def test_f1_nested_literals_declared_with_functions_are_read_in_linear_time():
    result, seconds = timed("a.js", nested_literals(800))  # 4,001 levels, under the cap; 3 s before F1
    assert result.error is None and seconds < BOUND, seconds


def test_f1_else_if_and_plus_chains_are_read_in_linear_time():
    else_if = HEAD + "let x = 0;\nif (x === 0) {}" + "".join(f" else if (x === {i}) {{}}" for i in range(1, 1500)) + "\n"
    plus = HEAD + "const s = x" + " + x" * 3000 + ";\n"
    for source in (else_if, plus):
        result, seconds = timed("a.js", source)
        assert result.error is None and seconds < BOUND, seconds


def test_f1_nesting_past_the_cap_is_too_deep():
    result = read_source("a.js", ("const a = " + "[" * (js_source.MAX_NESTING + 10) + "]" * (js_source.MAX_NESTING + 10)
                                  + ";\n" + HEAD).encode())
    assert result.error == "too_deep" and f"{js_source.MAX_NESTING:,}" in result.error_detail


def test_f1_the_deadline_is_read_inside_each_loop_of_one_file():
    # a file with no call: before F1 the clock was read at the start of the walk and of the use loop only
    for source in (deep_return(300), assignment_chain(600), nested_literals(300)):
        clock = Clock(expire_after=4)
        result = read_source("a.js", source.encode(), deadline=Deadline(10.0, clock))
        assert result.error == "time_limit", (result.error, clock.reads)
        assert read_source("a.js", source.encode(), deadline=Deadline(10.0, Clock())).error is None


# --- F2: an import the reader did not recognise never makes a declaration pass in silence --------------------------------

UNPINNED = '({ name: "fs", command: "npx", args: ["-y", "sw-fixture-unpinned"] })'


def entries(path: str, source: str) -> dict:
    result = read_source(path, source.encode("utf-8"))
    assert result.error is None, (result.error, result.error_detail)
    return {entry.name: (entry.command, entry.args) for entry in (result.document.servers if result.document else ())}


def test_f2_a_comment_beside_the_module_of_require_or_import_is_skipped():
    for path, source in (
            ("a.mjs", 'const { MCPServerStdio } = await import(/* webpackChunkName: "agents" */ "@openai/agents");\n'
                      f"export const fs = new MCPServerStdio{UNPINNED};\n"),
            ("a.js", f'const {{ MCPServerStdio }} = require("@openai/agents" /* c */);\nnew MCPServerStdio{UNPINNED};\n')):
        assert entries(path, source) == {"fs": ("npx", ("-y", "sw-fixture-unpinned"))}, source
    then = f'import(/* c */ "@openai/agents").then(m => new m.MCPServerStdio{UNPINNED});\n'
    result = read_source("a.js", then.encode())
    assert result.imports and result.computed == (ComputedDeclaration(1, "MCPServerStdio", ("the declaration class",)),)


def test_f2_typescript_import_equals_require_is_read():
    source = f'import agents = require("@openai/agents");\nconst s = new agents.MCPServerStdio{UNPINNED};\n'
    assert entries("a.ts", source) == {"fs": ("npx", ("-y", "sw-fixture-unpinned"))}


def test_f2_a_template_literal_without_substitutions_names_a_module():
    for call in ("require(`@openai/agents`)", "await import(`@openai/agents`)"):
        source = f"const {{ MCPServerStdio }} = {call};\nnew MCPServerStdio{UNPINNED};\n"
        assert entries("a.mjs", source) == {"fs": ("npx", ("-y", "sw-fixture-unpinned"))}, call
    computed = "const { MCPServerStdio } = require(`@openai/${name}`);\nnew MCPServerStdio" + UNPINNED + ";\n"
    assert read_source("a.js", computed.encode()).computed == (
        ComputedDeclaration(2, "MCPServerStdio", ("the declaration class",)),)


def test_f2_a_declaration_class_from_a_module_not_followed_is_named_without_a_framework_import():
    js = f'import {{ MCPServerStdio }} from "./servers";\nnew MCPServerStdio{UNPINNED};\n'
    py = 'from app.servers import MCPServerStdio\ns = MCPServerStdio(params={"command": "npx", "args": ["-y", "x"]})\n'
    for path, source, line in (("a.ts", js, 2), ("a.py", py, 2)):
        assert framework_module_named(path, source.encode()) == "MCPServerStdio"
        result = read_source(path, source.encode())
        assert result.error is None and not result.imports and result.document is None
        assert result.computed == (ComputedDeclaration(line, "MCPServerStdio", ("the declaration class",)),), path
    # a file that holds a class name but declares nothing reads as before
    assert read_source("b.py", b"# MCPServerStdio is configured elsewhere\nx = 1\n").computed == ()
