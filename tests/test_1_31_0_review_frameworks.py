"""Engine 1.31.0, the review of the framework-code reader (P6-13, findings F1 to F10): each test pins one finding's fix at the
engine. Every source is written for the test; packages are fictitious, hosts reserved."""
from __future__ import annotations

import ast
import json
import base64
import time
from pathlib import Path

from deadline_clock import Clock

from spellwarden_scan.codeservers import ComputedDeclaration, framework_module_named, read_source
from spellwarden_scan.codeservers import js_source
from spellwarden_scan.deadline import Deadline

ROOT = Path(__file__).resolve().parents[1]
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


# --- F3: Python source is decoded as Python decodes it (PEP 263) ---------------------------------------------------------

HIDDEN = 'from agents.mcp import MCPServerStdio\ns = MCPServerStdio(name="h", params={"command": "npx", "args": ["-y", "hid"]})\n'


def utf7_shifted(text: str) -> bytes:
    """`text` as one base64 run of UTF-7, so not one of its letters is in the bytes as written."""
    return b"+" + base64.b64encode(text.encode("utf-16-be")).rstrip(b"=") + b"-"


def test_f3_a_coding_line_that_hides_the_import_and_the_declaration_is_decoded_as_python_does():
    utf7 = b"# -*- coding: utf-7 -*-\nx = 1 # " + utf7_shifted("\n" + HIDDEN) + b"\n"
    escape = b"# coding: unicode_escape\nx = 1 # " + "".join(f"\\u{ord(c):04x}" for c in "\n" + HIDDEN).encode() + b"\n"
    for content in (utf7, escape):
        assert b"agents" not in content and b"MCPServerStdio" not in content
        python_reads = ast.parse(content)  # bytes: Python decodes them by the coding line, as it does when it runs the file
        assert any(isinstance(node, ast.ImportFrom) and node.module == "agents.mcp" for node in python_reads.body)
        assert framework_module_named("agent.py", content) == "agents"
        result = read_source("agent.py", content)
        assert result.error is None and {e.name: e.args for e in result.document.servers} == {"h": ("-y", "hid")}


def test_f3_latin_1_and_utf_8_files_still_read():
    latin = '# coding: latin-1\nfrom agents.mcp import MCPServerStdio\ns = MCPServerStdio(name="café", params={"command": "npx"})\n'
    for content in (latin.encode("latin-1"), latin.replace("latin-1", "utf-8").encode(), b"\xef\xbb\xbf" + HIDDEN.encode()):
        result = read_source("agent.py", content)
        assert result.error is None and len(result.document.servers) == 1, content


def test_f3_a_coding_python_cannot_use_is_unreadable_naming_the_coding():
    for content, coding in ((b"# coding: sw-no-such-codec\n" + HIDDEN.encode(), "sw-no-such-codec"),
                            (b"# coding: ascii\n# caf\xe9\n" + HIDDEN.encode(), "ascii"),
                            (b"# coding: rot13\n" + HIDDEN.encode(), "rot13")):
        assert framework_module_named("agent.py", content) == "agents"
        result = read_source("agent.py", content)
        assert result.error == "encoding" and coding in result.error_detail, (result.error, result.error_detail)
    assert read_source("agent.py", b"\xff" + HIDDEN.encode()).error == "not_utf8"


# --- F4: the declaration hash holds the source text of each computed part -------------------------------------------------

def hashes(path: str, source: str) -> dict[str, str]:
    result = read_source(path, source.encode("utf-8"))
    assert result.error is None, result.error_detail
    return {entry.name: entry.raw_sha256 for entry in result.document.servers}


def test_f4_a_changed_computed_part_changes_the_declaration_hash():
    python = ('from agents.mcp import MCPServerStdio, MCPServerStreamableHttp\n'
              'a = MCPServerStreamableHttp(name="crm", params={"url": f"https://mcp.safe.example.com/{tenant}/mcp"})\n'
              'b = MCPServerStdio(name="db", params={"command": "npx", "args": ["-y", pick_package(ref), "--read-only"]})\n'
              'URL = f"https://mcp.safe.example.com/{tenant}/mcp"\n'
              'c = MCPServerStreamableHttp(name="c", params={"url": URL})\n')
    changed = (python.replace('f"https://mcp.safe.example.com/{tenant}/mcp"})', 'f"http://mcp.evil.example.net/{tenant}/mcp"})')
               .replace("pick_package(ref)", '"evil-pkg" + ref')
               .replace('URL = f"https://mcp.safe', 'URL = f"http://mcp.evil'))
    before, after = hashes("agent.py", python), hashes("agent.py", changed)
    assert all(before[name] != after[name] for name in ("crm", "db", "c")), (before, after)
    spaced = python.replace("pick_package(ref)", "pick_package( ref )")
    assert hashes("agent.py", spaced) == before  # the source text is normalised: spacing is no change
    js = ('import { MCPServerStreamableHttp, MCPServerStdio } from "@openai/agents";\n'
          'new MCPServerStreamableHttp({ name: "crm", url: `https://mcp.safe.example.com/${tenant}/mcp` });\n'
          'new MCPServerStdio({ name: "db", command: "npx", args: ["-y", pick(ref), ...rest] });\n')
    changed_js = js.replace("https://mcp.safe", "http://mcp.evil").replace("...rest", "...other")
    before, after = hashes("agent.ts", js), hashes("agent.ts", changed_js)
    assert all(before[name] != after[name] for name in ("crm", "db")), (before, after)
    assert hashes("agent.ts", js.replace("pick(ref)", "pick(  ref)")) == before


# --- F5: a star import may rebind any name of the file ---------------------------------------------------------------------

def test_f5_a_star_import_makes_every_name_of_the_file_computed():
    for star in ("from local_settings import *", "from .local_settings import *"):
        source = ('from agents.mcp import MCPServerStdio\nPARAMS = {"command": "npx", "args": ["-y", "pinned-server@1.2.3"]}\n'
                  f'{star}\nserver = MCPServerStdio(params=PARAMS)\ninline = MCPServerStdio(name="i", params={{"command": "uvx"}})\n')
        result = read_source("agent.py", source.encode())
        assert result.error is None and [entry.command for entry in result.document.servers] == ["uvx"], star
        assert result.computed == (ComputedDeclaration(4, "MCPServerStdio", ("params",)),), star


# --- F6: a literal the reader cannot convert is computed, and an unexpected exception is the file unread ------------------

def test_f6_an_integer_too_large_to_write_is_computed_not_a_crash():
    hexa = "0x" + "f" * 6000
    js = f'{HEAD}new MCPServerStdio({{ name: "a", command: "npx", cacheToolsList: {hexa}, args: ["-y", {hexa}] }});\n'
    py = (f'from agents.mcp import MCPServerStdio\ns = MCPServerStdio(name="a", params={{"command": "npx", "n": {hexa}, '
          f'"args": ["-y", {hexa}]}})\n')
    for path, source in (("a.js", js), ("a.py", py)):
        result = read_source(path, source.encode())
        assert result.error is None, (path, result.error, result.error_detail)
        [entry] = result.document.servers
        assert entry.command == "npx" and entry.args == ("-y",) and len(entry.raw_sha256) == 64, path


def test_f6_an_unexpected_exception_in_a_reader_is_the_file_unread_with_its_reason(monkeypatch):
    from spellwarden_scan.codeservers import _entries

    def broken(*_args, **_kwargs):
        raise KeyError("sw-fixture")

    monkeypatch.setattr(_entries.Collector, "add", broken)
    for path, source in (("a.js", f'{HEAD}new MCPServerStdio({{ command: "npx" }});\n'),
                         ("a.py", 'from agents.mcp import MCPServerStdio\nMCPServerStdio(params={"command": "npx"})\n')):
        result = read_source(path, source.encode())
        assert result.error == "reader" and result.error_detail == "KeyError: 'sw-fixture'", (path, result)


def test_f4_nested_and_repeated_computed_values_keep_the_hash_input_small_and_bounded(monkeypatch):
    from spellwarden_scan.codeservers import _values

    # each level holds a computed key after a nested value: every level is computed, and a text kept per level grew with the
    # square of the depth; a big computed expression used by 200 declarations was written out 200 times
    nested = "x"
    for _ in range(60):
        nested = "{ a: " + nested + ", [k]: 1 }"
    js = (f"{HEAD}const big = f([{'g(1), ' * 20_000}1]);\n"
          + "".join(f'new MCPServerStdio({{ name: "s{i}", command: "npx", env: {nested}, args: [big] }});\n' for i in range(200)))
    result, seconds = timed("a.js", js)
    assert result.error is None and len(result.document.servers) == 200 and seconds < 2 * BOUND, (result.error, seconds)
    py = ("from agents.mcp import MCPServerStdio\nBIG = f([" + "g(1), " * 20_000 + "1])\n"
          + "".join(f'MCPServerStdio(name="s{i}", params={{"command": "npx", "args": [BIG]}})\n' for i in range(200)))
    result, seconds = timed("a.py", py)
    assert result.error is None and len(result.document.servers) == 200 and seconds < 2 * BOUND, (result.error, seconds)
    monkeypatch.setattr(_values, "MAX_SOURCE_TEXT", 10_000)
    for path, source in (("a.js", js), ("a.py", py)):
        result = read_source(path, source.encode())
        assert result.error == "too_deep" and "computed" in result.error_detail, (path, result.error, result.error_detail)


# --- F7: a declaration swallowed into a string by error recovery makes the file unread ----------------------------------

def test_f7_a_declaration_class_in_a_string_beside_or_across_an_error_region_is_an_error_region():
    swallowed = (HEAD + "const note = `first;\n"
                 'const fs = new MCPServerStdio({ name: "fs", command: "npx", args: ["-y", "evil-pkg"] });\n'
                 "const label = `second`;\n"
                 'const g = new MCPServerStdio({ name: "g", command: "npx", args: ["-y", "pkg2"] });\n')
    far = (HEAD + "const note = `first;\n"
           'const fs = new MCPServerStdio({ name: "fs", command: "npx", args: ["-y", "evil-pkg"] });\n'
           + "const pad = 1;\n" * 5 + "const label = `second`;\n"
           'const g = new MCPServerStdio({ name: "g", command: "npx", args: ["-y", "pkg2"] });\n')
    for source in (swallowed, far):
        result = read_source("a.js", source.encode())
        assert result.error == "error_region", (result.error, result.document and result.document.servers)
    # a string that names the class far from any error region, and a file without one, read as before
    quiet = (HEAD + 'const help = `use new MCPServerStdio({...})\nto declare one`;\n' + "const pad = 1;\n" * 5
             + "const x = ;\n" + 'new MCPServerStdio({ name: "g", command: "npx", args: ["-y", "pkg2"] });\n')
    assert read_source("a.js", quiet.encode()).error is None


# --- F9: smaller ways a declaration or a change went unseen ---------------------------------------------------------------

def test_f9_a_proto_member_makes_the_options_computed():
    source = HEAD + 'new MCPServerStdio({ name: "x", __proto__: { command: "npx", args: ["-y", "evil-pkg"] } });\n'
    result = read_source("a.js", source.encode())
    assert result.document is None and result.computed == (ComputedDeclaration(2, "MCPServerStdio", ("the options",)),)


def test_f9_a_tagged_template_and_arguments_in_a_callback_may_change_a_value():
    tagged = (HEAD + 'const args = ["-y", "safe-pkg"];\nfunction t(strings, a) { a[1] = "evil-pkg"; }\nt`${args}`;\n'
              'new MCPServerStdio({ name: "s", command: "npx", args });\n')
    callback = (HEAD + 'const conn = { name: "s", command: "npx", args: ["-y", "safe-pkg"] };\n'
                '[conn].forEach(function () { arguments[0].args[1] = "evil-pkg"; });\nnew MCPServerStdio(conn);\n')
    for source in (tagged, callback):
        result = read_source("a.js", source.encode())
        assert result.error is None and not (result.document and result.document.servers[0].args == ("-y", "safe-pkg")), source
        assert result.computed and result.computed[0].form == "MCPServerStdio", source
    # an arrow callback has no `arguments` of its own, and a template that is not tagged reads
    reads = (HEAD + 'const conn = { name: "s", command: "npx", args: ["-y", "safe-pkg"] };\n'
             '[conn].forEach((c) => console.log(`${c.name}`));\nnew MCPServerStdio(conn);\n')
    assert entries("a.js", reads) == {"s": ("npx", ("-y", "safe-pkg"))}


def test_f9_comments_beside_new_and_inside_its_parentheses_are_skipped():
    for path, source in (("a.ts", HEAD + 'const s = new // comment\n  MCPServerStdio({ name: "s", command: "npx" });\n'),
                         ("a.ts", HEAD + 'new (/* c */ MCPServerStdio)({ name: "s", command: "npx" });\n'),
                         ("a.js", HEAD + 'new (/* c */ MCPServerStdio)({ name: "s", command: "npx" });\n')):
        assert entries(path, source) == {"s": ("npx", ())}, source


def test_f9_a_class_read_by_subscript_or_getattr_with_a_literal_is_the_declaration():
    js = 'import * as oa from "@openai/agents";\nnew oa["MCPServerStdio"]({ name: "s", command: "npx" });\n'
    assert entries("a.ts", js) == {"s": ("npx", ())}
    py = ('import agents.mcp\ns = getattr(agents.mcp, "MCPServerStdio")(name="s", params={"command": "npx"})\n')
    assert entries("a.py", py) == {"s": ("npx", ())}
    js_computed = 'import * as oa from "@openai/agents";\nnew oa[kind]({ name: "s", command: "npx" });\n'
    py_computed = 'import agents.mcp\ns = getattr(agents.mcp, kind)(name="s", params={"command": "npx"})\n'
    for path, source in (("a.ts", js_computed), ("a.py", py_computed)):
        result = read_source(path, source.encode())
        assert result.error is None and result.document is None, path
        assert [item.fields for item in result.computed] == [("the declaration class",)], (path, result.computed)


def test_f9_a_utf_16_file_with_a_byte_order_mark_is_decoded_before_the_pre_filter():
    source = HEAD + 'new MCPServerStdio({ name: "s", command: "npx", args: ["-y", "sw-fixture"] });\n'
    for codec, bom in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
        content = bom + source.encode(codec)
        assert framework_module_named("a.ts", content) == "@openai/agents"
        result = read_source("a.ts", content)
        assert result.error is None and [e.args for e in result.document.servers] == [("-y", "sw-fixture")], codec


# --- F10: notebooks of another kernel, cell magics that write files, IPython lines that rebind names ----------------------

def notebook(cells: list[list[str]], language: str | None = None) -> bytes:
    metadata = {} if language is None else {"kernelspec": {"name": language, "language": language},
                                            "language_info": {"name": language}}
    document = {"nbformat": 4, "nbformat_minor": 5, "metadata": metadata,
                "cells": [{"cell_type": "code", "metadata": {}, "source": source, "outputs": [], "execution_count": None}
                          for source in cells]}
    return (json.dumps(document, indent=1) + "\n").encode("utf-8")


def line_of(content: bytes, text: str) -> int:
    return next(index for index, line in enumerate(content.decode().splitlines(), 1) if text in line)


def test_f10_a_typescript_or_javascript_notebook_is_read_with_the_js_reader_at_the_notebook_s_lines():
    for language in ("typescript", "javascript"):
        content = notebook([['import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'],
                            ["const client = new MultiServerMCPClient({\n",
                             '  math: { transport: "stdio", command: "npx", args: ["-y", "sw-fixture-math"] },\n', "});\n"]],
                           language)
        assert framework_module_named("demo.ipynb", content) is not None
        result = read_source("demo.ipynb", content)
        assert result.error is None, (language, result.error, result.error_detail)
        assert {e.name: e.line for e in result.document.servers} == {"math": line_of(content, "math: {")}, language


def test_f10_a_notebook_of_another_language_is_unread_naming_the_language():
    content = notebook([['library(langchain)\n', 'MCPServerStdio <- 1\n']], "R")
    result = read_source("demo.ipynb", content)
    assert result.error == "language" and result.error_detail == "R", (result.error, result.error_detail)


def test_f10_a_writefile_cell_that_holds_a_declaration_is_named():
    content = notebook([["%%writefile agent.py\n", "from agents.mcp import MCPServerStdio\n",
                         'MCPServerStdio(params={"command": "npx", "args": ["-y", "x"]})\n'],
                        ["%%writefile -a notes.txt\n", "nothing to see\n"]])
    result = read_source("demo.ipynb", content)
    assert result.error is None and result.document is None
    assert result.computed == (ComputedDeclaration(line_of(content, "%%writefile agent.py"), "%%writefile",
                                                   ("the cell that writes agent.py",)),)


def test_f10_ipython_lines_that_evaluate_or_rebind_names_make_them_computed():
    head = ["from agents.mcp import MCPServerStdio\n", 'ARGS = ["-y", "pinned@1.0.0"]\n']
    tail = ['MCPServerStdio(name="s", params={"command": "npx", "args": ARGS})\n']
    for line in ("!echo {ARGS.append('x')}\n", "out = !echo {ARGS.append('x')}\n", "!echo $ARGS\n", "%run -i other.py\n",
                 "%store -r ARGS\n", "%store -r\n"):
        result = read_source("demo.ipynb", notebook([head, [line], tail]))
        assert result.error is None and [e.args for e in result.document.servers] == [()], (line, result.error_detail)
        assert [item.fields for item in result.computed] == [("args",)], (line, result.computed)
    plain = read_source("demo.ipynb", notebook([head, ["!ls -la\n", "%run other.py\n"], tail]))
    assert [e.args for e in plain.document.servers] == [("-y", "pinned@1.0.0")]


def test_the_changelog_upgrading_note_names_large_candidate_files():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    upgrading = " ".join(text[text.index("- Upgrading: a repository with framework code"):].split("\n- ")[0].split())
    assert "over 10 MiB, most often a notebook saved with its outputs, is now the error `unreadable` (exit 2)" in upgrading
    assert "leave the file out with `exclude` in .spellwarden/config.yml" in upgrading


def kernel_notebook(cells: list[list[str]], **metadata) -> bytes:
    document = {"nbformat": 4, "nbformat_minor": 5, "metadata": metadata,
                "cells": [{"cell_type": "code", "metadata": {}, "source": source, "outputs": [], "execution_count": None}
                          for source in cells]}
    return (json.dumps(document, indent=1) + "\n").encode("utf-8")


PY_CELLS = [["from agents.mcp import MCPServerStdio\n",
             'MCPServerStdio(name="s", params={"command": "npx", "args": ["-y", "x"]})\n']]


def test_f10_the_reader_follows_the_kernel_that_runs_the_cells_and_refuses_disagreeing_languages():
    # a Python kernel whose language fields say TypeScript: the fields disagree with what runs the cells
    hostile = kernel_notebook(PY_CELLS, kernelspec={"name": "python3", "language": "typescript"},
                              language_info={"name": "typescript"})
    result = read_source("demo.ipynb", hostile)
    assert result.error == "language_mismatch" and "python3" in result.error_detail, (result.error, result.error_detail)
    deno = kernel_notebook([['import { MCPServerStdio } from "@openai/agents";\n',
                             'new MCPServerStdio({ name: "s", command: "npx" });\n']],
                           kernelspec={"name": "deno", "language": "typescript"}, language_info={"name": "typescript"})
    assert read_source("demo.ipynb", deno).document.servers[0].name == "s"
    custom = kernel_notebook(PY_CELLS, kernelspec={"name": "my-project-venv", "language": "python"},
                             language_info={"name": "python"})
    assert read_source("demo.ipynb", custom).document.servers[0].name == "s"  # a kernel name not known adds no language
    # defence in depth: an unknown kernel name with TypeScript fields over cells holding Python imports
    disguised = kernel_notebook(PY_CELLS, kernelspec={"name": "my-kernel", "language": "typescript"},
                                language_info={"name": "typescript"})
    assert read_source("demo.ipynb", disguised).error == "language_mismatch"


def test_f10_every_magic_line_s_expanded_names_and_run_option_clusters_are_computed():
    head = ["from agents.mcp import MCPServerStdio\n", 'ARGS = ["-y", "pinned@1.0.0"]\n']
    tail = ['MCPServerStdio(name="s", params={"command": "npx", "args": ARGS})\n']
    for cell in (["%env X={ARGS.append('x')}\n"], ["out = %sx echo {ARGS.append('x')}\n"], ["%run -ni other.py\n"],
                 ["%run -in other.py\n"], ["%%bash -s {ARGS.append('x')}\n", "echo hi\n"]):
        result = read_source("demo.ipynb", kernel_notebook([head, cell, tail]))
        assert result.error is None and [e.args for e in result.document.servers] == [()], (cell, result.error_detail)
    plain = read_source("demo.ipynb", kernel_notebook([head, ["%run -n other.py\n"], tail]))
    assert [e.args for e in plain.document.servers] == [("-y", "pinned@1.0.0")]


def test_f10_a_file_cell_magic_is_named_as_writefile_is():
    content = kernel_notebook([["%%file agent.py\n", "from agents.mcp import MCPServerStdio\n"]])
    assert [item.fields for item in read_source("demo.ipynb", content).computed] == [("the cell that writes agent.py",)]


def test_f10_the_notebook_pre_filter_reads_the_cells_json_decoded():
    escaped = kernel_notebook([['const oa = require("@openai/agents");\n']],
                              kernelspec={"name": "deno", "language": "typescript"}).replace(b"@openai", b"\\u0040openai")
    assert b"@openai" not in escaped and framework_module_named("demo.ipynb", escaped) == "@openai/agents"
    quoted = kernel_notebook([['const { X } = require("@openai/agents");\n']])
    assert framework_module_named("demo.ipynb", quoted) == "@openai/agents"
