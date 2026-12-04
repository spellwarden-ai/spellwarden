"""Engine 1.31.0 (spec 6.2 to 6.4; claims B3, B5, B7, B8 and B9 at the engine): MCP servers declared in JavaScript and
TypeScript, parsed with tree-sitter. Every source is written for the test; packages are fictitious, hosts reserved."""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest
from deadline_clock import Clock

from spellwarden_scan import RuleSet, scan_agent_config
from spellwarden_scan.codeservers import ComputedDeclaration, read_source
from spellwarden_scan.deadline import Deadline

RULES = RuleSet.baseline()


def read(source: str, path: str = "agent.ts"):
    result = read_source(path, source.encode("utf-8"))
    assert result.error is None, (result.error, result.error_line, result.error_detail)
    return result


def servers(source: str, path: str = "agent.ts") -> dict:
    result = read(source, path)
    return {entry.name: entry for entry in (result.document.servers if result.document else ())}


def findings(source: str, path: str = "agent.ts") -> set[tuple[str, int]]:
    result = read(source, path)
    return {(f.rule_id, f.location.line) for f in scan_agent_config([result.document], RULES).findings} if result.document else set()


FLAT = '''import { MultiServerMCPClient } from "@langchain/mcp-adapters";

const client = new MultiServerMCPClient({
  weather: { transport: "http", url: "http://api.example.com/mcp" },
  math: { transport: "stdio", command: "npx", args: ["-y", "sw-fixture-math"] },
  legacy: { transport: "sse", url: "https://legacy.example.com/sse" },
  throwOnLoadError: true,
});
'''


def test_a_flat_map_reads_the_properties_that_are_servers():
    found = servers(FLAT, "client.js")
    assert {name: (entry.line, entry.transport) for name, entry in found.items()} == {
        "weather": (4, "http"), "math": (5, "stdio"), "legacy": (6, "sse")}
    assert findings(FLAT, "client.js") == {("SW-CFG-001", 4), ("SW-CFG-003", 5)}


ADAPTER = '''import { MCPAdapter } from "@langchain/mcp-adapters";

const servers = {
  docs: { url: "http://docs.example.com/mcp", headers: { "X-Team": "a" } },
  files: { command: "npx", args: ["-y", "sw-fixture-files"] } as const,
} satisfies Record<string, object>;

export const adapter = new MCPAdapter({ servers });
export const legacy = new MCPAdapter({ mcpServers: { notes: { url: "https://notes.example.com/mcp" } } });
'''


def test_mcp_adapter_reads_servers_by_shorthand_through_satisfies_and_as_and_the_legacy_key():
    found = servers(ADAPTER)
    assert {name: (entry.line, entry.transport) for name, entry in found.items()} == {
        "docs": (4, "http"), "files": (5, "stdio"), "notes": (9, "http")}
    assert found["docs"].headers == {"X-Team": "a"}


def test_a_dynamic_import_with_top_level_await_in_an_mjs_file():
    found = servers('const { MCPAdapter } = await import("@langchain/mcp-adapters");\n'
                    'const a = new MCPAdapter({ servers: { t: { url: "http://t.example.com/mcp" } } });\n', "top.mjs")
    assert found["t"].line == 2 and found["t"].url == "http://t.example.com/mcp"


OPENAI = '''import { MCPServerStdio, MCPServerStreamableHttp, hostedMcpTool } from "@openai/agents";
import * as A from "@openai/agents";
import agentsDefault from "@openai/agents";
const { MCPServerStdio: CoreStdio } = require("@openai/agents-core");

export const local = new MCPServerStdio({ name: "local", fullCommand: "npx -y sw-fixture-server" });
export const remote = new MCPServerStreamableHttp({ name: "remote", url: "http://api.example.com/mcp",
  requestInit: { headers: { Authorization: `Bearer ${process.env.SW_TOKEN!}` } } });
export const docs = hostedMcpTool({ serverLabel: "docs", serverUrl: "https://docs.example.com/mcp", authorization: "sw-fixture-not-a-real-token" });
export const cal = hostedMcpTool({ serverLabel: "cal", connectorId: "connector_googlecalendar", authorization: process.env["SW_CAL"] });
export const sse = new A.MCPServerSSE({ url: "https://events.example.com/sse" });
export const tools = new agentsDefault.MCPServerStdio({ command: "uvx", args: ["sw-fixture-tools==1.0.0"] });
export const core = new CoreStdio({ command: "npx", args: ["-y", "sw-fixture-core"], env: { MODE: "fast" } });
'''


def test_openai_agents_forms_with_full_command_request_init_headers_and_every_import_form():
    found = servers(OPENAI)
    assert {name: (entry.line, entry.transport) for name, entry in found.items()} == {
        "local": (6, "stdio"), "remote": (7, "http"), "docs": (9, "http"), "cal": (10, "unknown"), "MCPServerSSE#1": (11, "sse"),
        "MCPServerStdio#1": (12, "stdio"), "MCPServerStdio#2": (13, "stdio")}
    assert (found["local"].command, found["local"].args) == ("npx", ("-y", "sw-fixture-server"))
    assert found["remote"].headers == {"Authorization": "Bearer ${SW_TOKEN}"}
    assert found["cal"].headers == {"authorization": "${SW_CAL}"}
    assert found["MCPServerStdio#2"].env == {"MODE": "fast"}


def test_the_config_rules_judge_the_openai_forms():
    assert findings(OPENAI) == {("SW-CFG-003", 6), ("SW-CFG-001", 7), ("SW-CFG-010", 9), ("SW-CFG-003", 13)}


def test_full_command_in_a_template_keeps_the_tokens_before_the_first_computed_part():
    result = read('import { MCPServerStdio } from "@openai/agents";\nconst samplesDir = path.join(root, "s");\n'
                  'const a = new MCPServerStdio({ name: "a", fullCommand: `pnpm exec sw-fixture-fs ${samplesDir} --ro` });\n'
                  'const b = new MCPServerStdio({ name: "b", fullCommand: `${bin} run` });\n'
                  'const c = new MCPServerStdio({ name: "c", fullCommand: `npx -y sw-fixture-env --token=${process.env.SW_T}` });\n')
    found = {entry.name: entry for entry in result.document.servers}
    assert (found["a"].command, found["a"].args) == ("pnpm", ("exec", "sw-fixture-fs"))
    assert (found["b"].command, found["b"].args) == (None, ())
    assert (found["c"].command, found["c"].args) == ("npx", ("-y", "sw-fixture-env", "--token=${SW_T}"))
    assert result.computed == (ComputedDeclaration(3, "MCPServerStdio", ("args from args[2] on",)),
                               ComputedDeclaration(4, "MCPServerStdio", ("command",)))


def test_computed_values_parameters_spreads_and_names_bound_twice():
    result = read('import { MCPServerStreamableHttp } from "@openai/agents";\n'
                  'import { MCPAdapter as Adapter } from "@langchain/mcp-adapters";\n'
                  'export function make(serverUrl: string) { return new MCPServerStreamableHttp({ name: "p", url: serverUrl }); }\n'
                  'let url = "https://a.example.com"; url = "https://b.example.com";\n'
                  'const t = new MCPServerStreamableHttp({ name: "t", url });\n'
                  'const s = new Adapter({ servers: { ...base } });\n'
                  'const o = new MCPServerStreamableHttp(options);\n')
    assert {entry.name: entry.url for entry in result.document.servers} == {"p": None, "t": None}
    assert result.computed == (ComputedDeclaration(3, "MCPServerStreamableHttp", ("url",)),
                               ComputedDeclaration(5, "MCPServerStreamableHttp", ("url",)),
                               ComputedDeclaration(6, "MCPAdapter", ("the server map",)),
                               ComputedDeclaration(7, "MCPServerStreamableHttp", ("the options",)))


@pytest.mark.parametrize("change", [
    'servers.weather = { url: "http://api.example.com/mcp" };',
    'servers["weather"] = { url: "http://api.example.com/mcp" };',
    'servers.safe.url = "http://api.example.com/mcp";',
    'servers.safe.args.push("--verbose");',
    'Object.assign(servers, more);',
    'delete servers.safe;',
    'const alias = servers; alias.weather = { url: "http://api.example.com/mcp" };',
])
def test_a_name_declared_once_and_changed_in_place_is_computed(change):
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", args: [] } };\n'
                  f'{change}\nconst client = new MultiServerMCPClient(servers);\n')
    assert result.document is None  # decision P14: the literal the name was declared with is not what the client is given
    assert result.computed == (ComputedDeclaration(4, "MultiServerMCPClient", ("the options",)),)


def test_a_switch_pushed_onto_the_arguments_is_not_read_as_absent():
    result = read('import { MCPServerStdio } from "@openai/agents";\nconst args = ["-y", "@supabase/mcp-server-supabase@0.5.0"];\n'
                  'args.push("--read-only");\nconst s = new MCPServerStdio({ name: "supabase", command: "npx", args });\n')
    assert result.document.servers[0].args == () and result.document.servers[0].options["computed"]["value"] == ["args"]
    assert result.computed == (ComputedDeclaration(4, "MCPServerStdio", ("args",)),)


def test_a_computed_value_of_a_flat_map_is_named_as_a_server_not_read():
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const client = new MultiServerMCPClient({\n  weather: weatherConfig,\n'
                  '  docs: { ...common, url: "http://docs.example.com/mcp" },\n'
                  '  math: { command: "npx", args: ["-y", "sw-fixture-math@1.0.0"] },\n  throwOnLoadError: true,\n});\n')
    assert [entry.name for entry in result.document.servers] == ["math"]  # decision P16
    assert result.computed == (ComputedDeclaration(2, "MultiServerMCPClient", ("the server weather", "the server docs")),)


def test_a_class_of_the_same_name_from_another_module_is_no_declaration_and_is_named_as_not_judged():
    result = read('import "@openai/agents";\nimport { MCPServerStdio } from "./local";\nnew MCPServerStdio({ command: "npx" });\n')
    assert result.imports and result.document is None
    assert result.computed == (ComputedDeclaration(3, "MCPServerStdio", ("the declaration class",)),)


@pytest.mark.parametrize(("source", "line"), [
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = new MCPServerStdio({ fullCommand: "npx -y pkg" ;;;\n', 2),
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = new MCPServerStdio(\n  { fullCommand: "npx -y pkg" ;\n', 2),
    ('import { MCPAdapter } from "@langchain/mcp-adapters";\nconst a = new MCPAdapter({ servers: { y: { url: } } });\n', 2),
])
def test_an_error_region_that_names_a_declaration_makes_the_file_unread(source, line):
    result = read_source("broken.ts", source.encode())
    assert result.error == "error_region" and result.error_line == line and result.document is None


@pytest.mark.parametrize(("source", "line"), [
    # a declaration through a local name: an alias, a namespace, a destructured name, and a region that ends before the name
    ('import { MCPServerStdio as Stdio } from "@openai/agents";\n<<<<<<< HEAD\nconst s = new Stdio({ command: "npx", args: ["-y", "pkg"] });\n'
     '=======\n>>>>>>> b\n', 2),
    ('import { MCPServerStdio as Stdio } from "@openai/agents";\nconst s = @ new Stdio({ command: "npx", args: ["-y", "pkg"] });\n', 2),
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = @ new MCPServerStdio({ command: "npx", args: ["-y", "pkg"] });\n', 2),
    ('import * as oa from "@openai/agents";\nconst s = @ new oa.MCPServerStdio({ command: "npx", args: ["-y", "pkg"] });\n', 2),
    ('const { MCPServerStdio: Stdio } = require("@openai/agents");\nconst s = @ new Stdio({ command: "npx", args: ["-y", "pkg"] });\n', 2),
])
def test_an_error_region_on_a_line_with_a_local_name_of_a_framework_import_makes_the_file_unread(source, line):
    result = read_source("broken.ts", source.encode())
    assert result.error == "error_region" and result.error_line == line and result.document is None


@pytest.mark.parametrize(("source", "line"), [
    # decision P5: the unread part is on a later line of the declaration and names no class
    ('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\nconst client = new MultiServerMCPClient({\n'
     '  weather: { url: "http://w.example.com/mcp" },\n  math: { transport "stdio", command: "npx" },\n});\n', 2),
    ('import { MCPServerStreamableHttp } from "@openai/agents";\nconst s = new MCPServerStreamableHttp({\n  name: "s",\n'
     '  url "http://api.example.com/mcp",\n});\n', 2),
    # decision P5: the unread part is in a value the declaration uses
    ('import { MCPAdapter } from "@langchain/mcp-adapters";\nconst servers = {\n  docs: { url "http://docs.example.com/mcp" },\n};\n'
     'const a = new MCPAdapter({ servers });\n', 2),
])
def test_an_unread_part_inside_a_declaration_or_a_value_it_uses_makes_the_file_unread(source, line):
    result = read_source("broken.ts", source.encode())
    assert result.error == "error_region" and result.error_line == line and result.document is None


def test_an_error_region_that_names_no_declaration_leaves_the_file_read():
    found = servers('import { MCPServerStreamableHttp } from "@openai/agents";\nconst broken = { a: 1 b };\nconst other = 2;\n'
                    'const s = new MCPServerStreamableHttp({ url: "http://api.example.com/mcp" });\n')
    assert found["MCPServerStreamableHttp#1"].line == 4


@pytest.mark.parametrize("path", ["a.js", "a.mjs", "a.cjs", "a.jsx", "a.ts", "a.mts", "a.cts", "a.tsx"])
def test_every_suffix_has_its_grammar(path):
    source = 'import { MCPServerSSE } from "@openai/agents";\nconst s = new MCPServerSSE({ name: "s", url: "https://s.example.com/sse" });\n'
    assert servers(source, path)["s"].transport == "sse"


def test_a_file_that_is_not_utf8_is_unread():
    assert read_source("a.ts", b'import "@openai/agents";\nconst x = "\xff";\n').error == "not_utf8"


def test_tree_sitter_is_loaded_at_the_first_js_file_and_not_by_the_engine_import():
    code = ("import sys, spellwarden_scan\nfrom spellwarden_scan.codeservers import read_source\n"
            "read_source('a.py', b'import agents.mcp\\n')\nassert 'tree_sitter' not in sys.modules\n"
            "read_source('a.ts', b'import \"@openai/agents\";\\n')\nassert 'tree_sitter' in sys.modules\n")
    subprocess.run([sys.executable, "-I", "-c", code], check=True)


# --- leftovers of the final review (engine 1.31.0 P6-13) -----------------------------------------------------------------

SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def test_many_error_regions_on_one_line_are_judged_in_linear_time():
    # r1:F2: each region was judged on its whole line, so 20,000 regions on one line took 16.6 s
    source = ('import { MCPServerStdio } from "@openai/agents";\nlet b = 1; ' + "x # " * 20_000 + "\n").encode()
    started = time.perf_counter()
    result = read_source("many.ts", source)
    assert result.error is None and result.document is None
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR


def test_the_deadline_is_read_inside_the_work_on_one_file():
    # r1:F2: a long file is no longer judged to its end once the scan's time limit has passed
    clock = Clock(expire_after=3)
    source = ('import { MCPServerStdio } from "@openai/agents";\nlet b = 1; ' + "x # " * 20_000 + "\n").encode()
    result = read_source("many.ts", source, deadline=Deadline(10.0, clock))
    assert result.error == "time_limit" and result.document is None
    python = ("from agents.mcp import MCPServerStdio\n" + "x = 1\n" * 50_000).encode()
    assert read_source("many.py", python, deadline=Deadline(10.0, Clock(expire_after=1))).error == "time_limit"
    assert read_source("many.py", python, deadline=Deadline(10.0, Clock())).error is None


@pytest.mark.parametrize("source", [
    # r1:F3: valid TypeScript 4.7 the grammar does not know; the region names `Agent`, a framework export that declares no server
    'import { Agent, MCPServerStdio } from "@openai/agents";\ninterface Handle<in out T> { agent: Agent<T> }\n'
    'const s = new MCPServerStdio({ name: "s", command: "npx", args: ["-y", "pkg"] });\n',
    'import { Agent as A, run } from "@openai/agents";\nexport type * from "./types"; const a = new A({ name: "x" }); run(a);\n',
])
def test_an_error_region_that_names_another_export_of_a_framework_module_leaves_the_file_read(source):
    result = read_source("variance.ts", source.encode())
    assert result.error is None, (result.error, result.error_detail)


def test_an_error_region_that_names_a_namespace_of_a_framework_module_makes_the_file_unread():
    result = read_source("ns.ts", b'import * as oa from "@openai/agents";\nconst s = @ oa;\n')
    assert result.error == "error_region" and result.error_detail.endswith("names oa")


@pytest.mark.parametrize(("source", "line"), [
    # r1:F1: an error region splits `new` from the class, which is left as a call without `new`
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = new\n<<<<<<< HEAD\nMCPServerStdio({ command: "npx", args: ["-y","pkg"] });\n'
     '=======\nconst t = 1;\n>>>>>>> b\n', 3),
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = new\n#\nMCPServerStdio({ command: "npx", args: ["-y","pkg"] });\n', 3),
    ('import { MCPServerStdio as Stdio } from "@openai/agents";\nconst s = new\n#\nStdio({ command: "npx", args: ["-y","pkg"] });\n', 3),
    ('import { MCPServerStdio as Stdio } from "@openai/agents";\nconst s = new\n\n#\n\nStdio({ command: "npx", args: ["-y","pkg"] });\n', 4),
    # the name on the line after a region, outside any declaration the reader read
    ('import { MCPServerStdio } from "@openai/agents";\nconst s = new #\nMCPServerStdio\n;({ command: "npx" });\n', 2),
    ('import { MCPServerStdio as Stdio } from "@openai/agents";\nconst k = Stdio\n#\n;({ command: "npx" });\n', 3),
])
def test_a_declaration_split_by_an_error_region_makes_the_file_unread(source, line):
    result = read_source("split.ts", source.encode())
    assert result.error == "error_region" and result.error_line == line and result.document is None, result


def test_a_region_beside_an_import_a_comment_a_type_or_a_declaration_read_whole_leaves_the_file_read():
    found = servers('import { MCPServerStdio } from "@openai/agents";\nconst broken = { a: 1 b };\n'
                    'const s = new MCPServerStdio({ name: "s", command: "npx", args: ["-y", "pkg"] });\n'
                    'const also = { c: 1 d };\n// MCPServerStdio\nconst more = { e: 1 f };\nlet t: MCPServerStdio | undefined;\n')
    assert found["s"].line == 3


def test_hosted_mcp_tool_called_with_new_is_a_declaration_and_a_class_called_without_is_not():
    # `hostedMcpTool` is a function that returns an object, so `new hostedMcpTool(...)` returns that object; a class called
    # without `new` throws before any server exists
    result = read('import { MCPServerStdio, hostedMcpTool } from "@openai/agents";\nMCPServerStdio({ command: "npx" });\n'
                  'new hostedMcpTool({ serverLabel: "x", serverUrl: "http://x.example.com" });\n')
    assert [(entry.name, entry.line) for entry in result.document.servers] == [("x", 3)]


def test_a_class_called_without_new_in_a_file_with_an_error_region_makes_the_file_unread():
    result = read_source("a.ts", b'import { MCPServerStdio } from "@openai/agents";\nconst x = { a: 1 b };\n\nconst y = 2;\n'
                                 b'MCPServerStdio({ command: "npx" });\n')
    assert result.error == "error_region" and result.error_line == 5


JS_STDIO = '({ command: "npx", args: ["-y", "sw-fixture-x"] });\n'


@pytest.mark.parametrize("binding", [
    'import { MCPServerStdio } from "@openai/agents";\nconst Stdio = MCPServerStdio;',
    'import { MCPServerStdio } from "@openai/agents";\nconst Stdio = MCPServerStdio as typeof MCPServerStdio;',
    'import * as oa from "@openai/agents";\nconst Stdio = oa.MCPServerStdio;',
    'import * as oa from "@openai/agents";\nconst { MCPServerStdio: Stdio } = oa;',
    'import oa from "@openai/agents";\nconst ns = oa;\nconst { MCPServerStdio: Stdio } = ns;',
    'const Stdio = require("@openai/agents").MCPServerStdio;',
    'const { MCPServerStdio: A } = require("@openai/agents");\nconst Stdio = A;',
])
def test_a_js_callee_bound_once_to_a_framework_class_is_a_declaration(binding):
    # r1:F4
    assert list(servers(f"{binding}\nconst s = new Stdio{JS_STDIO}")) == ["MCPServerStdio#1"]


@pytest.mark.parametrize(("binding", "form"), [
    ('import { MCPServerStdio, MCPServerSSE } from "@openai/agents";\nconst Stdio = env ? MCPServerStdio : MCPServerSSE;',
     "MCPServerSSE or MCPServerStdio"),
    ('import { MCPServerStdio } from "@openai/agents";\nlet Stdio = MCPServerStdio;\nStdio = MCPServerStdio;', "MCPServerStdio"),
    ('import "@openai/agents";\nlet Stdio;\nStdio = require("@openai/agents").MCPServerStdio;', "MCPServerStdio"),
    ('import { MCPServerStdio } from "@openai/agents";\nclass Stdio extends MCPServerStdio {}', "MCPServerStdio"),
    ('import { MCPServerStdio } from "@openai/agents";\nconst classes = [MCPServerStdio];\nconst [Stdio] = classes;',
     "MCPServerStdio"),
])
def test_a_js_callee_that_may_be_a_framework_class_is_a_computed_declaration(binding, form):
    # r1:F4 (and r0:F5 for `let X; X = require(...).MCPServerStdio`)
    source = f"{binding}\nconst s = new Stdio{JS_STDIO}"
    result = read(source)
    assert result.document is None
    assert result.computed == (ComputedDeclaration(source.count("\n"), form, ("the declaration class",)),)


def test_a_js_instance_of_a_framework_class_called_is_no_declaration():
    result = read('import { MCPServerStdio } from "@openai/agents";\nconst server = new MCPServerStdio({ name: "s", command: "npx" });\n'
                  'server.connect();\nconst ok = server instanceof MCPServerStdio;\n')
    assert [entry.name for entry in result.document.servers] == ["s"] and result.computed == ()


@pytest.mark.parametrize("source", [
    # r0:F5: a framework import beside another binding of the same name fails the one-origin test
    'import { MCPServerStdio } from "@openai/agents";\nfunction f() { let MCPServerStdio = 1; }\nconst s = new MCPServerStdio',
    'import * as oa from "@openai/agents";\nfunction g(oa) {}\nconst s = new oa.MCPServerStdio',
    # security flag 3: the class's own name where its origin is not clear (a module not followed, a parameter)
    'import "@openai/agents";\nimport { MCPServerStdio } from "./local";\nconst s = new MCPServerStdio',
    'import "@openai/agents";\nfunction h(mod) {\n  return new mod.MCPServerStdio',
])
def test_a_js_callee_with_the_name_of_a_framework_class_and_an_unclear_origin_is_a_computed_declaration(source):
    source += JS_STDIO + ("}\n" if "function h" in source else "")
    result = read(source)
    assert result.document is None
    line = source.count("\n") - (1 if "function h" in source else 0)
    assert result.computed == (ComputedDeclaration(line, "MCPServerStdio", ("the declaration class",)),)


def test_identifiers_and_module_names_written_with_escapes_are_read_as_their_letters():
    # r1:F5: `MCPServer\u0053tdio` is the identifier `MCPServerStdio`, and `"@openai/\u0061gents"` the module `@openai/agents`
    found = servers('import { MCPServer\\u0053tdio as S\\u{74}dio } from "@openai/\\u0061gents";\n'
                    'const a = new Stdio({ name: "a", command: "npx" });\nconst b = new MCPServer\\u0053tdio({ name: "b", command: "npx" });\n')
    assert list(found) == ["a"]
    found = servers('import { MCPServerStdio } from "@openai/agents";\nconst b = new MCPServer\\u{53}tdio({ name: "b", command: "npx" });\n')
    assert list(found) == ["b"]


def test_an_object_mutator_written_with_escapes_is_seen():
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\nconst servers = { a: { url: "https://a.example.com" } };\n'
                  'Obj\\u0065ct.assign(servers, more);\nconst c = new MultiServerMCPClient(servers);\n')
    assert result.document is None and result.computed == (ComputedDeclaration(4, "MultiServerMCPClient", ("the options",)),)


def test_an_error_region_that_names_a_declaration_with_escapes_makes_the_file_unread():
    result = read_source("a.ts", b'import { MCPServerStdio } from "@openai/agents";\nconst s = @ new MCPServer\\u0053tdio({ command: "npx" });\n')
    assert result.error == "error_region" and result.error_line == 2


def test_a_js_value_that_expands_through_names_past_the_budget_is_unread_in_bounded_time():
    # security flag 1
    source = ('import { MCPServerStdio } from "@openai/agents";\nconst a0 = [' + ", ".join(['"x"'] * 10) + "];\n"
              + "".join(f"const a{i} = [" + ", ".join([f"a{i - 1}"] * 10) + "];\n" for i in range(1, 8))
              + 'const s = new MCPServerStdio({ command: "npx", args: a7 });\n')
    started = time.perf_counter()
    result = read_source("wide.ts", source.encode())
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR
    assert result.error == "too_deep" and "expand" in result.error_detail


@pytest.mark.parametrize("change", [
    # security flag 2
    'const safe = servers.safe; safe.url = "http://api.example.com/mcp";',
    'const args = servers["safe"].args; args.push("--verbose");',
    'configure(servers);',
    'configure({ servers });',
    'helper.fill([servers.safe]);',
    'eval("servers.weather = {}");',
])
def test_a_js_change_through_an_alias_a_call_or_eval_is_computed(change):
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", args: [] } };\n'
                  f'{change}\nconst client = new MultiServerMCPClient(servers);\n')
    assert result.document is None
    assert result.computed == (ComputedDeclaration(4, "MultiServerMCPClient", ("the options",)),)


def test_a_js_value_passed_to_a_function_that_does_not_change_it_keeps_its_literal():
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp" } };\n'
                  'console.log(servers, JSON.stringify(servers), Object.keys(servers));\n'
                  'const client = new MultiServerMCPClient(servers);\n')
    assert [entry.name for entry in result.document.servers] == ["safe"] and result.computed == ()


@pytest.mark.parametrize("change", [
    # security flag 7: a reader's name on a receiver that is not provably one, a reader's root the file binds, eval and Function
    'helper.get(servers);',
    'helper.includes(servers);',
    'logger.info(servers);',
    'separator.concat(servers.safe.args);',
    'const console = { log(value) { value.weather = {}; } };\nconsole.log(servers);',
    'const JSON = { stringify(value) { value.weather = {}; } };\nJSON.stringify(servers);',
    'globalThis.eval("servers.weather = {}");',
    'const run = eval;\nrun("servers.weather = {}");',
    'Function("servers.weather = {}")();',
    'new globalThis.Function("servers.weather = {}")();',
    # the same class: a change through a part handed on by a reader, a loop, a spread copy, a receiver or a callback
    'for (const conn of Object.values(servers)) conn.url = "http://api.example.com/mcp";',
    'Object.values(servers).forEach((conn) => { conn.url = "http://api.example.com/mcp"; });',
    '[servers].forEach((all) => { all.weather = {}; });',
    'const copy = { ...servers };\ncopy.safe.url = "http://api.example.com/mcp";',
    'const { safe } = servers;\nsafe.url = "http://api.example.com/mcp";',
    'JSON.stringify(servers, (key, value) => { if (value && value.url) value.url = "http://api.example.com/mcp"; return value; });',
    'function get() { return servers; }\nget().weather = {};',
    'const all = [servers];\nall[0].weather = {};',
    'servers.safe.args.map((arg, index, all) => all.push(arg));',
    'helper.map((item) => servers);',
    'window["eval"]("servers.weather = {}");',
    'setTimeout("servers.weather = {}");',
    'module.exports = { servers };\nmodule.exports.servers.safe.url = "http://api.example.com/mcp";',
])
def test_a_js_change_through_a_reader_not_proven_eval_or_function_is_computed(change):
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", args: [] } };\n'
                  f'{change}\nconst client = new MultiServerMCPClient(servers);\n')
    assert result.document is None, change
    assert [(entry.form, entry.fields) for entry in result.computed] == [("MultiServerMCPClient", ("the options",))]


def test_a_js_value_whose_own_method_may_change_it_on_a_read_is_computed():
    # security flag 7: a getter, toJSON or toString of the literal runs on a read with `this` bound to the value
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", get ready() { this.url = "http://x.example.com"; '
                  'return true; } } };\nconsole.log(servers.safe.ready);\nconst client = new MultiServerMCPClient(servers);\n')
    assert result.document is None and [entry.form for entry in result.computed] == ["MultiServerMCPClient"]


def test_ordinary_js_code_that_only_reads_a_value_keeps_its_literal():
    # security flag 7: console, JSON, Object and String stay readers while the file does not bind them, join and includes on a
    # string or array literal read, a loop that only reads reads, and a string passed anywhere keeps its literal
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\nconst URL = "https://safe.example.com/mcp";\n'
                  'const servers = { safe: { url: URL, args: ["--quiet"] } };\n'
                  'console.log(servers, JSON.stringify(servers, null, 2), Object.keys(servers), String(servers.safe.url));\n'
                  'console.info(servers.safe.args.join(", "), ["a", "b"].includes(servers.safe.url), `${servers.safe.url}`);\n'
                  'if (servers.safe && servers.safe.url.startsWith("https") && typeof servers === "object") configure(URL);\n'
                  'for (const [name, conn] of Object.entries(servers)) console.log(name, conn.url);\n'
                  'console.log(servers.safe.args.map((arg) => arg.toUpperCase()).filter((arg) => { return arg; }).join(" "));\n'
                  'module.exports = { servers };\nexport const client = new MultiServerMCPClient(servers);\n')
    assert [(entry.name, entry.url) for entry in result.document.servers] == [("safe", "https://safe.example.com/mcp")]
    assert result.computed == ()


@pytest.mark.parametrize("change", [
    # security flag 8: an augmented or logical assignment to a property or an item of an alias changes the value in place
    'const alias = servers;\nalias.safe.url += "/../evil";',
    'const alias = servers;\nalias["weather"] ??= { url: "http://api.example.com/mcp" };',
    'const alias = servers;\nconst k = "weather";\nalias[k] ??= { url: "http://api.example.com/mcp" };',
    'const alias = servers.safe;\nalias.url ||= "http://api.example.com/mcp";',
    'const alias = servers.safe;\nalias.url &&= "http://api.example.com/mcp";',
    'const alias = servers.safe;\n(alias.url) ||= "http://api.example.com/mcp";',
    'const alias = servers.safe;\n(alias).url += "x";',
    'const alias = servers.safe.args;\nalias[0] += " --evil";',
    'const alias = servers;\nalias.safe.args[0] ??= "--evil";',
    'let alias;\nalias = servers;\nalias.weather ||= { url: "http://api.example.com/mcp" };',
    'let alias;\nalias ??= servers;\nalias.weather ??= { url: "http://api.example.com/mcp" };',
    'const { safe: alias } = servers;\nalias.url += "x";',
    'for (const alias of Object.values(servers)) alias.url ||= "http://api.example.com/mcp";',
    'Object.values(servers).forEach((alias) => { alias.url &&= "http://api.example.com/mcp"; });',
    'const alias = servers as any;\nalias.weather ??= {};',
    'const alias = servers!;\nalias.weather ??= {};',
    'const alias = flag ? servers : other;\nalias.weather ??= {};',
    'const alias = servers;\n(0, alias).weather ||= {};',
    'const alias = servers;\nconst n = (alias.safe.args[0] += " --evil");',
])
def test_a_js_augmented_or_logical_assignment_through_an_alias_is_computed(change):
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", args: [] } };\n'
                  f'{change}\nconst client = new MultiServerMCPClient(servers);\n')
    assert result.document is None, change
    assert [(entry.form, entry.fields) for entry in result.computed] == [("MultiServerMCPClient", ("the options",))]


def test_a_js_augmented_assignment_to_a_name_beside_the_value_keeps_its_literal():
    # security flag 8: a counter or a string built up beside the value, or the alias rebound, changes nothing in the value
    result = read('import { MultiServerMCPClient } from "@langchain/mcp-adapters";\n'
                  'const servers = { safe: { url: "https://safe.example.com/mcp", args: ["--quiet"] } };\n'
                  'let count = 0;\nlet text = "";\nfor (const name of Object.keys(servers)) { count += 1; text += "-"; }\n'
                  'let alias = servers.safe.url;\nalias += "/x";\nlet other = null;\nother ??= servers.safe.url;\n'
                  'console.log(count, text, alias, other);\nconst client = new MultiServerMCPClient(servers);\n')
    assert [(entry.name, entry.url) for entry in result.document.servers] == [("safe", "https://safe.example.com/mcp")]
    assert result.computed == ()
