"""Engine 1.31.0 (spec 6.1, 6.4, claims B9 and B10 in part): which manifests make a framework project, which files of it are
candidates, the import pre-filter, and the shared entry builder (`codeservers._entries`): the names of unnamed declarations, the
hash of an entry, the `computed` option and the cap of 200 entries per file."""
from __future__ import annotations

import hashlib
import json
import os
import time

import pytest

import spellwarden_scan
from spellwarden_scan import codeservers
from spellwarden_scan.codeservers import _entries as E
from spellwarden_scan.codeservers._values import COMPUTED, Arr, EnvText, Obj, plain

# Wall-clock budgets scale with SPELLWARDEN_SPEED_FACTOR when it is set (CI sets 3), as in tests/test_growth_skl_037.py
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def obj(line: int = 1, **values) -> Obj:
    mapping = Obj(line)
    for key, value in values.items():
        mapping[key] = value
        mapping.lines[key] = line
    return mapping


@pytest.mark.parametrize(("path", "text", "expected"), [
    ("pyproject.toml", '[project]\ndependencies = ["openai-agents>=0.26"]\n', {"openai-agents"}),
    ("sub/pyproject.toml", 'dependencies = ["LangChain-MCP-Adapters"]\n', {"langchain-mcp-adapters"}),
    ("requirements.txt", "openai_agents==0.26.2\n", {"openai-agents"}),
    ("requirements-dev.txt", "langchain[mcp]>=1.4\n", {"langchain"}),
    ("Pipfile", '[packages]\n"openai.agents" = "*"\n', {"openai-agents"}),
    ("uv.lock", 'name = "langchain-core"\n', {"langchain"}),  # a superset: the word is enough (spec 6.1)
    ("package.json", '{"dependencies": {"@openai/agents-core": "0.23.1"}}', {"@openai/agents"}),
    ("web/pnpm-lock.yaml", "  '@langchain/mcp-adapters@2.0.3':\n", {"@langchain/mcp-adapters"}),
    ("pyproject.toml", "[project\nname = broken but names openai-agents\n", {"openai-agents"}),  # not parsed (B10)
])
def test_a_manifest_names_its_frameworks_by_a_search_of_its_bytes(path, text, expected):
    assert codeservers.project_frameworks(path, text.encode()) == frozenset(expected)


@pytest.mark.parametrize(("path", "text"), [
    ("pyproject.toml", 'dependencies = ["langchainx", "openai-agentsy", "agents"]\n'),
    ("setup.py", "install_requires=['openai-agents']\n"),
    ("node_modules/@openai/agents/package.json", '{"name": "@openai/agents"}'),
    (".venv/lib/requirements.txt", "openai-agents\n"),
    ("package.json", '{"dependencies": {"@openai/agent": "1"}}'),
])
def test_other_words_other_files_and_vendored_manifests_name_no_framework(path, text):
    assert codeservers.project_frameworks(path, text.encode()) == frozenset()


@pytest.mark.parametrize(("path", "candidate"), [
    ("agent.py", True), ("notebooks/demo.ipynb", True), ("src/a.js", True), ("src/a.mjs", True), ("src/a.cjs", True),
    ("src/a.jsx", True), ("src/a.ts", True), ("src/a.mts", True), ("src/a.cts", True), ("src/A.TSX", True),
    ("stubs/a.pyi", False), ("types/a.d.ts", False), ("types/a.d.mts", False), ("types/a.d.cts", False),
    ("vendor/a.min.js", False), ("dist/a.js", False), ("build/a.py", False), ("out/a.js", False), (".next/a.js", False),
    (".nuxt/a.js", False), (".svelte-kit/a.js", False), ("coverage/a.js", False), ("lib/site-packages/agents/mcp.py", False),
    ("node_modules/x/a.js", False), (".venv/a.py", False), ("venv/a.py", False), ("pkg/__pycache__/a.py", False),
    ("README.md", False), ("config.json", False),
])
def test_candidates_by_suffix_and_directory(path, candidate):
    assert codeservers.is_candidate(path) is candidate


@pytest.mark.parametrize(("path", "text", "module"), [
    ("a.py", "from agents.mcp import MCPServerStdio\n", "agents"),
    ("a.py", "import os, agents.mcp\n", "agents"),
    ("a.py", "x = 1; import agents.mcp as m\n", "agents"),
    ("a.py", "from langchain_mcp_adapters.client import (\n    MultiServerMCPClient,\n)\n", "langchain_mcp_adapters"),
    ("a.py", "from langchain.mcp import MCPAdapter\n", "langchain"),
    ("n.ipynb", '{"cells": [{"source": ["from agents.mcp import MCPServerStdio\\n"]}]}', "agents"),
    ("a.ts", 'import { MCPAdapter } from "@langchain/mcp-adapters";\n', "@langchain/mcp-adapters"),
    ("a.cjs", "const a = require('@openai/agents/sub');\n", "@openai/agents"),
    ("a.mjs", "const m = await import(`@openai/agents-core`);\n", "@openai/agents-core"),
    # decision P17: the module on a line the statement continues onto
    ("a.py", "import os, \\\n    agents.mcp\n", "agents"),
    ("a.py", "from \\\r\n    langchain_mcp_adapters.client import MultiServerMCPClient\r\n", "langchain_mcp_adapters"),
    # decision P17: in a notebook's JSON the line before ends in the escape `\n` and a tab is `\t` (`\nfrom`, `\timport`)
    ("n.ipynb", '{"cells": [{"source": "x = 1\\nfrom agents.mcp import MCPServerStdio\\n"}]}', "agents"),
    ("n.ipynb", '{"cells": [{"source": ["try:\\n", "\\timport agents.mcp\\n"]}]}', "agents"),
    ("n.ipynb", '{"cells": [{"source": ["import os, \\\\\\n",\n "    agents.mcp\\n"]}]}', "agents"),
])
def test_the_pre_filter_passes_every_way_an_import_can_be_written(path, text, module):
    assert codeservers.framework_module_named(path, text.encode()) == module
    assert codeservers.may_import_framework(path, text.encode())


def test_the_pre_filter_reads_one_long_line_of_import_words_in_linear_time():
    line = b"import x; " * 40_000  # 400 kB on one line and no framework module: one pattern `import ... module` needs a minute
    started = time.perf_counter()
    assert codeservers.framework_module_named("a.py", line) is None
    assert codeservers.framework_module_named("n.ipynb", line) is None
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR


@pytest.mark.parametrize(("path", "text"), [
    ("a.py", "import os\nprint('hello')\n"),
    ("a.ts", 'import x from "@openai/agentsx";\n'),
    ("a.ts", "const m = `@openai/agents/${name}`;\n"),
])
def test_the_pre_filter_passes_no_file_that_names_no_framework_module(path, text):
    assert codeservers.framework_module_named(path, text.encode()) is None
    assert not codeservers.may_import_framework(path, text.encode())


def test_the_pre_filter_passes_a_file_that_holds_a_declaration_class_name():
    # review F2: a re-export through a project module is not followed, so the call of the class is named in the notice
    assert codeservers.framework_module_named("a.py", b"from myapp.mcp import MultiServerMCPClient\n") == "MultiServerMCPClient"
    assert codeservers.framework_module_named("a.ts", b'import { hostedMcpTool } from "./tools";\n') == "hostedMcpTool"


def test_unnamed_declarations_are_numbered_per_form_and_a_taken_name_gets_a_suffix():
    collector = E.Collector()
    collector.add("openai-agents", "MCPServerStdio", 3, [E.stdio(None, 3, obj(3, command="a"))])
    collector.add("openai-agents", "MCPServerSse", 4, [E.remote(None, 4, obj(4, url="https://a.example.com"), "sse", None)])
    collector.add("openai-agents", "MCPServerStdio", 5, [E.stdio(None, 5, obj(5, command="b"))])
    collector.add("openai-agents", "MCPServerStdio", 6, [E.stdio("MCPServerStdio#1", 6, obj(6, command="c"))])
    collector.add("openai-agents", "MCPServerStdio", 7, [E.stdio("MCPServerStdio#1", 7, obj(7, command="d"))])
    names = [entry.name for entry in collector.entries]
    assert names == ["MCPServerStdio#1", "MCPServerSse#1", "MCPServerStdio#2", "MCPServerStdio#1~2", "MCPServerStdio#1~3"]


def test_an_entry_hashes_framework_form_and_fields_with_a_computed_field_as_a_marker():
    entry = obj(2, command="npx", args=Arr(["-y", COMPUTED], 2))
    collector = E.Collector()
    collector.add("openai-agents", "MCPServerStdio", 2, [E.stdio("local", 2, entry)])
    (server,) = collector.entries
    expected = json.dumps({"framework": "openai-agents", "form": "MCPServerStdio",
                           "entry": {"command": "npx", "args": ["-y", {"computed": True}]}},
                          sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert server.raw_sha256 == hashlib.sha256(expected.encode()).hexdigest()
    assert server.args == ("-y",)
    assert server.options == {"computed": {"value": ["args from args[1] on"], "line": 2}}
    assert "options" not in server.to_dict()
    assert collector.computed == [E.ComputedDeclaration(2, "MCPServerStdio", ("args from args[1] on",))]


def test_a_literal_entry_has_no_computed_option_and_no_computed_declaration():
    collector = E.Collector()
    collector.add("openai-agents", "MCPServerStdio", 2, [E.stdio("local", 2, obj(2, command="npx", args=Arr(["-y", "x"], 2)))])
    assert collector.entries[0].options == {} and collector.computed == []


def test_environment_text_is_a_reference_and_a_map_keeps_literal_strings_only():
    computed: list[str] = []
    env = obj(1, TOKEN=EnvText("${TOKEN}"), PORT=8080, SECRET=COMPUTED, NAME="x")
    assert E.strings(env, "env", computed) == {"TOKEN": "${TOKEN}", "NAME": "x"}
    assert computed == ["env.SECRET"]
    assert plain(env) == {"TOKEN": "${TOKEN}", "PORT": 8080, "SECRET": {"computed": True}, "NAME": "x"}


@pytest.mark.parametrize(("conn", "transport"), [
    ({"transport": "http", "url": "https://a.example.com"}, "http"),
    ({"transport": "streamable_http", "url": "https://a.example.com"}, "http"),
    ({"transport": "streamable-http", "url": "https://a.example.com"}, "http"),
    ({"transport": "sse", "url": "https://a.example.com"}, "sse"),
    ({"transport": "websocket", "url": "wss://a.example.com"}, "unknown"),
    ({"url": "https://a.example.com"}, "http"),
    ({"command": "npx"}, "stdio"),
    ({}, "unknown"),
])
def test_a_connection_s_transport_follows_its_table_and_is_inferred_when_missing(conn, transport):
    table = {"stdio": "stdio", "sse": "sse", "streamable_http": "http", "streamable-http": "http", "http": "http",
             "websocket": "unknown"}
    server = E.connection("a", 1, obj(1, **conn), keys=("transport",), table=table)
    assert server.transport == transport


def test_fastmcp_auth_is_the_authorization_header_and_oauth_is_not_a_token():
    table = {"http": "http"}
    assert E.connection("a", 1, obj(1, url="https://a.example.com", auth="sw-fixture-token-1234"), keys=("transport",),
                        table=table, auth=True).headers == {"authorization": "sw-fixture-token-1234"}
    assert E.connection("a", 1, obj(1, url="https://a.example.com", auth="oauth"), keys=("transport",), table=table,
                        auth=True).headers == {}


def test_a_hosted_tool_is_http_with_an_address_and_unknown_without_one():
    with_url = E.hosted("docs", 1, obj(1, server_url="http://docs.example.com/mcp", authorization="abc"), url_key="server_url")
    assert (with_url.transport, with_url.url, with_url.headers) == ("http", "http://docs.example.com/mcp", {"authorization": "abc"})
    connector = E.hosted("cal", 1, obj(1, connector_id="connector_googlecalendar"), url_key="server_url")
    assert (connector.transport, connector.url) == ("unknown", None)


def test_a_file_keeps_its_first_200_entries_and_its_document_is_truncated():
    collector = E.Collector()
    for index in range(201):
        collector.add("openai-agents", "MCPServerStdio", index + 1, [E.stdio(f"s{index}", index + 1, obj(index + 1, command="x"))])
    read = collector.result("agent.py", b"source", imports=True)
    assert len(read.document.servers) == codeservers.MAX_ENTRIES == 200
    assert read.document.truncated and read.document.error == "truncated"
    assert read.document.sha256 == hashlib.sha256(b"source").hexdigest() and read.document.kind == "mcp"


def test_no_import_or_no_entry_gives_no_document():
    assert E.Collector().result("agent.py", b"", imports=True).document is None
    collector = E.Collector()
    collector.add("openai-agents", "MCPServerStdio", 1, [E.stdio("a", 1, obj(1, command="x"))])
    assert collector.result("agent.py", b"", imports=False) == codeservers.SourceRead(imports=False, document=None, computed=())


def test_the_package_exports_the_module_added_in_1_31_0():
    assert "codeservers" in spellwarden_scan.__all__ and spellwarden_scan.codeservers is codeservers
    for name in ("project_frameworks", "is_candidate", "may_import_framework", "framework_module_named", "is_manifest",
                 "SourceRead", "ComputedDeclaration", "MAX_ENTRIES", "FRAMEWORKS"):
        assert name in codeservers.__all__ and hasattr(codeservers, name), name


def test_a_declaration_names_at_most_20_fields_and_counts_the_rest():
    env = obj(1, **{f"K{index}": COMPUTED for index in range(25)})
    collector = E.Collector()
    collector.add("openai-agents", "MCPServerStdio", 1, [E.stdio("a", 1, obj(1, command="x", env=env))])
    (declaration,) = collector.computed
    assert len(declaration.fields) == 20
    assert declaration.fields[:19] == tuple(f"env.K{index}" for index in range(19)) and declaration.fields[19] == "6 more fields"


@pytest.mark.parametrize(("path", "text", "module"), [
    # r1:F5: Python reads identifiers NFKC-normalised (`from 𝐚gents.mcp` imports `agents.mcp`); keywords stay ASCII
    ("a.py", "from \U0001d41agents.mcp import MCPServerStdio\n", "agents"),
    ("a.py", "import \uff41gents.mcp as m\n", "agents"),
    ("a.py", "from langchain_mcp_\uff41dapters.client import MultiServerMCPClient\n", "langchain_mcp_adapters"),
    # the same in a notebook, written raw or as JSON escapes (`\u0061`, a surrogate pair)
    ("n.ipynb", '{"cells": [{"source": ["from \U0001d41agents.mcp import MCPServerStdio\\n"]}]}', "agents"),
    ("n.ipynb", '{"cells": [{"source": ["from \\u0061gents.mcp import MCPServerStdio\\n"]}]}', "agents"),
    ("n.ipynb", '{"cells": [{"source": ["from \\ud835\\udc1agents.mcp import MCPServerStdio\\n"]}]}', "agents"),
    ("n.ipynb", '{"cells": [{"source": ["\\u0066rom agents.mcp import MCPServerStdio\\n"]}]}', "agents"),
    # a JS/TS module specifier is a string, whose escapes spell the module as well as its letters
    ("a.ts", 'import { MCPServerStdio } from "@openai/\\u0061gents";\n', "@openai/agents"),
    ("a.js", "const a = require('@openai\\/agents');\n", "@openai/agents"),
    ("a.mjs", 'import { MCPAdapter } from "\\x40langchain/mcp-adapters";\n', "@langchain/mcp-adapters"),
    ("a.ts", 'import x from "@openai/\\u{61}gents-core";\n', "@openai/agents-core"),
])
def test_the_pre_filter_passes_a_module_spelled_with_compatibility_letters_or_escapes(path, text, module):
    assert codeservers.framework_module_named(path, text.encode()) == module


def test_the_pre_filter_with_non_ascii_text_stays_linear():
    line = "import x; \u00e9 ".encode() * 40_000
    started = time.perf_counter()
    assert codeservers.framework_module_named("a.py", line) is None
    assert codeservers.framework_module_named("n.ipynb", line.replace("\u00e9".encode(), b"\\u00e9")) is None
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR
