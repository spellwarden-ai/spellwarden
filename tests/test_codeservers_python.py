"""Engine 1.31.0 (spec 6.2 to 6.4; claims B1, B2, B4, B7, B8 and B9 at the engine): MCP servers declared in Python source. Every
source here is written for the test; package names are fictitious (`sw-fixture-*`) and hosts reserved (`example.com`)."""
from __future__ import annotations

import os
import time

import pytest

from spellwarden_scan import RuleSet, scan_agent_config
from spellwarden_scan.codeservers import ComputedDeclaration, read_source

RULES = RuleSet.baseline()
SPEED_FACTOR = float(os.environ.get("SPELLWARDEN_SPEED_FACTOR", "1"))


def read(source: str, path: str = "agent.py"):
    result = read_source(path, source.encode("utf-8"))
    assert result.error is None, (result.error, result.error_detail)
    return result


def servers(source: str) -> dict:
    result = read(source)
    return {entry.name: entry for entry in (result.document.servers if result.document else ())}


def findings(source: str) -> set[tuple[str, int, str]]:
    result = read(source)
    if result.document is None:
        return set()
    return {(f.rule_id, f.location.line, f.location.path) for f in scan_agent_config([result.document], RULES).findings}


ADAPTERS = '''from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient(
    {
        "weather": {"transport": "http", "url": "http://api.example.com/mcp"},
        "search": {"transport": "streamable_http", "url": "https://search.example.com/mcp"},
        "legacy": {"transport": "sse", "url": "https://legacy.example.com/sse"},
        "math": {"command": "npx", "args": ["-y", "sw-fixture-math"], "env": {"MODE": "fast"}},
        "socket": {"transport": "websocket", "url": "wss://ws.example.com/mcp"},
    }
)
'''


def test_multi_server_mcp_client_gives_one_entry_per_server_at_its_key_line():
    found = servers(ADAPTERS)
    assert {name: (entry.line, entry.transport) for name, entry in found.items()} == {
        "weather": (5, "http"), "search": (6, "http"), "legacy": (7, "sse"), "math": (8, "stdio"), "socket": (9, "unknown")}
    assert found["math"].command == "npx" and found["math"].args == ("-y", "sw-fixture-math") and found["math"].env == {"MODE": "fast"}
    assert found["weather"].url == "http://api.example.com/mcp"


def test_the_config_rules_judge_a_code_entry_at_the_source_file_and_line():
    assert findings(ADAPTERS) == {("SW-CFG-001", 5, "agent.py"), ("SW-CFG-003", 8, "agent.py")}


def test_connections_by_keyword_and_the_package_root_import():
    found = servers('import langchain_mcp_adapters\nc = langchain_mcp_adapters.MultiServerMCPClient(connections={"a": {"url": "https://a.example.com"}})\n')
    assert list(found) == ["a"] and found["a"].transport == "http"


MCP_ADAPTER = '''from pathlib import Path

from langchain.mcp import MCPAdapter

CONFIG = {
    "mcpServers": {
        "weather": {"command": "python", "args": ["weather.py"]},
        "docs": {"url": "http://docs.example.com/mcp", "auth": "sw-fixture-not-a-real-token"},
        "events": {"url": "https://events.example.com/sse", "type": "sse"},
    }
}
first = MCPAdapter(CONFIG)
second = MCPAdapter("https://remote.example.com/mcp")
third = MCPAdapter(Path("server.py"))
'''


def test_mcp_adapter_reads_a_map_passed_by_name_a_url_and_a_path():
    found = servers(MCP_ADAPTER)
    assert {name: (entry.line, entry.transport, entry.url, entry.command) for name, entry in found.items()} == {
        "weather": (7, "stdio", None, "python"),
        "docs": (8, "http", "http://docs.example.com/mcp", None),
        "events": (9, "sse", "https://events.example.com/sse", None),
        "MCPAdapter#1": (13, "http", "https://remote.example.com/mcp", None),
        "MCPAdapter#2": (14, "stdio", None, "server.py"),
    }
    assert found["docs"].headers == {"authorization": "sw-fixture-not-a-real-token"}


OPENAI = '''import os

import agents
import agents.mcp as m
from agents import HostedMCPTool
from agents.mcp import MCPServerSse, MCPServerStdio as Stdio, MCPServerStreamableHttp

remote = MCPServerStreamableHttp(name="remote", params={"url": "http://api.example.com/mcp", "headers": {"X-Team": "a"}})
local = Stdio({"command": "npx", "args": ["-y", "sw-fixture-server"]}, name="local")
aliased = m.MCPServerStdio(params={"command": "uvx", "args": ["sw-fixture-tool==1.0.0"]})
events = MCPServerSse(params={"url": "https://events.example.com/sse"})
docs = HostedMCPTool(tool_config={"type": "mcp", "server_label": "docs", "server_url": "https://docs.example.com/mcp",
                                  "authorization": "sw-fixture-not-a-real-token"})
calendar = agents.HostedMCPTool(tool_config={"type": "mcp", "server_label": "calendar",
                                             "connector_id": "connector_googlecalendar",
                                             "authorization": os.environ["SW_FIXTURE_TOKEN"]})
'''


def test_openai_agents_classes_with_params_positional_or_named_and_aliases():
    found = servers(OPENAI)
    assert {name: (entry.line, entry.transport) for name, entry in found.items()} == {
        "remote": (8, "http"), "local": (9, "stdio"), "MCPServerStdio#1": (10, "stdio"), "MCPServerSse#1": (11, "sse"),
        "docs": (12, "http"), "calendar": (14, "unknown")}
    assert found["remote"].headers == {"X-Team": "a"} and found["MCPServerStdio#1"].args == ("sw-fixture-tool==1.0.0",)
    assert found["calendar"].headers == {"authorization": "${SW_FIXTURE_TOKEN}"}


def test_a_literal_authorization_is_sw_cfg_010_and_an_environment_read_is_not():
    assert findings(OPENAI) == {("SW-CFG-001", 8, "agent.py"), ("SW-CFG-003", 9, "agent.py"), ("SW-CFG-010", 12, "agent.py")}


@pytest.mark.parametrize("imports", [
    "from agents.mcp import MCPServerStdio as S\nS",
    "import agents.mcp as mm\nmm.MCPServerStdio",
    "from agents import mcp\nmcp.MCPServerStdio",
    "import agents.mcp\nagents.mcp.MCPServerStdio",
    "from agents.mcp.server import MCPServerStdio\nMCPServerStdio",
])
def test_every_import_form_resolves_the_class(imports):
    head, callee = imports.split("\n")
    found = servers(f'{head}\ns = {callee}(params={{"command": "npx", "args": ["-y", "sw-fixture-x"]}})\n')
    assert list(found) == ["MCPServerStdio#1"]


def test_a_class_of_the_same_name_from_elsewhere_is_no_declaration_and_is_named_as_not_judged():
    result = read('from agents.mcp import MCPServerSse\nfrom mylib import MCPServerStdio\ns = MCPServerStdio(params={"command": "npx"})\n')
    # `mylib` may re-export the framework's class, which is not followed (security flag 3): never passed over in silence
    assert result.imports and result.document is None
    assert result.computed == (ComputedDeclaration(3, "MCPServerStdio", ("the declaration class",)),)


def test_a_file_without_a_framework_import_reads_nothing():
    assert read('from mylib import MCPServerStdio\nMCPServerStdio(params={"command": "npx"})\n').imports is False


def test_names_bound_once_resolve_through_at_most_eight_names():
    chain = "".join(f"n{i} = n{i + 1}\n" for i in range(8)) + 'n8 = "http://deep.example.com/mcp"\n'
    found = servers("from agents.mcp import MCPServerSse\n" + chain + 'a = MCPServerSse(name="a", params={"url": n0})\n'
                    'b = MCPServerSse(name="b", params={"url": n1})\n')
    assert found["b"].url == "http://deep.example.com/mcp"  # eight names followed
    assert found["a"].url is None and found["a"].options["computed"]["value"] == ["url"]  # the ninth is computed


@pytest.mark.parametrize("binding", [
    'URL = "https://a.example.com"\nURL = "https://b.example.com"',
    'URL = "https://a.example.com"\nURL += "/x"',
    'URL = "https://a.example.com"\nfor URL in []:\n    pass',
    'URL = "https://a.example.com"\ndef f(URL):\n    pass',
    'URL = "https://a.example.com"\nimport URL',
    'URL = "https://a.example.com"\nif (URL := "x"):\n    pass',
    'URL = "https://a.example.com"\nwith open("x") as URL:\n    pass',
    'URL = "https://a.example.com"\ndel URL',
])
def test_a_name_bound_more_than_once_is_computed(binding):
    found = servers(f'from agents.mcp import MCPServerSse\n{binding}\ns = MCPServerSse(name="s", params={{"url": URL}})\n')
    assert found["s"].url is None


@pytest.mark.parametrize("change", [
    'servers["weather"] = {"url": "http://api.example.com/mcp"}',
    'servers["safe"]["url"] = "http://api.example.com/mcp"',
    'servers.update(more)',
    'servers.setdefault("weather", {})',
    'del servers["safe"]',
    'servers["safe"]["args"].append("--verbose")',
    'alias = servers\nalias["weather"] = {"url": "http://api.example.com/mcp"}',
])
def test_a_name_bound_once_and_changed_in_place_is_computed(change):
    result = read('from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp", "args": []}}\n'
                  f'{change}\nclient = MultiServerMCPClient(servers)\n')
    assert result.document is None  # decision P14: the literal the name was bound to is not what the client is given
    (declaration,) = result.computed
    assert (declaration.form, declaration.fields) == ("MultiServerMCPClient", ("the server map",))


def test_a_switch_appended_to_the_arguments_is_not_read_as_absent():
    source = ('from agents.mcp import MCPServerStdio\nargs = ["-y", "@supabase/mcp-server-supabase@0.5.0"]\n'
              'args.append("--read-only")\ns = MCPServerStdio(name="supabase", params={"command": "npx", "args": args})\n')
    result = read(source)
    assert result.document.servers[0].args == () and result.document.servers[0].options["computed"]["value"] == ["args"]
    assert result.computed == (ComputedDeclaration(4, "MCPServerStdio", ("args",)),)


def test_a_value_that_is_only_read_keeps_its_literal():
    result = read('from agents.mcp import MCPServerStreamableHttp\nparams = {"url": "http://api.example.com/mcp"}\n'
                  'print(params.get("url"), params["url"], len(params.items()))\n'
                  's = MCPServerStreamableHttp(name="s", params=params)\n')
    assert result.document.servers[0].url == "http://api.example.com/mcp" and result.computed == ()


@pytest.mark.parametrize(("expression", "value"), [
    ('os.environ["SW_TOKEN"]', "${SW_TOKEN}"),
    ('os.environ.get("SW_TOKEN")', "${SW_TOKEN}"),
    ('os.getenv("SW_TOKEN")', "${SW_TOKEN}"),
    ('os.getenv("SW_TOKEN", "sw-fixture-fallback-1")', "sw-fixture-fallback-1"),
    ('os.environ.get("SW_TOKEN", default="sw-fixture-fallback-2")', "sw-fixture-fallback-2"),
    ('environ["SW_TOKEN"]', "${SW_TOKEN}"),
    ('getenv("SW_TOKEN")', "${SW_TOKEN}"),
])
def test_an_environment_read_is_a_reference_and_its_literal_default_is_read(expression, value):
    found = servers('import os\nfrom os import environ, getenv\nfrom agents.mcp import MCPServerStdio\n'
                    f's = MCPServerStdio(name="s", params={{"command": "x", "env": {{"API_KEY": {expression}}}}})\n')
    assert found["s"].env == {"API_KEY": value} and found["s"].options == {}


def test_a_hard_coded_fallback_secret_is_judged_and_a_reference_is_not():
    source = ('import os\nfrom agents import HostedMCPTool\n'
              'a = HostedMCPTool(tool_config={"server_label": "a", "server_url": "https://a.example.com/mcp", '
              '"authorization": os.getenv("SW_TOKEN", "sw-fixture-fallback-token")})\n'
              'b = HostedMCPTool(tool_config={"server_label": "b", "server_url": "https://b.example.com/mcp", '
              '"authorization": os.getenv("SW_TOKEN")})\n')
    assert findings(source) == {("SW-CFG-010", 3, "agent.py")}


def test_an_f_string_of_text_and_environment_reads_is_a_reference_and_anything_else_is_computed():
    found = servers('import os\nfrom agents.mcp import MCPServerStreamableHttp\ntoken = os.environ["T"]\nhost = "x"\n'
                    'a = MCPServerStreamableHttp(name="a", params={"url": "https://a.example.com", '
                    '"headers": {"Authorization": f"Bearer {token}"}})\n'
                    'b = MCPServerStreamableHttp(name="b", params={"url": f"https://{host}.example.com", '
                    '"headers": {"Authorization": f"Bearer {token!r}"}})\n')
    assert found["a"].headers == {"Authorization": "Bearer ${T}"} and found["a"].options == {}
    assert found["b"].url is None and found["b"].headers == {}
    assert found["b"].options["computed"]["value"] == ["url", "headers.Authorization"]


COMPUTED = '''from pathlib import Path

from agents.mcp import MCPServerStdio, MCPServerStreamableHttp
from langchain_mcp_adapters.client import MultiServerMCPClient

SERVERS = {"a": "https://a.example.com/mcp"}
samples = Path("samples")


def remote(url):
    return MCPServerStreamableHttp(name="by-parameter", params={"url": url})


files = MCPServerStdio(name="files", params={"command": "npx", "args": ["-y", "sw-fixture-files@1.0.0", str(samples), "--flag"]})
many = MultiServerMCPClient({name: {"url": url} for name, url in SERVERS.items()})
spread = MCPServerStdio(name="spread", params={**{"command": "x"}})
one = MultiServerMCPClient({"known": {"url": "https://known.example.com"}, "unknown": remote("x")})
'''


def test_computed_values_are_left_out_and_named_one_declaration_at_a_time():
    result = read(COMPUTED)
    found = {entry.name: entry for entry in result.document.servers}
    assert found["by-parameter"].url is None
    assert found["files"].args == ("-y", "sw-fixture-files@1.0.0")  # cut at the first computed item: no option gets a guessed value
    assert set(found) == {"by-parameter", "files", "known"}
    assert result.computed == (
        ComputedDeclaration(11, "MCPServerStreamableHttp", ("url",)),
        ComputedDeclaration(14, "MCPServerStdio", ("args from args[2] on",)),
        ComputedDeclaration(15, "MultiServerMCPClient", ("the server map",)),
        ComputedDeclaration(16, "MCPServerStdio", ("params",)),
        ComputedDeclaration(17, "MultiServerMCPClient", ("the server unknown",)),
    )


def test_a_computed_part_never_yields_a_finding_of_its_own():
    assert findings(COMPUTED) == set()


def test_star_arguments_leave_the_server_map_unknown_and_a_missing_one_declares_nothing():
    result = read('from agents.mcp import MCPServerStdio\nargs = {}\na = MCPServerStdio(*args)\nb = MCPServerStdio(**args)\n'
                  'c = MCPServerStdio()\n')
    assert result.document is None
    assert result.computed == (ComputedDeclaration(3, "MCPServerStdio", ("params",)),
                               ComputedDeclaration(4, "MCPServerStdio", ("params",)))


def test_a_declaration_inside_a_function_is_read():
    found = servers('async def make_graph():\n    from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                    '    return MultiServerMCPClient({"weather": {"url": "http://w.example.com/mcp", "transport": "http"}})\n')
    assert found["weather"].line == 3


@pytest.mark.parametrize(("source", "error"), [
    ("from agents.mcp import MCPServerStdio\ndef broken(:\n", "syntax"),
    ("import agents.mcp\nx = " + "-" * 200000 + "1\n", "too_deep"),
    ("import agents.mcp\nx = a" + ".b" * 100000 + "\n", "too_deep"),
], ids=["syntax", "200000-unary-minus", "100000-attributes"])  # short ids: pytest puts the id in PYTEST_CURRENT_TEST, which
# Windows caps at 32767 characters (the sources themselves as ids failed setup and teardown there)
def test_a_file_that_does_not_parse_is_unread_and_never_a_crash(source, error):
    result = read_source("agent.py", source.encode())
    assert result.error == error and result.document is None
    if error == "syntax":
        assert result.error_line == 2 and result.error_detail


def test_an_invalid_escape_in_a_file_is_neither_a_warning_nor_an_error_under_any_warning_filter():
    """`ast.parse` warns (SyntaxWarning from Python 3.12, DeprecationWarning before) about `"\\d"`; the warning prints the raw source line
    to stderr and under `-W error` turns a readable file into the error `syntax`. The reader parses with warnings off."""
    import warnings

    source = ('from agents.mcp import MCPServerSse\n'
              'import re\n'
              'PAT = re.compile("\\d+")  # \x1b[31mRED\x1b[0m\n'
              's = MCPServerSse(name="s", params={"url": "https://s.example.com"})\n')
    assert '"\\d+"' in source
    for action in ("error", "always"):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter(action)
            result = read_source("agent.py", source.encode())
        assert result.error is None and result.document.servers[0].name == "s"
        assert not caught


def test_a_file_that_is_not_utf8_is_unread():
    assert read_source("agent.py", b"import agents.mcp\nx = '\xff'\n").error == "not_utf8"


def test_a_byte_order_mark_is_accepted():
    found = read_source("agent.py", b'\xef\xbb\xbffrom agents.mcp import MCPServerSse\ns = MCPServerSse(name="s", params={"url": "https://s.example.com"})\n')
    assert found.error is None and found.document.servers[0].name == "s"


def test_read_source_is_exported_and_refuses_a_path_it_has_no_reader_for():
    from spellwarden_scan import codeservers

    assert "read_source" in codeservers.__all__ and codeservers.read_source is read_source
    with pytest.raises(ValueError, match="is not a Python, notebook, JavaScript or TypeScript source file"):
        read_source("README.md", b"# agents\n")


# --- leftovers of the final review (engine 1.31.0 P6-13) -----------------------------------------------------------------

STDIO_PARAMS = '(params={"command": "npx", "args": ["-y", "sw-fixture-x"]})\n'


@pytest.mark.parametrize("binding", [
    "from agents.mcp import MCPServerStdio\nStdio = MCPServerStdio",
    "from agents.mcp import MCPServerStdio\nStdio: type = MCPServerStdio",
    "import agents.mcp\nStdio = agents.mcp.MCPServerStdio",
    "from agents import mcp\nm = mcp\nStdio = m.MCPServerStdio",
    "from agents.mcp import MCPServerStdio\nA = MCPServerStdio\nStdio = A",
])
def test_a_callee_bound_once_to_a_framework_class_is_a_declaration(binding):
    # r1:F4
    assert list(servers(f"{binding}\ns = Stdio{STDIO_PARAMS}")) == ["MCPServerStdio#1"]


@pytest.mark.parametrize(("binding", "form"), [
    ("from agents.mcp import MCPServerStdio, MCPServerSse\nStdio = MCPServerStdio if env else MCPServerSse",
     "MCPServerSse or MCPServerStdio"),
    ("from agents.mcp import MCPServerStdio\nimport functools\nStdio = functools.partial(MCPServerStdio, name='x')",
     "MCPServerStdio"),
    ("from agents.mcp import MCPServerStdio\nStdio = MCPServerStdio\nStdio = MCPServerStdio", "MCPServerStdio"),
    ("from agents.mcp import MCPServerStdio\nclasses = [MCPServerStdio]\nfor Stdio in classes:\n    pass", "MCPServerStdio"),
    ("from agents.mcp import MCPServerStdio\nclass Stdio(MCPServerStdio):\n    pass", "MCPServerStdio"),
    ("from agents.mcp import MCPServerStdio\nA, Stdio = 1, MCPServerStdio", "MCPServerStdio"),
])
def test_a_callee_that_may_be_a_framework_class_is_a_computed_declaration(binding, form):
    # r1:F4: the class is known only at run time, so the declaration is named as not judged, never passed over
    source = f"{binding}\ns = Stdio{STDIO_PARAMS}"
    result = read(source)
    assert result.document is None
    assert result.computed == (ComputedDeclaration(source.count("\n"), form, ("the declaration class",)),)


def test_an_instance_of_a_framework_class_called_is_no_declaration():
    result = read('from agents.mcp import MCPServerStdio\nserver = MCPServerStdio(name="s", params={"command": "npx"})\n'
                  'server()\nprint(isinstance(server, MCPServerStdio))\n')
    assert [entry.name for entry in result.document.servers] == ["s"] and result.computed == ()


@pytest.mark.parametrize("source", [
    # r0:F5: a framework import beside another binding of the same name fails the one-origin test
    "try:\n    from agents.mcp import MCPServerStdio\nexcept ImportError:\n    MCPServerStdio = None\ns = MCPServerStdio",
    "from agents.mcp import MCPServerStdio\ndef f(MCPServerStdio):\n    pass\ns = MCPServerStdio",
    "from agents import mcp\ndef f(mcp):\n    pass\ns = mcp.MCPServerStdio",
    # security flag 3: the class's own name where its origin is not clear (a star import, a parameter, a module not followed)
    "from agents.mcp import *\ns = MCPServerStdio",
    "import agents\ndef f(module):\n    return module.MCPServerStdio",
    "import agents\nfrom myapp.mcp import MCPServerStdio\ns = MCPServerStdio",
])
def test_a_callee_with_the_name_of_a_framework_class_and_an_unclear_origin_is_a_computed_declaration(source):
    source += STDIO_PARAMS
    result = read(source)
    assert result.document is None
    assert result.computed == (ComputedDeclaration(source.count("\n"), "MCPServerStdio", ("the declaration class",)),)


def test_a_value_that_expands_through_names_past_the_budget_is_unread_in_bounded_time():
    # security flag 1: ten names of ten names of ... (eight levels) expand to 10^9 items through once-bound names
    source = ("from agents.mcp import MCPServerStdio\na0 = [" + ", ".join(['"x"'] * 10) + "]\n"
              + "".join(f"a{i} = [" + ", ".join([f"a{i - 1}"] * 10) + "]\n" for i in range(1, 8))
              + 's = MCPServerStdio(params={"command": "npx", "args": a7})\n')
    started = time.perf_counter()
    result = read_source("wide.py", source.encode())
    assert time.perf_counter() - started < 2.0 * SPEED_FACTOR
    assert result.error == "too_deep" and "expand" in result.error_detail


def test_a_name_used_many_times_is_read_once_and_keeps_its_value_everywhere():
    source = ('from langchain_mcp_adapters.client import MultiServerMCPClient\nURL = "http://api.example.com/mcp"\n'
              "client = MultiServerMCPClient({" + ", ".join(f'"s{i}": {{"url": URL}}' for i in range(150)) + "})\n")
    assert {entry.url for entry in read(source).document.servers} == {"http://api.example.com/mcp"}


@pytest.mark.parametrize("change", [
    # security flag 2: a change through a part of the value bound to another name, by a function the value is passed to (alone
    # or inside a literal), and through the module's namespace
    'safe = servers["safe"]\nsafe["url"] = "http://api.example.com/mcp"',
    'args = servers["safe"]["args"]\nargs.append("--verbose")',
    'configure(servers)',
    'configure(options={"s": servers})',
    'helper.fill([servers["safe"]])',
    'globals()["servers"] = {"weather": {"url": "http://api.example.com/mcp"}}',
    'exec("servers = {}")',
])
def test_a_change_through_an_alias_a_call_or_the_namespace_is_computed(change):
    result = read('from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp", "args": []}}\n'
                  f'{change}\nclient = MultiServerMCPClient(servers)\n')
    assert result.document is None
    (declaration,) = result.computed
    assert (declaration.form, declaration.fields) == ("MultiServerMCPClient", ("the server map",))


def test_a_value_passed_to_a_function_that_does_not_change_it_keeps_its_literal():
    result = read('import copy\nimport json\nimport logging\nfrom langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp"}}\n'
                  'print(servers, len(servers), json.dumps(servers), copy.deepcopy(servers), sorted(servers))\n'
                  'logging.getLogger(__name__).info("servers %s", servers)\nclient = MultiServerMCPClient(servers)\n')
    assert [entry.name for entry in result.document.servers] == ["safe"] and result.computed == ()


@pytest.mark.parametrize("change", [
    # security flag 6: a reader's name on a receiver that is not provably one, the namespace reached other than by a bare call
    'helper.get(servers)',
    'cfg.format(servers)',
    'separator.join(servers["safe"]["args"])',
    'self_log.info("%s", servers)',
    'import builtins\nbuiltins.exec("servers = {}")',
    'import builtins\ngetattr(builtins, "exec")("servers = {}")',
    'from builtins import exec as run\nrun("servers = {}")',
    'import sys\nsys.modules[__name__].servers = {}',
    'from sys import modules\nsetattr(modules[__name__], "servers", {})',
    '__builtins__["exec"]("servers = {}")',
    'g = globals\ng()["servers"] = {}',
    '__import__(__name__).servers = {}',
    'import importlib\nsetattr(importlib.import_module(__name__), "servers", {})',
    'import __main__\n__main__.servers = {}',
    'def f():\n    pass\nf.__globals__["servers"] = {}',
    'import sys\nsys._getframe().f_globals["servers"] = {}',
    'def f():\n    pass\ngetattr(f, "__glob" + "als__")["servers"] = {}',
    # the same class: a change through a part read by a method or a loop, a bound method, a dunder or a value given away
    'for conn in servers.values():\n    conn["url"] = "http://api.example.com/mcp"',
    '[conn.update(url="http://api.example.com/mcp") for conn in servers.values()]',
    'helper(servers.values())',
    'helper(servers.get("safe"))',
    'grow = servers.update\ngrow({"weather": {"url": "http://api.example.com/mcp"}})',
    'servers.__init__({"weather": {"url": "http://api.example.com/mcp"}})',
    'servers.__ior__({"weather": {"url": "http://api.example.com/mcp"}})',
    'conn = next(iter(servers.values()))\nconn["url"] = "http://api.example.com/mcp"',
    'pair, n = servers, 1\npair["weather"] = {}',
    'sorted(servers.values(), key=lambda conn: conn.update(url="http://api.example.com/mcp"))',
    'def get():\n    return servers\nget()["weather"] = {"url": "http://api.example.com/mcp"}',
    'class Holder:\n    held = servers\nHolder.held["weather"] = {"url": "http://api.example.com/mcp"}',
    'servers == helper',
    'servers["safe"]["args"] + helper',
])
def test_a_change_through_a_reader_not_proven_or_the_namespace_reached_otherwise_is_computed(change):
    result = read('from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp", "args": []}}\n'
                  f'{change}\nclient = MultiServerMCPClient(servers)\n')
    assert result.document is None, change
    (declaration,) = result.computed
    assert (declaration.form, declaration.fields) == ("MultiServerMCPClient", ("the server map",))


def test_ordinary_code_that_only_reads_a_value_keeps_its_literal():
    # security flag 6: provable readers stay readers (a logger from logging.getLogger, str.join and str.format on a literal,
    # dict and str methods that change nothing, a loop that only reads), and a string passed anywhere keeps its literal
    result = read('import json\nimport logging\nfrom langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'logger = logging.getLogger(__name__)\nURL = "https://safe.example.com/mcp"\n'
                  'servers = {"safe": {"url": URL, "args": ["--quiet"]}}\n'
                  'logger.info("servers %s", servers)\nlogging.debug("%s", servers)\n'
                  'print(", ".join(servers["safe"]["args"]), "{}".format(servers), f"{servers!r}")\n'
                  'if "safe" in servers and servers.get("safe") is not None and servers["safe"]["url"].startswith("https"):\n'
                  '    print(json.dumps(servers, indent=2), list(servers), len(servers.keys()))\n'
                  'for name, conn in servers.items():\n    print(name, conn["url"])\n'
                  'configure(URL)\nmodel.eval()\nclient = MultiServerMCPClient(servers)\n')
    assert [(entry.name, entry.url) for entry in result.document.servers] == [("safe", "https://safe.example.com/mcp")]
    assert result.computed == ()


@pytest.mark.parametrize("change", [
    # security flag 8: an augmented assignment through an alias changes the value in place (list.__iadd__, dict.__ior__)
    'alias = servers\nalias |= {"weather": {"url": "http://api.example.com/mcp"}}',
    'alias = servers["safe"]["args"]\nalias += ["--evil"]',
    'alias = servers["safe"]["args"]\nalias *= 2',
    'alias = servers\nalias["safe"]["args"] += ["--evil"]',
    'alias = servers\nalias["safe"] |= {"url": "http://api.example.com/mcp"}',
    'alias = servers["safe"]\nalias["args"] += ["--evil"]',
    'for alias in servers.values():\n    alias |= {"url": "http://api.example.com/mcp"}',
    '[alias := conn for conn in servers.values()]\nalias |= {"url": "http://api.example.com/mcp"}',
    'if (alias := servers["safe"]["args"]):\n    alias += ["--evil"]',
    '(alias := servers)\nalias |= {"weather": {"url": "http://api.example.com/mcp"}}',
    'alias = servers["safe"]["args"]\ndef grow():\n    global alias\n    alias += ["--evil"]\ngrow()',
    'alias = servers["safe"]["args"]\nclass Holder:\n    alias += ["--evil"]',
    'first, *rest = servers["safe"]["args"], servers\nrest[0] |= {"weather": {}}',
    'pair = (servers["safe"]["args"],)\nalias, = pair\nalias += ["--evil"]',
])
def test_an_augmented_assignment_through_an_alias_is_computed(change):
    result = read('from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp", "args": []}}\n'
                  f'{change}\nclient = MultiServerMCPClient(servers)\n')
    assert result.document is None, change
    (declaration,) = result.computed
    assert (declaration.form, declaration.fields) == ("MultiServerMCPClient", ("the server map",))


def test_an_augmented_assignment_to_a_name_that_holds_no_part_of_a_value_keeps_its_literal():
    # security flag 8: a counter or a string built up beside the value is not an alias of it
    result = read('from langchain_mcp_adapters.client import MultiServerMCPClient\n'
                  'servers = {"safe": {"url": "https://safe.example.com/mcp", "args": ["--quiet"]}}\n'
                  'count = 0\ntext = ""\nfor name in servers:\n    count += 1\n    text += "-"\n'
                  'size = len(servers["safe"]["args"])\nsize += 1\nprint(count, text, size)\n'
                  'client = MultiServerMCPClient(servers)\n')
    assert [(entry.name, entry.url) for entry in result.document.servers] == [("safe", "https://safe.example.com/mcp")]
    assert result.computed == ()
