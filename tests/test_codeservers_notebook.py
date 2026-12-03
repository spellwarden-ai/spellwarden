"""Engine 1.31.0 (spec 6.2, claim B6 at the engine): MCP servers declared in a Jupyter notebook. The code cells are joined in order
as one module, magics and help lines are left out, and every entry and error stands at the notebook's own line."""
from __future__ import annotations

import json

from spellwarden_scan import RuleSet, scan_agent_config
from spellwarden_scan.codeservers import read_source


def notebook(*cells: tuple[str, list[str] | str], nbformat: int = 4) -> bytes:
    document = {"nbformat": nbformat, "nbformat_minor": 5, "metadata": {},
                "cells": [{"cell_type": kind, "metadata": {}, "source": source, **({"outputs": [], "execution_count": None}
                                                                                  if kind == "code" else {})}
                          for kind, source in cells]}
    return (json.dumps(document, indent=1) + "\n").encode("utf-8")


def line_of(content: bytes, text: str) -> int:
    lines = content.decode("utf-8").splitlines()
    return next(index for index, line in enumerate(lines, 1) if text in line)


CONTENT = notebook(
    ("markdown", ["# Demo\n"]),
    ("code", ["%pip install openai-agents\n", "from agents.mcp import MCPServerStdio, MCPServerStreamableHttp\n"]),
    ("code", ["%%bash\n", "echo MCPServerStdio\n"]),
    ("code", ["MCPServerStdio?\n", "!ls\n", "remote = MCPServerStreamableHttp(\n", "    name=\"remote\",\n",
              "    params={\"url\": \"http://api.example.com/mcp\"},\n", ")\n",
              "local = MCPServerStdio(name=\"local\", params={\"command\": \"npx\", \"args\": [\"-y\", \"sw-fixture-server\"]})\n"]),
)


def test_an_import_in_one_cell_resolves_a_declaration_in_another_at_the_notebook_s_line():
    result = read_source("demo.ipynb", CONTENT)
    assert result.error is None and result.imports
    found = {entry.name: entry.line for entry in result.document.servers}
    assert found == {"remote": line_of(CONTENT, '"remote = MCPServerStreamableHttp('), "local": line_of(CONTENT, '"local = MCPServerStdio(')}
    rules = {(f.rule_id, f.location.line) for f in scan_agent_config([result.document], RuleSet.baseline()).findings}
    assert rules == {("SW-CFG-001", found["remote"]), ("SW-CFG-003", found["local"])}


def test_a_source_given_as_one_string_maps_every_line_to_that_string():
    content = notebook(("code", "from agents.mcp import MCPServerSse\ns = MCPServerSse(name='s', params={'url': 'https://s.example.com'})\n"))
    result = read_source("one.ipynb", content)
    assert result.document.servers[0].line == line_of(content, '"source": "from agents.mcp')


def test_a_notebook_that_is_not_nbformat_4_json_is_unread():
    assert read_source("x.ipynb", b"not json").error == "not_notebook"
    assert read_source("x.ipynb", notebook(("code", ["import agents\n"]), nbformat=3)).error == "not_notebook"
    assert read_source("x.ipynb", b'{"nbformat": 4, "cells": [{"cell_type": "code", "source": [1]}]}').error == "not_notebook"
    assert read_source("x.ipynb", b'{"nbformat": 4, "cells": []}\xff').error in ("not_utf8", "not_notebook")


def test_joined_code_that_does_not_parse_is_unread_at_the_notebook_s_line():
    content = notebook(("code", ["from agents.mcp import MCPServerStdio\n"]), ("code", ["def broken(:\n"]))
    result = read_source("broken.ipynb", content)
    assert result.error == "syntax" and result.error_line == line_of(content, "def broken(")


def test_a_notebook_without_a_framework_import_reads_nothing():
    result = read_source("plain.ipynb", notebook(("code", ["print('agents')\n"])))
    assert result.error is None and not result.imports and result.document is None


def test_a_line_of_python_that_ends_in_a_question_mark_is_kept_and_a_help_line_is_not():
    content = notebook(("code", ["from langchain_mcp_adapters.client import MultiServerMCPClient\n", "MultiServerMCPClient?\n",
                                 "client = MultiServerMCPClient({\n",
                                 "    \"weather\": {\"url\": \"http://api.example.com/mcp\"},  # plain http?\n",
                                 "})\n"]))
    result = read_source("demo.ipynb", content)
    assert result.error is None  # decision P15: the help line is left out, the line with the comment is not
    assert [(entry.name, entry.line) for entry in result.document.servers] == [("weather", line_of(content, "plain http?"))]


def test_the_body_of_a_cell_magic_that_runs_python_is_read_and_of_any_other_is_not():
    content = notebook(("code", ["from agents.mcp import MCPServerSse\n"]),
                       ("code", ["%%time\n", "timed = MCPServerSse(name=\"timed\", params={\"url\": \"https://t.example.com/sse\"})\n"]),
                       ("code", ["%%capture out\n", "quiet = MCPServerSse(name=\"quiet\", params={\"url\": \"https://q.example.com/sse\"})\n"]),
                       ("code", ["%%writefile other.py\n", "other = MCPServerSse(name=\"other\", params={\"url\": \"https://o.example.com/sse\"})\n"]),
                       ("code", ["%%bash\n", "echo 'MCPServerSse(' | wc -c\n"]))
    result = read_source("magics.ipynb", content)
    assert result.error is None and [entry.name for entry in result.document.servers] == ["timed", "quiet"]


# --- leftovers of the final review (engine 1.31.0 P6-13) -----------------------------------------------------------------

def test_a_shell_or_magic_line_keeps_its_place_in_the_block_and_an_assigned_one_keeps_its_name_computed():
    # r0:F4: as IPython's input transformer reads them, so a valid notebook parses
    content = notebook(("code", ["from agents.mcp import MCPServerSse\n", "files = !ls\n", "if True:\n", "    %time f()\n",
                                 "    !echo hi\n", "for x in []:\n", "    x?\n", "url = %env SW_URL\n",
                                 "s = MCPServerSse(name=\"s\", params={\"url\": url})\n"]))
    result = read_source("magic.ipynb", content)
    assert result.error is None, result
    assert [(entry.name, entry.url) for entry in result.document.servers] == [("s", None)]
    assert [item.fields for item in result.computed] == [("url",)]


def test_a_declaration_run_by_a_line_magic_that_runs_python_is_read():
    content = notebook(("code", ["from agents.mcp import MCPServerSse\n",
                                 "%time timed = MCPServerSse(name=\"timed\", params={\"url\": \"https://t.example.com/sse\"})\n",
                                 "%timeit -n1 -r1 MCPServerSse(name=\"loop\", params={\"url\": \"https://l.example.com/sse\"})\n",
                                 "kept = %time MCPServerSse(name=\"kept\", params={\"url\": \"https://k.example.com/sse\"})\n"]))
    result = read_source("timed.ipynb", content)
    assert result.error is None, result
    assert [entry.name for entry in result.document.servers] == ["timed", "loop", "kept"]


def test_a_magic_like_line_inside_brackets_or_a_string_is_python_and_not_masked():
    # security flag 4: a line that starts with `%` or `!` inside open brackets or a triple-quoted string is no magic
    content = notebook(("code", ["from langchain_mcp_adapters.client import MultiServerMCPClient\n", "doc = \"\"\"\n",
                                 "!not a command\n", "\"\"\"\n", "total = (10\n", "    % 3)\n",
                                 "client = MultiServerMCPClient({\"weather\": {\"url\": \"http://api.example.com/mcp\"}})\n"]))
    result = read_source("brackets.ipynb", content)
    assert result.error is None, result
    assert [entry.name for entry in result.document.servers] == ["weather"]


def test_a_shell_line_inside_open_brackets_makes_the_notebook_unread():
    # security flag 4: masking it would join the lines around it into one declaration the notebook does not hold
    content = notebook(("code", ["from langchain_mcp_adapters.client import MultiServerMCPClient\n",
                                 "client = MultiServerMCPClient({\n", "!rm -rf x\n",
                                 "    \"weather\": {\"url\": \"http://api.example.com/mcp\"},\n", "})\n"]))
    result = read_source("open.ipynb", content)
    assert result.error == "syntax" and result.error_line == line_of(content, "!rm -rf x")


def test_a_cell_is_split_into_lines_where_python_splits_it():
    # security flag 5: `str.splitlines` also splits at \x0b, \x0c, \x1c to \x1e, \x85,   and  , which Python does not
    content = notebook(("code", "from agents.mcp import MCPServerSse\nlabel = 'a\x1cb c'\n"
                                "s = MCPServerSse(name=\"s\", params={\"url\": \"https://s.example.com/sse\"})\r"
                                "t = MCPServerSse(name=\"t\", params={\"url\": \"https://t.example.com/sse\"})\r\n"))
    result = read_source("lines.ipynb", content)
    assert result.error is None, result
    assert [entry.name for entry in result.document.servers] == ["s", "t"]
