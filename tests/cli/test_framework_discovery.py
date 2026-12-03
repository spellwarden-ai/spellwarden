"""Engine 1.31.0 (spec 6.1, 6.2, 6.4, section 7; claims B9, B10, B12 in part and B13): discovery of the MCP servers declared in
framework code. Which directories are framework projects, which files are read and parsed, the errors of the limits rule
(`unreadable`, `truncated`, `framework_code_limit`, `time_limit`: an incomplete scan, exit 2) and the notice of a value computed
at run time with its cap. Every repository is made by the test; hosts are reserved and packages fictitious."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from conftest import scan_json
from deadline_clock import Clock

from spellwarden_scan import codeservers
from spellwarden_cli import framework_code, run
from spellwarden_cli.discover import discover
from spellwarden_cli.files import FileSet, list_files
from spellwarden_cli.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = '[project]\nname = "sw-fixture"\nversion = "0.1.0"\ndependencies = ["openai-agents>=0.26"]\n'
AGENT = ('from agents.mcp import MCPServerStdio, MCPServerStreamableHttp\n\n'
         'remote = MCPServerStreamableHttp(name="remote", params={"url": "http://api.example.com/mcp"})\n'
         'local = MCPServerStdio(name="local", params={"command": "npx", "args": ["-y", "sw-fixture-server"]})\n')
BROKEN = "from agents.mcp import MCPServerStdio\n\ndef broken(:\n    pass\n"


def found(make_repo, tmp_path, files: dict, **options):
    repo = make_repo(tmp_path / "repo", files)
    return discover(list_files(str(repo), Settings()), **options)


def codes(entries, code: str) -> list[str]:
    return [entry.path for entry in entries if entry.code == code]


def test_a_framework_project_s_declarations_become_documents_and_mcp_server_items(make_repo, tmp_path):
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "src/agent.py": AGENT})
    assert [document.path for document in result.code_documents] == ["src/agent.py"]
    assert result.documents == ()  # D19: never a configuration document
    assert [(item.kind, item.path, item.name, item.plugin) for item in result.items] == [
        ("mcp-server", "src/agent.py#local", "local", None), ("mcp-server", "src/agent.py#remote", "remote", None)]
    assert result.errors == () and "no_agent_content" not in {notice.code for notice in result.notices}


def test_files_outside_every_framework_project_are_never_read(make_repo, tmp_path, monkeypatch):
    read: list[str] = []
    real = FileSet.read
    monkeypatch.setattr(FileSet, "read", lambda self, path: read.append(path) or real(self, path))
    result = found(make_repo, tmp_path, {"app/pyproject.toml": PYPROJECT, "app/agent.py": AGENT, "tools/agent.py": AGENT,
                                         "tools/README.md": "openai-agents\n"})
    assert [document.path for document in result.code_documents] == ["app/agent.py"]
    assert "tools/agent.py" not in read and "app/agent.py" in read


def test_a_manifest_that_does_not_parse_still_makes_a_project_and_no_option_parses_any_manifest(make_repo, tmp_path, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("a manifest was parsed")

    monkeypatch.setattr("tomllib.loads", refuse)
    result = found(make_repo, tmp_path, {"pyproject.toml": "[project\nopenai-agents = broken\n", "agent.py": AGENT})
    assert [document.path for document in result.code_documents] == ["agent.py"]


@pytest.mark.parametrize("manifest", ["requirements.txt", "requirements-dev.txt", "Pipfile", "uv.lock", "poetry.lock",
                                      "Pipfile.lock"])
def test_every_python_manifest_makes_a_project(make_repo, tmp_path, manifest):
    result = found(make_repo, tmp_path, {manifest: "openai-agents==0.26.2\n", "agent.py": AGENT})
    assert [document.path for document in result.code_documents] == ["agent.py"]


def test_skipped_files_and_directories_are_not_read_even_when_committed(make_repo, tmp_path):
    files = {"package.json": '{"dependencies": {"@openai/agents": "0.23.1"}}',
             "src/agent.ts": 'import { MCPServerStreamableHttp } from "@openai/agents";\n'
                             'export const a = new MCPServerStreamableHttp({ name: "a", url: "http://a.example.com/mcp" });\n'}
    for skipped in ("src/types.d.ts", "src/vendor.min.js", "dist/agent.js", "build/agent.js", "node_modules/x/agent.js",
                    ".venv/agent.py", "venv/agent.py", "pkg/__pycache__/agent.py"):
        files[skipped] = files["src/agent.ts"] if skipped.endswith(("ts", "js")) else AGENT
    result = found(make_repo, tmp_path, files)
    assert [document.path for document in result.code_documents] == ["src/agent.ts"]


def test_a_vendored_framework_manifest_makes_no_project(make_repo, tmp_path):
    result = found(make_repo, tmp_path, {"node_modules/@openai/agents/package.json": '{"name": "@openai/agents"}',
                                         "node_modules/@openai/agents/index.js": 'import "@openai/agents";\n',
                                         "agent.js": 'import { MCPServerSSE } from "@openai/agents";\nnew MCPServerSSE({ url: "https://a.example.com" });\n'})
    assert result.code_documents == () and result.errors == ()


def test_a_framework_file_that_does_not_parse_is_unreadable_and_one_without_a_framework_import_is_not_parsed(make_repo, tmp_path):
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "broken.py": BROKEN,
                                         "unrelated.py": "def broken(:\n    pass\n"})
    (error,) = result.errors
    assert (error.code, error.path) == ("unreadable", "broken.py")
    assert error.message.startswith("names agents in an import but does not parse under Python 3.")
    assert "line 3" in error.message and "`exclude` in .spellwarden/config.yml" in error.message


def test_a_typescript_error_region_that_names_a_declaration_is_unreadable(make_repo, tmp_path):
    result = found(make_repo, tmp_path, {"package.json": '{"dependencies": {"@openai/agents": "0.23.1"}}',
                                         "agent.ts": 'import { MCPServerStdio } from "@openai/agents";\n'
                                                     'const s = new MCPServerStdio({ fullCommand: "npx -y x" ;;;\n'})
    (error,) = result.errors
    assert (error.code, error.path) == ("unreadable", "agent.ts")
    assert error.message.startswith("names @openai/agents in an import but tree-sitter could not read it")


def test_a_file_nested_too_deeply_is_said_so_whatever_its_language():
    result = codeservers.SourceRead(imports=False, document=None, computed=(), error="too_deep",
                                    error_detail="nested too deeply for the reader")
    message = framework_code.unread_message("@openai/agents", result)
    assert message.startswith("names @openai/agents in an import but is nested too deeply to read (nested too deeply for the "
                              "reader); its MCP servers were not read, so the scan is incomplete")
    assert "Python" not in message and "`exclude` in .spellwarden/config.yml" in message


def test_an_oversize_candidate_of_a_framework_project_is_unreadable_and_elsewhere_a_notice(make_repo, tmp_path):
    base = tmp_path / "repo"
    for name in ("app/big.py", "other/big.py"):
        target = base.joinpath(*name.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as handle:
            handle.write(b"import agents\n")
            handle.truncate(11_000_000)
    result = found(make_repo, tmp_path, {"app/pyproject.toml": PYPROJECT})
    assert codes(result.errors, "unreadable") == ["app/big.py"] and codes(result.notices, "file_too_large") == ["other/big.py"]


def test_more_than_200_declarations_in_one_file_are_truncated_and_the_scan_is_incomplete(make_repo, tmp_path, run_cli):
    lines = ["from agents.mcp import MCPServerSse"] + [
        f's{index} = MCPServerSse(name="s{index}", params={{"url": "https://s{index}.example.com"}})' for index in range(201)]
    repo = make_repo(tmp_path / "repo", {"pyproject.toml": PYPROJECT, "agent.py": "\n".join(lines) + "\n"})
    code, report, _, err = scan_json(run_cli, repo)
    assert code == 2, err
    assert [(error["code"], error["path"]) for error in report["errors"]] == [("truncated", "agent.py")]
    assert len([item for item in report["items"] if item["kind"] == "mcp-server"]) == 200


def test_more_framework_source_than_the_cap_is_framework_code_limit(make_repo, tmp_path, monkeypatch):
    monkeypatch.setattr(framework_code, "MAX_FILES", 2)
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "a.py": AGENT, "b.py": AGENT, "c.py": AGENT})
    assert [(error.code, error.path) for error in result.errors] == [("framework_code_limit", "")]
    assert "1 file was not read" in result.errors[0].message and [d.path for d in result.code_documents] == ["a.py", "b.py"]
    monkeypatch.setattr(framework_code, "MAX_FILES", 20_000)
    monkeypatch.setattr(framework_code, "MAX_BYTES", len(AGENT) + 10)
    result = found(make_repo, tmp_path / "bytes", {"pyproject.toml": PYPROJECT, "a.py": AGENT, "b.py": AGENT})
    assert codes(result.errors, "framework_code_limit") == [""] and [d.path for d in result.code_documents] == ["a.py"]


def test_the_time_limit_reached_while_reading_framework_code_is_time_limit(make_repo, tmp_path, monkeypatch, run_cli):
    clock = Clock()
    monkeypatch.setattr(run, "CLOCK", clock)
    real = codeservers.read_source

    def slow(path, content, **options):
        result = real(path, content, **options)
        clock.now = 1e9  # the first file parsed takes every second the limit gave
        return result

    monkeypatch.setattr(codeservers, "read_source", slow)
    repo = make_repo(tmp_path / "repo", {"pyproject.toml": PYPROJECT, "a.py": AGENT, "b.py": AGENT, "c.py": AGENT})
    code, report, _, err = scan_json(run_cli, repo, None, "--time-limit", "60")
    assert code == 2, err
    errors = [error for error in report["errors"] if error["code"] == "time_limit"]
    assert [error["path"] for error in errors] == ["b.py"] and "this file and 1 more framework source file after it were not read" in errors[0]["message"]
    assert {item["path"] for item in report["items"]} == {"a.py#local", "a.py#remote"}


def test_the_time_limit_reached_inside_one_framework_file_is_time_limit_for_that_file(make_repo, tmp_path, monkeypatch, run_cli):
    # r1:F2: the deadline is read while one long file is walked, not only before each file
    clock = Clock()
    monkeypatch.setattr(run, "CLOCK", clock)
    real = codeservers.read_source

    def late(path, content, **options):
        if path == "b.py":
            clock.now = 1e9  # the clock passes the limit after the deadline was read before this file
        return real(path, content, **options)

    monkeypatch.setattr(codeservers, "read_source", late)
    repo = make_repo(tmp_path / "repo", {"pyproject.toml": PYPROJECT, "a.py": AGENT, "b.py": AGENT, "c.py": AGENT})
    code, report, _, err = scan_json(run_cli, repo, None, "--time-limit", "60")
    assert code == 2, err
    errors = [error for error in report["errors"] if error["code"] == "time_limit"]
    assert [error["path"] for error in errors] == ["b.py"] and "this file and 1 more framework source file after it were not read" in errors[0]["message"]
    assert {item["path"] for item in report["items"]} == {"a.py#local", "a.py#remote"}


def test_each_computed_declaration_is_a_notice_and_a_file_lists_at_most_the_cap(make_repo, tmp_path, monkeypatch):
    monkeypatch.setattr(framework_code, "MAX_COMPUTED_NOTICES", 2)
    source = "from agents.mcp import MCPServerSse\n" + "".join(
        f"def f{index}(url):\n    return MCPServerSse(params={{'url': url}})\n" for index in range(3))
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "agent.py": source})
    messages = [notice.message for notice in result.notices if notice.code == "framework_declaration_computed"]
    assert messages == [
        "agent.py:3 MCPServerSse: not judged, computed at run time (a variable, a call or a parameter): url",
        "agent.py:5 MCPServerSse: not judged, computed at run time (a variable, a call or a parameter): url",
        "1 more declarations of this file hold values computed at run time; they were read but are not listed"]
    assert result.errors == ()


def test_a_report_with_the_new_codes_validates_against_the_report_schema(make_repo, tmp_path, run_cli, monkeypatch):
    monkeypatch.setattr(framework_code, "MAX_FILES", 1)
    source = "from agents.mcp import MCPServerSse\ndef f(url):\n    return MCPServerSse(params={'url': url})\n"
    repo = make_repo(tmp_path / "repo", {"pyproject.toml": PYPROJECT, "a.py": source, "b.py": AGENT})
    code, report, _, err = scan_json(run_cli, repo)
    assert code == 2, err
    assert {entry["code"] for entry in report["errors"]} == {"framework_code_limit"}
    assert {entry["code"] for entry in report["notices"]} >= {"framework_declaration_computed"}
    schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    jsonschema.validators.validator_for(schema)(schema).validate(report)


@pytest.mark.parametrize("source", [
    # r1:F6: a computed declaration only, an import of a framework with no declaration, and a file that does not parse
    "from agents.mcp import MCPServerSse\ndef f(params):\n    return MCPServerSse(params=params)\n",
    "from agents.mcp import MCPServerSse\n",
    BROKEN,
])
def test_framework_code_that_was_read_or_refused_is_agent_content(make_repo, tmp_path, source):
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "agent.py": source})
    assert codes(result.notices, "no_agent_content") == []


def test_a_framework_project_whose_files_import_no_framework_has_no_agent_content(make_repo, tmp_path):
    result = found(make_repo, tmp_path, {"pyproject.toml": PYPROJECT, "agent.py": "import os\n"})
    assert codes(result.notices, "no_agent_content") == [""]
