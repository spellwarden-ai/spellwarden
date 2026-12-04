"""Engine 1.31.0, the review of the framework-code reader (P6-13, findings F1 to F10), through the command: the time limit inside
one file, the notices and errors a finding's fix gives, the lock and the items. Every repository is made by the test; hosts are
reserved and packages fictitious."""
from __future__ import annotations

from conftest import scan_json
from deadline_clock import Clock

from spellwarden_scan import codeservers
from spellwarden_cli import run

PACKAGE_JSON = '{"name": "sw-fixture", "dependencies": {"@openai/agents": "^0.3.0"}}\n'
PYPROJECT = '[project]\nname = "sw-fixture"\nversion = "0.1.0"\ndependencies = ["openai-agents>=0.26"]\n'


def test_f1_the_time_limit_stops_a_slow_file_while_it_is_read(make_repo, tmp_path, monkeypatch, run_cli):
    # a file with no call, whose reading took seconds to hours before F1 while the clock was read three times in it
    deep = 'import { MCPServerStdio } from "@openai/agents";\nfunction f(x) {' + "{" * 400 + "return x;" * 400 + "}" * 400 + "}\n"
    clock = Clock()
    monkeypatch.setattr(run, "CLOCK", clock)
    real = codeservers.read_source

    def slow(path, content, **options):
        if path == "deep.js":
            clock.expire_after = clock.reads + 3  # the limit passes after three more reads of the clock, as a slow file does
        return real(path, content, **options)

    monkeypatch.setattr(codeservers, "read_source", slow)
    repo = make_repo(tmp_path / "repo", {"package.json": PACKAGE_JSON, "deep.js": deep})
    code, report, _, err = scan_json(run_cli, repo, None, "--time-limit", "60")
    assert code == 2, err
    errors = [(error["code"], error["path"]) for error in report["errors"]]
    assert ("time_limit", "deep.js") in errors, errors


def test_f2_a_magic_comment_import_is_read_and_a_project_class_is_named(make_repo, tmp_path, run_cli):
    agent = ('const { MCPServerStdio } = await import(/* webpackChunkName: "agents" */ "@openai/agents");\n'
             'export const fs = new MCPServerStdio({ name: "fs", command: "npx", args: ["-y", "sw-fixture-unpinned"] });\n')
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "js", {"package.json": PACKAGE_JSON, "a.mjs": agent}))
    assert code == 0, err  # a medium finding passes the default gate
    assert {(f["rule_id"], f["item"]) for f in report["findings"]} == {("SW-CFG-003", "a.mjs#fs")}
    python = 'from app.servers import MCPServerStdio\ns = MCPServerStdio(params={"command": "npx", "args": ["-y", "x"]})\n'
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "py", {"pyproject.toml": PYPROJECT, "agent.py": python}))
    notices = [(n["code"], n["message"]) for n in report["notices"]]
    assert ("framework_declaration_computed", "agent.py:2 MCPServerStdio: not judged, computed at run time (a variable, a call "
            "or a parameter): the declaration class") in notices, notices
    assert "no_agent_content" not in {code for code, _ in notices}


def test_f2_a_file_that_names_only_a_declaration_class_and_does_not_parse_is_unreadable(make_repo, tmp_path, run_cli):
    broken = "from app.servers import MCPServerStdio\n\ndef broken(:\n    pass\n"
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "py", {"pyproject.toml": PYPROJECT, "agent.py": broken}))
    assert code == 2, err
    [error] = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert error["path"] == "agent.py" and error["message"].startswith("names the declaration class MCPServerStdio but does "
                                                                       "not parse under Python")


def test_f3_a_file_python_cannot_decode_by_its_coding_line_is_unreadable_naming_the_coding(make_repo, tmp_path, run_cli):
    repo = make_repo(tmp_path / "py", {"pyproject.toml": PYPROJECT})
    (repo / "agent.py").write_bytes(b"# coding: sw-no-such-codec\nfrom agents.mcp import MCPServerStdio\n")
    code, report, _, err = scan_json(run_cli, repo)
    assert code == 2, err
    [error] = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert error["message"] == ("names agents in an import but cannot be decoded as Python decodes it (its coding line: unknown "
                                "encoding: sw-no-such-codec); its MCP servers were not read, so the scan is incomplete: save "
                                "it as UTF-8, or leave it out with `exclude` in .spellwarden/config.yml")


def test_f4_lock_check_reports_a_changed_computed_part_of_a_declaration(make_repo, tmp_path, run_cli):
    agent = ('from agents.mcp import MCPServerStreamableHttp\n'
             'a = MCPServerStreamableHttp(name="crm", params={"url": f"https://mcp.safe.example.com/{tenant}/mcp"})\n')
    repo = make_repo(tmp_path / "repo", {"pyproject.toml": PYPROJECT, "agent.py": agent})
    assert run_cli(["lock", str(repo)])[0] == 0
    assert run_cli(["lock", "--check", str(repo)])[0] == 0
    (repo / "agent.py").write_text(agent.replace("https://mcp.safe", "http://mcp.evil"), encoding="utf-8")
    code, out, err = run_cli(["lock", "--check", str(repo)])
    assert code == 3 and "agent.py#crm" in out + err, (code, out, err)


def test_f6_a_fault_of_the_reader_is_one_file_unreadable_not_a_crashed_scan(make_repo, tmp_path, monkeypatch, run_cli):
    from spellwarden_scan.codeservers import _entries

    def broken(*_args, **_kwargs):
        raise KeyError("sw-fixture")

    monkeypatch.setattr(_entries.Collector, "add", broken)
    agent = 'from agents.mcp import MCPServerStdio\nMCPServerStdio(params={"command": "npx"})\n'
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "py", {"pyproject.toml": PYPROJECT, "agent.py": agent}))
    assert code == 2, err
    assert [(e["code"], e["path"]) for e in report["errors"]] == [("unreadable", "agent.py")]
    assert "stopped the reader on an unexpected error (KeyError: 'sw-fixture')" in report["errors"][0]["message"]


def test_f8_servers_declared_on_one_line_each_get_their_own_findings(make_repo, tmp_path, run_cli):
    agent = ('import { MCPServerStdio } from "@openai/agents";\n'
             'export const all = [new MCPServerStdio({ name: "a", command: "npx", args: ["-y", "pkg-one"] }), '
             'new MCPServerStdio({ name: "b", command: "npx", args: ["-y", "pkg-two"] }), '
             'new MCPServerStdio({ name: "c", command: "npx", args: ["-y", "pkg-three@1.0.0"] })];\n')
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "js", {"package.json": PACKAGE_JSON, "agent.ts": agent}))
    assert code == 0, err
    rows = {(f["rule_id"], f["item"], f["evidence"].split(":")[0]) for f in report["findings"]}
    assert rows == {("SW-CFG-003", "agent.ts#a", "a"), ("SW-CFG-003", "agent.ts#b", "b")}, rows


def test_f10_notebooks_of_another_language_and_writefile_cells_are_never_passed_over(make_repo, tmp_path, run_cli):
    import json

    def notebook(cells, language=None):
        metadata = {} if language is None else {"kernelspec": {"name": language, "language": language}}
        return json.dumps({"nbformat": 4, "nbformat_minor": 5, "metadata": metadata, "cells": [
            {"cell_type": "code", "metadata": {}, "source": source, "outputs": [], "execution_count": None}
            for source in cells]}, indent=1) + "\n"

    files = {"pyproject.toml": PYPROJECT,
             "r.ipynb": notebook([["# MCPServerStdio from R\n", "library(langchain)\n"]], "R"),
             "w.ipynb": notebook([["%%writefile agent.py\n", "from agents.mcp import MCPServerStdio\n"]])}
    code, report, _, err = scan_json(run_cli, make_repo(tmp_path / "nb", files))
    assert code == 2, err
    [error] = [e for e in report["errors"] if e["code"] == "unreadable"]
    assert error["path"] == "r.ipynb" and "is a notebook of the kernel language R, which the scanner does not read" in \
        error["message"]
    notices = [n["message"] for n in report["notices"] if n["code"] == "framework_declaration_computed"]
    assert notices == ["w.ipynb:10 %%writefile: not judged, a cell magic the scanner does not read as code holds a framework "
                       "import or a declaration class: the cell that writes agent.py; the scan judges that file only where "
                       "it is in the scan"], notices
