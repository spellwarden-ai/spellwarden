"""MCP servers declared in agent framework code (engine 1.31.0, spec 6, roadmap P6-13): LangChain/LangGraph
(`langchain-mcp-adapters` `MultiServerMCPClient`, `langchain.mcp.MCPAdapter`, `@langchain/mcp-adapters` `MultiServerMCPClient` and
`MCPAdapter`) and the OpenAI Agents SDK (`agents.mcp` `MCPServerStdio`, `MCPServerSse`, `MCPServerStreamableHttp`,
`agents.HostedMCPTool`; `@openai/agents` `MCPServerStdio`, `MCPServerStreamableHttp`, `MCPServerSSE`, `hostedMcpTool`). The
command and the hosted scan of a forge archive call the same pure functions: `project_frameworks` (does a manifest make its
directory a framework project), `is_candidate` (is a file of such a project read), `may_import_framework` (the import pre-filter)
and, with the readers, `read_source` (the declarations of one file, as a synthetic MCP configuration document). The caller does
the reading, the caps and the messages. Importing this package never loads tree-sitter."""
from __future__ import annotations

from spellwarden_scan.codeservers import _entries
from spellwarden_scan.codeservers._entries import MAX_ENTRIES, ComputedDeclaration, SourceRead
from spellwarden_scan.codeservers.js_source import read_js
from spellwarden_scan.codeservers.notebook import read_notebook
from spellwarden_scan.codeservers.projects import (
    CLASS_NAMES, JS_MANIFESTS, JS_SUFFIXES, NOT_TOLD, PYTHON_MANIFESTS, framework_module_named, is_candidate, is_manifest,
    SourceEncoding, may_import_framework, project_frameworks, python_text,
)
from spellwarden_scan.codeservers.python_source import read_python
from spellwarden_scan.deadline import Deadline

FRAMEWORKS = ("langchain-mcp-adapters", "langchain", "openai-agents", "@langchain/mcp-adapters", "@openai/agents")


def read_source(path: str, content: bytes, *, deadline: Deadline | None = None) -> SourceRead:
    """The MCP servers one candidate source file declares (spec 6.2 to 6.4): Python (`.py`) with `ast`, a notebook (`.ipynb`)
    through its code cells, JavaScript and TypeScript with tree-sitter. Never raises for any content; a `path` whose suffix is
    none of these is the caller's error, a `ValueError`. `deadline` is the scan's time limit, read before the parse and while
    the tree is walked (a parse itself is not stopped half way): when it passes, the file is the error `time_limit`."""
    lower = path.lower()
    if not lower.endswith((".py", ".ipynb", *JS_SUFFIXES)):
        raise ValueError(f"{path!r} is not a Python, notebook, JavaScript or TypeScript source file")
    try:
        if lower.endswith(".py"):
            try:
                text = python_text(content)  # as Python decodes it: by its coding line (PEP 263, review F3)
            except SourceEncoding as refused:
                return _entries.refused(refused.code, None, refused.detail)
            return read_python(path, content, text, deadline=deadline)
        if lower.endswith(".ipynb"):
            return read_notebook(path, content, deadline)
        return read_js(path, content, deadline)
    except Exception as exc:  # noqa: BLE001 - any fault of a reader is the file unread, never a crashed scan (review F6)
        return _entries.refused("reader", None, f"{type(exc).__name__}: {exc}")


__all__ = ["CLASS_NAMES", "FRAMEWORKS", "JS_MANIFESTS", "MAX_ENTRIES", "NOT_TOLD", "PYTHON_MANIFESTS", "ComputedDeclaration",
           "SourceRead", "framework_module_named", "is_candidate", "is_manifest", "may_import_framework", "project_frameworks",
           "read_source"]
