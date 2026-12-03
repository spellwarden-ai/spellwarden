"""MCP servers declared in agent framework code (engine 1.31.0, spec 6, roadmap P6-13): LangChain/LangGraph
(`langchain-mcp-adapters` `MultiServerMCPClient`, `langchain.mcp.MCPAdapter`, `@langchain/mcp-adapters` `MultiServerMCPClient` and
`MCPAdapter`) and the OpenAI Agents SDK (`agents.mcp` `MCPServerStdio`, `MCPServerSse`, `MCPServerStreamableHttp`,
`agents.HostedMCPTool`; `@openai/agents` `MCPServerStdio`, `MCPServerStreamableHttp`, `MCPServerSSE`, `hostedMcpTool`). The
command and the hosted scan of a forge archive call the same pure functions: `project_frameworks` (does a manifest make its
directory a framework project), `is_candidate` (is a file of such a project read), `may_import_framework` (the import pre-filter)
and, with the readers, `read_source` (the declarations of one file, as a synthetic MCP configuration document). The caller does
the reading, the caps and the messages. Importing this package never loads tree-sitter."""
from __future__ import annotations

from spellwarden_scan.codeservers._entries import MAX_ENTRIES, ComputedDeclaration, SourceRead
from spellwarden_scan.codeservers.projects import (
    JS_MANIFESTS, PYTHON_MANIFESTS, framework_module_named, is_candidate, is_manifest, may_import_framework, project_frameworks,
)

FRAMEWORKS = ("langchain-mcp-adapters", "langchain", "openai-agents", "@langchain/mcp-adapters", "@openai/agents")

__all__ = ["FRAMEWORKS", "JS_MANIFESTS", "MAX_ENTRIES", "PYTHON_MANIFESTS", "ComputedDeclaration", "SourceRead",
           "framework_module_named", "is_candidate", "is_manifest", "may_import_framework", "project_frameworks"]
