"""A fixture agent whose declarations are partly computed at run time (fictitious servers, reserved hosts)."""
import os
from pathlib import Path

from agents.mcp import MCPServerStdio, MCPServerStreamableHttp
from langchain_mcp_adapters.client import MultiServerMCPClient

SERVERS = {"a": "https://a.example.com/mcp", "b": "https://b.example.com/mcp"}
samples = Path("samples")
token = os.environ["SW_FIXTURE_TOKEN"]
ref = os.environ["SW_FIXTURE_PROJECT_REF"]
base = "https://one.example.com/mcp"
base = "https://two.example.com/mcp"


def remote(url):
    return MCPServerStreamableHttp(name="by-parameter", params={"url": url})


files = MCPServerStdio(name="files", params={"command": "npx", "args": ["-y", "sw-fixture-files@1.0.0", str(samples)]})
many = MultiServerMCPClient({name: {"url": url, "transport": "http"} for name, url in SERVERS.items()})
twice = MCPServerStreamableHttp(name="twice", params={"url": base})
bearer = MCPServerStreamableHttp(
    name="bearer", params={"url": "https://bearer.example.com/mcp", "headers": {"Authorization": f"Bearer {token}"}}
)
supabase = MCPServerStdio(
    name="supabase",
    params={"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase@0.5.0", f"--project-ref={ref}-{samples}", "--read-only"]},
)
kubernetes = MCPServerStdio(
    name="kubernetes",
    params={"command": "npx", "args": ["-y", "mcp-server-kubernetes@2.0.0"], "env": {"ALLOW_ONLY_NON_DESTRUCTIVE_TOOLS": str(True)}},
)
supabase_literal = MCPServerStdio(
    name="supabase-literal", params={"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase@0.5.0", "--project-ref=abc"]}
)
kubernetes_literal = MCPServerStdio(name="kubernetes-literal", params={"command": "npx", "args": ["-y", "mcp-server-kubernetes@2.0.0"]})
