"""A fixture agent: langchain.mcp.MCPAdapter with a module-level configuration passed by name."""
from langchain.mcp import MCPAdapter

CONFIG = {
    "mcpServers": {
        "docs": {"url": "http://docs.example.com/mcp"},
        "files": {"command": "uvx", "args": ["sw-fixture-files-server"]},
    }
}

adapter = MCPAdapter(CONFIG)
