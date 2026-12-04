"""A fixture agent (fictitious servers, reserved hosts): langchain-mcp-adapters' MultiServerMCPClient."""
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient(
    {
        "weather": {"transport": "http", "url": "http://api.example.com/mcp"},
        "search": {"transport": "streamable_http", "url": "https://search.example.com/mcp"},
        "math": {"command": "npx", "args": ["-y", "sw-fixture-math-server"]},
        "pinned": {"transport": "stdio", "command": "npx", "args": ["-y", "sw-fixture-pinned-server@1.2.0"]},
    }
)
