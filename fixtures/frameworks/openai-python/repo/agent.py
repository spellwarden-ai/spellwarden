"""A fixture agent (fictitious servers, reserved hosts, no real credential): the OpenAI Agents SDK in Python."""
import os

import agents.mcp as m
from agents import HostedMCPTool
from agents.mcp import MCPServerStdio as Stdio
from agents.mcp import MCPServerStreamableHttp

remote = MCPServerStreamableHttp(name="remote", params={"url": "http://api.example.com/mcp"})
local = Stdio({"command": "npx", "args": ["-y", "sw-fixture-server"]}, name="local")
pinned = m.MCPServerStdio(params={"command": "npx", "args": ["-y", "sw-fixture-pinned@2.0.1"]})

docs = HostedMCPTool(
    tool_config={
        "type": "mcp",
        "server_label": "docs",
        "server_url": "https://docs.example.com/mcp",
        "authorization": "sw-fixture-not-a-real-token",
    }
)
calendar = HostedMCPTool(
    tool_config={
        "type": "mcp",
        "server_label": "calendar",
        "server_url": "https://calendar.example.com/mcp",
        "authorization": os.environ["SW_FIXTURE_CALENDAR_TOKEN"],
    }
)
