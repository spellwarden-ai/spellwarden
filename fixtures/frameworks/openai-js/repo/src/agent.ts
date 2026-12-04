// A fixture agent (fictitious servers, reserved hosts): the OpenAI Agents SDK in TypeScript.
import { MCPServerStdio, MCPServerStreamableHttp, hostedMcpTool } from "@openai/agents";
import * as A from "@openai/agents";

export const local = new MCPServerStdio({ name: "local", fullCommand: "npx -y sw-fixture-server" });
export const remote = new MCPServerStreamableHttp({ name: "remote", url: "http://api.example.com/mcp" });
export const docs = hostedMcpTool({ serverLabel: "docs", serverUrl: "http://docs.example.com/mcp" });
export const sse = new A.MCPServerSSE({ name: "events", url: "https://events.example.com/sse" });
