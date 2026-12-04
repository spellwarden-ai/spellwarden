// A fixture agent (fictitious servers, reserved hosts): the flat map of @langchain/mcp-adapters 1.x.
import { MultiServerMCPClient } from "@langchain/mcp-adapters";

export const client = new MultiServerMCPClient({
  weather: { transport: "http", url: "http://api.example.com/mcp" },
  math: { transport: "stdio", command: "npx", args: ["-y", "sw-fixture-math-server"] },
});
