// A fixture agent: MCPAdapter with `servers` (2.x) and `satisfies`.
import { MCPAdapter } from "@langchain/mcp-adapters";

const servers = {
  docs: { url: "http://docs.example.com/mcp" },
  files: { command: "npx", args: ["-y", "sw-fixture-files-server"] },
} satisfies Record<string, object>;

export const adapter = new MCPAdapter({ servers });
