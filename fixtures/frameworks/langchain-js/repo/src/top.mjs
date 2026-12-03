// A fixture agent: a dynamic import with top-level await and the legacy `mcpServers` key.
const { MCPAdapter } = await import("@langchain/mcp-adapters");

export const legacy = new MCPAdapter({
  mcpServers: {
    tickets: { url: "http://tickets.example.com/mcp" },
    notes: { command: "npx", args: ["-y", "sw-fixture-notes-server"] },
  },
});
