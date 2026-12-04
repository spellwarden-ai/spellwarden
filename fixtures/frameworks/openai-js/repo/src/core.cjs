// A fixture agent: CommonJS `require` of @openai/agents-core.
const { MCPServerStdio: Stdio, MCPServerStreamableHttp } = require("@openai/agents-core");

module.exports = {
  tools: new Stdio({ command: "npx", args: ["-y", "sw-fixture-tools"] }),
  plain: new MCPServerStreamableHttp({ url: "http://plain.example.com/mcp" }),
};
