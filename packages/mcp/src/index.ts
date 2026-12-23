import { fileURLToPath } from "node:url";

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

// Wardix MCP server (Phase 1.6): tools scan / verify / verdict / remediate.
// Scaffold: a status tool that proves the stdio wiring end to end; the real
// tools land with packages/core (docs/07 task 1.6).

const SERVER_INFO = { name: "wardix-mcp", version: "0.1.0" } as const;

export function buildServer(): Server {
  const server = new Server(SERVER_INFO, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: "wardix_status",
        description:
          "Report wardix engine status. The scan / verify / verdict / remediate tools land in Phase 1.",
        inputSchema: { type: "object", properties: {} },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    if (request.params.name !== "wardix_status") {
      return {
        content: [{ type: "text", text: `Unknown tool: ${request.params.name}` }],
        isError: true,
      };
    }
    return {
      content: [
        {
          type: "text",
          text: "wardix scaffold — engine (packages/core) lands in Phase 1; see docs/07.",
        },
      ],
    };
  });

  return server;
}

async function run(): Promise<void> {
  const server = buildServer();
  await server.connect(new StdioServerTransport());
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  run().catch((error: unknown) => {
    console.error("wardix-mcp failed to start:", error);
    process.exit(1);
  });
}
