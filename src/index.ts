import { loadConfig } from "./config.js";
import { MAX_REQUEST_BODY_BYTES } from "./httpGuards.js";
import { log } from "./logger.js";
import { ADMIN_MCP_PATH, READ_MCP_PATH } from "./mcpEndpoints.js";
import { createFetchHandler } from "./server.js";

const config = loadConfig();
const iconSvg = await Bun.file(new URL("./assets/icon.svg", import.meta.url)).text();
const handleRequest = createFetchHandler(config, { iconSvg });

const httpServer = Bun.serve({
  port: config.port,
  // The Content-Length gate inside handleRequest only sees bodies that declare
  // a length. This makes Bun refuse a chunked body past the same cap before it
  // is buffered.
  maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
  fetch(req, server) {
    return handleRequest(req, { socketIp: server.requestIP(req)?.address });
  },
});

log("info", "server_started", { url: `http://0.0.0.0:${config.port}${ADMIN_MCP_PATH}` });
if (config.publicUrl) {
  log("info", "server_public_url", {
    url: `${config.publicUrl}${ADMIN_MCP_PATH}`,
    readUrl: `${config.publicUrl}${READ_MCP_PATH}`,
  });
}

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    httpServer.stop();
    process.exit(0);
  });
}
