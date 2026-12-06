/**
 * MCP server assembly and public entry point.
 *
 * Tool registration is split by domain under ./mcp/:
 *   ./mcp/shared.ts          – shared types, Zod schemas, response helpers
 *   ./mcp/readPolicy.ts      – read-tier endpoint & cached URL allowlist
 *   ./mcp/statusTools.ts     – vmhq_status, vmhq_find_operation, vmhq_sessions
 *   ./mcp/serviceTools.ts    – per-service *_api_reference, *_operation, *_request
 *   ./mcp/proxmoxSshTools.ts – Proxmox SSH LXC/node/job tools
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolTier } from "./mcpEndpoints.js";
import { registerProxmoxSshTools } from "./mcp/proxmoxSshTools.js";
import { registerServiceTools } from "./mcp/serviceTools.js";
import type { RequestContext, SessionStore } from "./mcp/shared.js";
import { registerSessionTools, registerStatusTools } from "./mcp/statusTools.js";
import type { ServiceDefinition } from "./services.js";
import type { ProxmoxSshConfig } from "./ssh/types.js";

/**
 * Which tools a session gets. "admin" is everything; "read" leaves out the
 * Proxmox exec tools and refuses every service call that is not a plain GET
 * (see isReadOnlyEndpoint), so a session that ingests untrusted text cannot
 * reach a root shell or a state-changing API. Chosen per endpoint in index.ts,
 * not per request.
 */
export type { ToolTier };
export type { RequestContext, SessionStore } from "./mcp/shared.js";
export { isReadOnlyEndpoint, isReadOnlyUrl } from "./mcp/readPolicy.js";
export { operationBody } from "./mcp/serviceTools.js";

const ICON_MIME_BY_EXTENSION: Record<string, string> = {
  svg: "image/svg+xml",
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  webp: "image/webp",
};

function iconMetadata(iconUrl: string): { src: string; mimeType?: string; sizes?: string[] } {
  const extension = new URL(iconUrl, "http://localhost").pathname.split(".").pop()?.toLowerCase() ?? "";
  const mimeType = ICON_MIME_BY_EXTENSION[extension];
  return {
    src: iconUrl,
    ...(mimeType ? { mimeType } : {}),
    ...(mimeType === "image/svg+xml" ? { sizes: ["any"] } : {}),
  };
}

export type CreateMcpServerOptions = {
  services: ServiceDefinition[];
  iconUrl: string;
  upstreamTimeoutMs?: number;
  requestId?: string;
  /** email ?? sub of the caller, or "static-token" / "legacy". */
  actor?: string;
  proxmoxSsh?: ProxmoxSshConfig;
  /** Defaults to "admin" so an omitted tier can never silently widen access. */
  tier?: ToolTier;
  /** Enables the admin-tier vmhq_sessions tool. Omitted means no such tool. */
  sessions?: SessionStore;
};

export function createMcpServer(options: CreateMcpServerOptions): McpServer {
  const {
    services,
    iconUrl,
    upstreamTimeoutMs = 30_000,
    requestId,
    actor,
    proxmoxSsh,
    tier = "admin",
    sessions,
  } = options;

  const ctx: RequestContext = { requestId, actor };
  const server = new McpServer({
    name: "vmhq-mcp",
    version: "0.1.0",
    icons: [iconMetadata(iconUrl)],
  });

  registerStatusTools(server, services, iconUrl, tier, ctx, proxmoxSsh);

  // Cutting other people's access is an administrative act, not a read.
  if (tier === "admin" && sessions) {
    registerSessionTools(server, sessions, ctx);
  }

  if (proxmoxSsh) {
    registerProxmoxSshTools(server, proxmoxSsh, tier, ctx);
  }

  for (const service of services) {
    registerServiceTools(server, service, upstreamTimeoutMs, ctx, tier);
  }

  return server;
}
