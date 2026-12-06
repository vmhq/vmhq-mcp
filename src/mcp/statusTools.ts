/**
 * Cross-service MCP tools: `vmhq_status`, `vmhq_find_operation`, and `vmhq_sessions`.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { API_CATALOGS } from "../apiCatalog.js";
import type { ToolTier } from "../mcpEndpoints.js";
import { callService, isServiceCallResponse } from "../serviceClient.js";
import { SERVICE_METHODS, type ServiceDefinition, type ServiceMethod } from "../services.js";
import { isSshFailure, runSshCommand, type ProxmoxSshConfig } from "../sshClient.js";
import { isReadOnlyEndpoint } from "./readPolicy.js";
import { errorResult, textResult, type RequestContext, type SessionStore } from "./shared.js";

export function registerStatusTools(
  server: McpServer,
  services: ServiceDefinition[],
  iconUrl: string,
  tier: ToolTier,
  ctx: RequestContext,
  proxmoxSsh?: ProxmoxSshConfig,
): void {
  server.tool(
    "vmhq_status",
    "Return VMHQ MCP status and enabled services. This tool is always available even when no service APIs are configured.",
    {
      ping: z.boolean().optional().describe(
        proxmoxSsh
          ? "If true, attempt a lightweight GET to each enabled service (and an SSH login when Proxmox SSH is configured) to verify it is reachable. Uses a 3 s timeout regardless of the service timeout setting."
          : "If true, attempt a lightweight GET to each enabled service to verify it is reachable. Uses a 3 s timeout regardless of the service timeout setting.",
      ),
    },
    { title: "VMHQ Status" },
    async ({ ping }: { ping?: boolean }) => {
      const PING_TIMEOUT_MS = 3_000;
      const enabled = services.map((service) => service.id);

      let pingResults: Record<string, unknown> | undefined;

      if (ping) {
        const entries = await Promise.all(
          services.map(async (service) => {
            if (!service.pingPath) {
              return [service.id, { status: "skipped", reason: "no_ping_path" }] as const;
            }
            const start = performance.now();
            const result = await callService(
              service,
              { method: "GET", path: service.pingPath },
              // Ping paths are not all catalogued, so only the read credential applies here.
              { timeoutMs: PING_TIMEOUT_MS, operationId: "ping", readOnly: tier === "read", ...ctx },
            );
            const durationMs = Math.round(performance.now() - start);
            if (!isServiceCallResponse(result)) {
              return [
                service.id,
                { status: result.error.type === "upstream_timeout" ? "timeout" : "error", durationMs },
              ] as const;
            }
            return [
              service.id,
              { status: result.response.ok ? "ok" : "error", httpStatus: result.response.status, durationMs },
            ] as const;
          }),
        );
        const results: Record<string, unknown> = Object.fromEntries(entries);

        if (proxmoxSsh) {
          const start = performance.now();
          const sshResult = await runSshCommand(proxmoxSsh, "true", {
            timeoutMs: PING_TIMEOUT_MS,
            target: "node",
            ...ctx,
          });
          const durationMs = Math.round(performance.now() - start);
          results.proxmox_ssh = isSshFailure(sshResult)
            ? { status: sshResult.error.type === "ssh_timeout" ? "timeout" : "error", reason: sshResult.error.type, durationMs }
            : { status: sshResult.ok ? "ok" : "error", durationMs };
        }

        pingResults = results;
      }

      return textResult({
        status: "ok",
        tier,
        ...(tier === "read"
          ? {
              tierNote: proxmoxSsh
                ? "Read tier: only GET operations that the catalog does not mark destructive are available, and the Proxmox shell tools are not registered. Use the admin endpoint for anything that writes."
                : "Read tier: only GET operations that the catalog does not mark destructive are available. Use the admin endpoint for anything that writes.",
            }
          : {}),
        enabledServices: enabled,
        ...(proxmoxSsh
          ? {
              proxmoxSsh: {
                host: proxmoxSsh.host,
                user: proxmoxSsh.user,
                tools:
                  tier === "admin"
                    ? ["proxmox_lxc_list", "proxmox_lxc_exec", "proxmox_node_exec", "proxmox_job_status"]
                    : ["proxmox_lxc_list", "proxmox_job_status"],
                ...(proxmoxSsh.allowedVmids ? { allowedVmids: proxmoxSsh.allowedVmids } : {}),
              },
            }
          : {}),
        ...(pingResults ? { ping: pingResults } : {}),
        iconUrl,
      });
    },
  );

  server.tool(
    "vmhq_find_operation",
    "Search for API operations across all enabled VMHQ services by keyword. Searches operationId, HTTP method, path, and summary in a single call. Use this instead of calling each service's *_api_reference separately when you don't know which service owns an operation.",
    {
      query: z.string().min(1).describe("Case-insensitive keyword to search across operationId, method, path, and summary."),
      method: z.enum(SERVICE_METHODS).optional().describe("Optional HTTP method filter (GET, POST, PUT, PATCH, DELETE)."),
    },
    { title: "VMHQ Find Operation" },
    async ({ query, method }: { query: string; method?: ServiceMethod }) => {
      const normalizedQuery = query.toLowerCase();

      const results = services.flatMap((service) => {
        const catalog = API_CATALOGS[service.id];
        if (!catalog) return [];

        return catalog.endpoints
          .filter((endpoint) => {
            if (tier === "read" && !isReadOnlyEndpoint(endpoint)) return false;
            if (method && endpoint.method !== method) return false;
            const haystack = `${endpoint.operationId} ${endpoint.method} ${endpoint.path} ${endpoint.summary}`.toLowerCase();
            return haystack.includes(normalizedQuery);
          })
          .map((endpoint) => ({
            service: service.id,
            serviceTitle: catalog.title,
            operationTool: `${service.id}_operation`,
            operationId: endpoint.operationId,
            method: endpoint.method,
            path: endpoint.path,
            summary: endpoint.summary,
            group: endpoint.group,
            ...(endpoint.destructive ? { destructive: true } : {}),
          }));
      });

      return textResult({ query, total: results.length, results });
    },
  );
}

/**
 * Lets whoever holds the admin tier see and cut the credentials this server has
 * issued. Without it, `POST /oauth/revoke` can only kill a token you already
 * hold — so a token you suspect was leaked, and therefore do not have, is
 * exactly the one you cannot revoke.
 */
export function registerSessionTools(server: McpServer, sessions: SessionStore, ctx: RequestContext): void {
  server.tool(
    "vmhq_sessions",
    "List or revoke the OAuth sessions this MCP server has issued. Use action 'list' to see who currently holds a token, and 'revoke' to cut access for a person, a client, or everyone. Revoking removes the access token and its refresh token together, so the session cannot renew itself.",
    {
      action: z.enum(["list", "revoke"]).describe("'list' shows active sessions; 'revoke' cuts them."),
      actor: z.string().optional().describe("For revoke: the person to cut off, by email or OIDC subject, as shown by list."),
      clientId: z.string().optional().describe("For revoke: cut every session belonging to this registered client."),
      all: z.boolean().optional().describe("For revoke: cut every session on the server. Requires no other filter."),
    },
    { title: "VMHQ Sessions", destructiveHint: true },
    async ({ action, actor, clientId, all }: { action: "list" | "revoke"; actor?: string; clientId?: string; all?: boolean }) => {
      if (action === "list") {
        const active = sessions.list();
        return textResult({ total: active.length, sessions: active });
      }

      if (!actor && !clientId && !all) {
        return errorResult({
          error: {
            type: "invalid_request",
            service: "vmhq",
            message: "Revoking needs a filter: pass actor, clientId, or all: true.",
            retryable: false,
          },
        });
      }

      const revoked = sessions.revoke({ actor, clientId, all });
      return textResult({
        revoked,
        filter: all ? { all: true } : { ...(actor ? { actor } : {}), ...(clientId ? { clientId } : {}) },
        by: ctx.actor,
      });
    },
  );
}
