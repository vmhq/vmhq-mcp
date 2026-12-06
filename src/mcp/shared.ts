/**
 * Shared types, Zod input schemas, and MCP tool response formatters.
 */
import { z } from "zod";
import { SERVICE_METHODS } from "../services.js";

/**
 * Session inventory, injected rather than imported: importing the OAuth module
 * here would drag its load-time state read into anything that builds a server,
 * including tests that have nothing to do with OAuth.
 */
export type SessionStore = {
  list: () => unknown[];
  revoke: (filter: { actor?: string; clientId?: string; all?: boolean }) => number;
};

/**
 * Who is making this request and under which request id. Threaded into every
 * upstream call and shell command so the logs name a person, not just a client
 * id: with a root shell on the hypervisor reachable through these tools, "which
 * token" is not an answer to "who ran this".
 */
export type RequestContext = {
  requestId?: string;
  /** email ?? sub, or "static-token" / "legacy". See actorFor() in oauth/state.ts. */
  actor?: string;
};

const queryValueSchema = z.union([
  z.string(),
  z.number(),
  z.boolean(),
  z.array(z.union([z.string(), z.number(), z.boolean()])),
]);

const commonRequestFields = {
  query: z.record(z.string(), queryValueSchema).optional().describe("Optional query string parameters."),
  body: z.unknown().optional().describe("Optional JSON request body for non-GET methods."),
  headers: z.record(z.string(), z.string()).optional().describe("Optional extra headers. Auth headers are ignored."),
  fields: z.array(z.string()).optional().describe("Optional list of field names to keep from JSON response objects. Useful for large responses to reduce token usage."),
  maxLength: z.number().optional().describe("Optional maximum response length in characters. Responses exceeding this will be truncated."),
};

export const serviceRequestSchema = {
  method: z.enum(SERVICE_METHODS).default("GET"),
  path: z.string().min(1).describe("Relative API path inside the service, for example /api/v1/entries."),
  ...commonRequestFields,
};

export const apiReferenceSchema = {
  group: z.string().optional().describe("Optional endpoint group, for example entries, qemu or bookmarks."),
  search: z.string().optional().describe("Optional case-insensitive text search across operationId, path and summary."),
};

export const apiOperationSchema = {
  operationId: z.string().min(1).describe("Operation ID from the matching *_api_reference tool."),
  pathParams: z.record(z.string(), z.union([z.string(), z.number()])).optional().describe("Values for path placeholders such as {node}, {vmid}, {entryID}."),
  ...commonRequestFields,
};

function responseText(payload: unknown, maxLength?: number): string {
  const threshold = maxLength ?? 8000;
  const pretty = JSON.stringify(payload, null, 2);

  if (pretty.length <= threshold) {
    return pretty;
  }

  const compact = JSON.stringify(payload);
  if (maxLength && compact.length > maxLength) {
    return compact.slice(0, maxLength) + `\n... [truncated: ${compact.length - maxLength} more characters]`;
  }

  return compact;
}

export function textResult(payload: unknown, maxLength?: number) {
  return { content: [{ type: "text" as const, text: responseText(payload, maxLength) }] };
}

export function errorResult(payload: unknown, maxLength?: number) {
  return { content: [{ type: "text" as const, text: responseText(payload, maxLength) }], isError: true };
}

export function readTierRefusal(what: string) {
  return errorResult({
    error: {
      type: "not_available_on_read_tier",
      service: "vmhq",
      message: `${what} is not available on the read tier. Use the admin endpoint (/mcp) for anything that writes.`,
      retryable: false,
    },
  });
}
