/**
 * Per-service HTTP API tools: `*_api_reference`, `*_operation`, and `*_request`.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { API_CATALOGS, catalogFor, endpointFor, type ApiEndpoint } from "../apiCatalog.js";
import type { ToolTier } from "../mcpEndpoints.js";
import { callService, interpolatePath } from "../serviceClient.js";
import type { ServiceDefinition, ServiceRequestInput } from "../services.js";
import { isReadOnlyEndpoint, isReadOnlyUrl } from "./readPolicy.js";
import {
  apiOperationSchema,
  apiReferenceSchema,
  errorResult,
  readTierRefusal,
  serviceRequestSchema,
  textResult,
  type RequestContext,
} from "./shared.js";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function operationBody(endpoint: ApiEndpoint, inputBody: unknown): unknown {
  if (!endpoint.defaultBody) {
    return inputBody;
  }

  if (inputBody === undefined) {
    return { ...endpoint.defaultBody };
  }

  let body = inputBody;

  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      // leave as string
    }
  }

  if (!isPlainObject(body)) {
    return inputBody;
  }

  return { ...endpoint.defaultBody, ...body };
}

function compactCatalog(serviceId: keyof typeof API_CATALOGS, tier: ToolTier, group?: string, search?: string): unknown {
  const catalog = catalogFor(serviceId);
  const tierEndpoints =
    tier === "read" ? catalog.endpoints.filter(isReadOnlyEndpoint) : catalog.endpoints;
  const normalizedGroup = group?.toLowerCase();
  const normalizedSearch = search?.toLowerCase();
  const endpoints = tierEndpoints.filter((endpoint) => {
    const groupMatches = !normalizedGroup || endpoint.group.toLowerCase() === normalizedGroup;
    const searchHaystack = `${endpoint.operationId} ${endpoint.method} ${endpoint.path} ${endpoint.summary}`.toLowerCase();
    const searchMatches = !normalizedSearch || searchHaystack.includes(normalizedSearch);
    return groupMatches && searchMatches;
  });

  return {
    service: catalog.service,
    title: catalog.title,
    docsUrl: catalog.docsUrl,
    checkedAt: catalog.checkedAt,
    auth: catalog.auth,
    pagination: catalog.pagination,
    notes: catalog.notes,
    groups: Array.from(new Set(tierEndpoints.map((endpoint) => endpoint.group))).sort(),
    endpoints,
  };
}

export function registerServiceTools(
  server: McpServer,
  service: ServiceDefinition,
  upstreamTimeoutMs: number,
  ctx: RequestContext,
  tier: ToolTier,
): void {
  const readPolicy = tier === "read" ? { allowUrl: (url: URL) => isReadOnlyUrl(service, url), readOnly: true } : {};
  const readNote = tier === "read" ? " This endpoint runs on the read tier: only GET operations not marked destructive are available." : "";

  server.tool(
    `${service.id}_api_reference`,
    `Return the documented ${service.title} API operations known by this MCP server, including operation IDs, methods, paths, parameters and notes.${readNote}`,
    apiReferenceSchema,
    { title: `${service.title} API Reference` },
    async ({ group, search }: { group?: string; search?: string }) => {
      return textResult(compactCatalog(service.id, tier, group, search));
    },
  );

  server.tool(
    `${service.id}_operation`,
    `Call a documented ${service.title} operation by operationId. Use ${service.id}_api_reference first to discover valid operations and required path parameters.${readNote}`,
    apiOperationSchema,
    { title: `${service.title} Operation`, ...(tier === "read" ? { readOnlyHint: true } : {}) },
    async (input: {
      operationId: string;
      pathParams?: Record<string, string | number>;
      query?: ServiceRequestInput["query"];
      body?: unknown;
      headers?: Record<string, string>;
      fields?: ServiceRequestInput["fields"];
      maxLength?: ServiceRequestInput["maxLength"];
    }) => {
      const endpoint = endpointFor(service.id, input.operationId);

      if (!endpoint) {
        return errorResult({
          error: "unknown_operation",
          operationId: input.operationId,
          hint: `Call ${service.id}_api_reference to list supported operation IDs.`,
        });
      }

      // Checked against the catalog entry, not the caller's claim, so a
      // destructive operation cannot be reached by naming it differently.
      if (tier === "read" && !isReadOnlyEndpoint(endpoint)) {
        return readTierRefusal(`${endpoint.method} ${endpoint.operationId}`);
      }

      const result = await callService(
        service,
        {
          method: endpoint.method,
          path: interpolatePath(endpoint.path, { ...service.defaultPathParams, ...input.pathParams }),
          query: input.query,
          body: operationBody(endpoint, input.body),
          headers: input.headers,
          fields: input.fields,
          maxLength: input.maxLength,
        },
        { timeoutMs: service.timeoutMs ?? upstreamTimeoutMs, operationId: endpoint.operationId, ...ctx, ...readPolicy },
      );

      return textResult({ operation: endpoint, result }, input.maxLength);
    },
  );

  server.tool(
    `${service.id}_request`,
    `Call ${service.title} API endpoints through the configured base URL. Use relative paths only. Common API prefix: ${service.defaultPathPrefix}${tier === "read" ? ` Only catalogued read-only GET routes and safe parameters are accepted, including redirects.${service.id === "miniflux" ? " Miniflux update_content must be absent or false." : ""}` : ""}`,
    serviceRequestSchema,
    { title: `${service.title} Request`, ...(tier === "read" ? { readOnlyHint: true } : {}) },
    async (input: ServiceRequestInput) => {
      // The method is checked here; callService applies the URL policy both
      // before fetching and at every redirect hop.
      if (tier === "read" && input.method !== "GET") {
        return readTierRefusal(`${input.method} ${input.path}`);
      }

      const result = await callService(service, input, { timeoutMs: service.timeoutMs ?? upstreamTimeoutMs, ...ctx, ...readPolicy });
      return textResult(result, input.maxLength);
    },
  );
}
