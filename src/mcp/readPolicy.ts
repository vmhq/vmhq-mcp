/**
 * Read-tier endpoint and URL allowlist policy.
 *
 * Precompiles the read-only catalog route patterns per (service.id, baseUrl) so
 * every read-tier request and redirect hop checks against cached regexes rather
 * than rebuilding URLs and regexes across the entire catalog each time.
 */
import { API_CATALOGS, type ApiEndpoint } from "../apiCatalog.js";
import { buildUrl } from "../serviceClient.js";
import type { ServiceDefinition } from "../services.js";

/**
 * What the read tier may call. "Read" is judged by the HTTP method and by the
 * catalog's own `destructive` flag, not by the tool name: the tier exists so
 * that text pulled in from the outside cannot reach anything that changes
 * state, and a POST to the Proxmox API or to AdGuard changes plenty.
 */
export function isReadOnlyEndpoint(endpoint: Pick<ApiEndpoint, "method" | "destructive">): boolean {
  return endpoint.method === "GET" && !endpoint.destructive;
}

type CompiledReadPolicy = {
  origin: string;
  patterns: RegExp[];
};

const MAX_CACHED_POLICIES = 128;
const readPolicyCache = new Map<string, CompiledReadPolicy>();

function compileReadPolicy(service: ServiceDefinition): CompiledReadPolicy {
  const key = `${service.id}\0${service.baseUrl}`;
  const cached = readPolicyCache.get(key);
  if (cached) return cached;

  const origin = new URL(service.baseUrl).origin;
  const patterns: RegExp[] = [];
  for (const endpoint of API_CATALOGS[service.id].endpoints) {
    if (!isReadOnlyEndpoint(endpoint)) continue;
    const template = buildUrl(service, { method: "GET", path: endpoint.path }).pathname;
    const decoded = decodeURIComponent(template);
    const pattern = decoded
      .split(/\{[^}]+\}/)
      .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("[^/]+");
    patterns.push(new RegExp(`^${pattern}$`));
  }

  const compiled: CompiledReadPolicy = { origin, patterns };
  if (readPolicyCache.size >= MAX_CACHED_POLICIES) readPolicyCache.clear();
  readPolicyCache.set(key, compiled);
  return compiled;
}

export function isReadOnlyUrl(service: ServiceDefinition, url: URL): boolean {
  const policy = compileReadPolicy(service);
  if (url.origin !== policy.origin) return false;
  // Decode once and reject ambiguous separators / nested escapes before matching.
  let path: string;
  try { path = decodeURIComponent(url.pathname); } catch { return false; }
  if (path.includes("%") || path.includes("\\") || path.includes("//")) return false;
  if (!policy.patterns.some((pattern) => pattern.test(path))) return false;
  if (service.id === "miniflux" && path.endsWith("/fetch-content")) {
    return url.searchParams.getAll("update_content").every((value) => value === "false");
  }
  return true;
}
