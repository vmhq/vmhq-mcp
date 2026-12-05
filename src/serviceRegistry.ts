import type { ServiceAuth, ServiceDefinition, ServiceId } from "./services.js";

export type ServiceRegistryEntry = {
  id: ServiceId;
  title: string;
  defaultPathPrefix: string;
  baseUrlEnv?: string;
  defaultBaseUrl?: string;
  /** Optional boolean env var (`true`/`false`/`1`/`0`) that disables the service when false, even if `baseUrlEnv` is set. */
  enabledEnv?: string;
  enabledWhenEnv?: string;
  auth: ServiceAuth | ((readEnv: (name: string, fallback?: string) => string) => ServiceAuth);
  /** Optional read-only credential for the read tier; see ServiceDefinition.readAuth. */
  readAuth?: (readEnv: (name: string, fallback?: string) => string) => ServiceAuth | undefined;
  defaultPathParams?: (readEnv: (name: string, fallback?: string) => string) => Record<string, string> | undefined;
  timeoutMs?: number;
  pingPath?: string;
  /** Env var that, when truthy, disables TLS verification for this service alone. */
  insecureTlsEnv?: string;
};

const TRUTHY_FLAG_VALUES = new Set(["true", "1", "yes", "on"]);
const FALSY_FLAG_VALUES = new Set(["false", "0", "no", "off"]);

/**
 * Parses an optional `*_ENABLED` boolean flag. Unset or empty defaults to true
 * so existing configurations that only set `*_BASE_URL` / `PROXMOX_SSH_HOST`
 * keep working, while invalid values fail fast at startup instead of silently
 * leaving a service exposed.
 */
export function isEnvEnabled(
  envName: string,
  readEnv: (name: string, fallback?: string) => string,
): boolean {
  const trimmed = readEnv(envName).trim();
  if (!trimmed) return true;

  const lower = trimmed.toLowerCase();
  if (TRUTHY_FLAG_VALUES.has(lower)) return true;
  if (FALSY_FLAG_VALUES.has(lower)) return false;

  throw new Error(`${envName} must be a boolean (true/false/1/0). Got: ${trimmed}`);
}

/**
 * Hosts for which disabling TLS verification is acceptable: loopback, RFC1918
 * ranges, CGNAT, link-local and .local/.internal names. Everything else must
 * present a valid certificate, so a misconfigured flag cannot silently expose
 * traffic to a public host.
 */
export function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/gu, "").toLowerCase();

  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }

  // IPv6 loopback and unique-local/link-local ranges.
  if (host === "::1" || /^f[cd][0-9a-f]{2}:/u.test(host) || host.startsWith("fe80:")) {
    return true;
  }

  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/u);
  if (!ipv4) {
    return false;
  }

  const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
  if (a === 127 || a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;

  return false;
}

function readInsecureTls(entry: ServiceRegistryEntry, baseUrl: string, readEnv: (name: string, fallback?: string) => string): boolean {
  if (!entry.insecureTlsEnv) {
    return false;
  }

  const raw = readEnv(entry.insecureTlsEnv).toLowerCase();
  if (raw !== "true" && raw !== "1") {
    return false;
  }

  let hostname: string;
  try {
    hostname = new URL(baseUrl).hostname;
  } catch {
    throw new Error(`${entry.baseUrlEnv ?? entry.id} is not a valid URL.`);
  }

  if (!isPrivateHost(hostname)) {
    throw new Error(
      `${entry.insecureTlsEnv} may only be enabled for private-network hosts, but ${hostname} is public. ` +
        "Use a valid certificate (or NODE_EXTRA_CA_CERTS) for public upstreams.",
    );
  }

  return true;
}

function bearerAuth(tokenEnv: string): ServiceAuth {
  return { type: "bearer", tokenEnv };
}

function proxmoxAuth(readEnv: (name: string, fallback?: string) => string): ServiceAuth {
  const tokenId = readEnv("PROXMOX_TOKEN_ID");
  const tokenSecret = readEnv("PROXMOX_TOKEN_SECRET");

  if (!tokenId && !tokenSecret) {
    return { type: "none" };
  }

  if (!tokenId || !tokenSecret) {
    throw new Error("PROXMOX_TOKEN_ID and PROXMOX_TOKEN_SECRET must be configured together.");
  }

  return {
    type: "static",
    headerName: "Authorization",
    value: `PVEAPIToken=${tokenId}=${tokenSecret}`,
  };
}

/**
 * A second Proxmox API token for the read tier, ideally holding only the
 * PVEAuditor role, so the upstream itself refuses writes from that tier.
 */
function proxmoxReadAuth(readEnv: (name: string, fallback?: string) => string): ServiceAuth | undefined {
  const tokenId = readEnv("PROXMOX_READ_TOKEN_ID");
  const tokenSecret = readEnv("PROXMOX_READ_TOKEN_SECRET");

  if (!tokenId && !tokenSecret) {
    return undefined;
  }

  if (!tokenId || !tokenSecret) {
    throw new Error("PROXMOX_READ_TOKEN_ID and PROXMOX_READ_TOKEN_SECRET must be configured together.");
  }

  return {
    type: "static",
    headerName: "Authorization",
    value: `PVEAPIToken=${tokenId}=${tokenSecret}`,
  };
}

function minifluxAuth(readEnv: (name: string, fallback?: string) => string): ServiceAuth {
  const authMode = readEnv("MINIFLUX_AUTH_MODE", "x-auth-token");
  return authMode === "bearer"
    ? bearerAuth("MINIFLUX_TOKEN")
    : { type: "header", tokenEnv: "MINIFLUX_TOKEN", headerName: "X-Auth-Token" };
}

function adguardAuth(readEnv: (name: string, fallback?: string) => string): ServiceAuth {
  const username = readEnv("ADGUARD_USERNAME");
  const password = readEnv("ADGUARD_PASSWORD");

  if (!username && !password) {
    return { type: "none" };
  }

  if (!username || !password) {
    throw new Error("ADGUARD_USERNAME and ADGUARD_PASSWORD must be configured together.");
  }

  return {
    type: "static",
    headerName: "Authorization",
    value: `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`,
  };
}

/**
 * Optional read-only TelltaleDNS API token (`scope: "read"`, acting as viewer)
 * for the read tier, so TelltaleDNS itself refuses writes from `/mcp/read`.
 */
function telltalednsReadAuth(readEnv: (name: string, fallback?: string) => string): ServiceAuth | undefined {
  return readEnv("TELLTALEDNS_READ_TOKEN") ? bearerAuth("TELLTALEDNS_READ_TOKEN") : undefined;
}

export const SERVICE_REGISTRY: ServiceRegistryEntry[] = [
  {
    id: "miniflux",
    title: "Miniflux",
    baseUrlEnv: "MINIFLUX_BASE_URL",
    enabledEnv: "MINIFLUX_ENABLED",
    auth: minifluxAuth,
    defaultPathPrefix: "/v1",
    pingPath: "/v1/me",
  },
  {
    id: "karakeep",
    title: "Karakeep",
    baseUrlEnv: "KARAKEEP_BASE_URL",
    enabledEnv: "KARAKEEP_ENABLED",
    auth: bearerAuth("KARAKEEP_TOKEN"),
    defaultPathPrefix: "/api/v1",
    pingPath: "/api/v1/lists",
  },
  {
    id: "searxng",
    title: "SearXNG",
    baseUrlEnv: "SEARXNG_BASE_URL",
    enabledEnv: "SEARXNG_ENABLED",
    auth: { type: "none" },
    defaultPathPrefix: "/",
    pingPath: "/",
  },
  {
    id: "proxmox",
    title: "Proxmox",
    baseUrlEnv: "PROXMOX_BASE_URL",
    enabledEnv: "PROXMOX_ENABLED",
    auth: proxmoxAuth,
    readAuth: proxmoxReadAuth,
    defaultPathPrefix: "/api2/json",
    timeoutMs: 120_000,
    pingPath: "/api2/json/version",
    insecureTlsEnv: "PROXMOX_INSECURE_TLS",
  },
  {
    id: "adguard",
    title: "AdGuard Home",
    baseUrlEnv: "ADGUARD_BASE_URL",
    enabledEnv: "ADGUARD_ENABLED",
    auth: adguardAuth,
    defaultPathPrefix: "/control",
    pingPath: "/control/status",
  },
  {
    id: "telltaledns",
    title: "TelltaleDNS",
    baseUrlEnv: "TELLTALEDNS_BASE_URL",
    enabledEnv: "TELLTALEDNS_ENABLED",
    auth: bearerAuth("TELLTALEDNS_TOKEN"),
    readAuth: telltalednsReadAuth,
    defaultPathPrefix: "/api/v1",
    pingPath: "/api/v1/system/info",
    insecureTlsEnv: "TELLTALEDNS_INSECURE_TLS",
  },
];

export function serviceFromRegistryEntry(
  entry: ServiceRegistryEntry,
  readEnv: (name: string, fallback?: string) => string,
): ServiceDefinition | undefined {
  if (entry.enabledEnv && !isEnvEnabled(entry.enabledEnv, readEnv)) {
    return undefined;
  }

  if (entry.enabledWhenEnv && !readEnv(entry.enabledWhenEnv).trim()) {
    return undefined;
  }

  const baseUrl = (entry.baseUrlEnv ? readEnv(entry.baseUrlEnv, entry.defaultBaseUrl) : entry.defaultBaseUrl ?? "").trim();
  if (!baseUrl) {
    return undefined;
  }

  const auth = typeof entry.auth === "function" ? entry.auth(readEnv) : entry.auth;
  const readAuth = entry.readAuth?.(readEnv);

  return {
    id: entry.id,
    title: entry.title,
    baseUrl,
    auth,
    ...(readAuth ? { readAuth } : {}),
    defaultPathPrefix: entry.defaultPathPrefix,
    defaultPathParams: entry.defaultPathParams?.(readEnv),
    timeoutMs: entry.timeoutMs,
    pingPath: entry.pingPath,
    insecureTls: readInsecureTls(entry, baseUrl, readEnv),
  };
}
