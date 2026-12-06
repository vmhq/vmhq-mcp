/**
 * Shared types, CORS headers, URL helpers, body parsing, resource matching,
 * and subject-allowlist checks for the OAuth 2.1 HTTP handlers.
 */
import { readCsvEnv } from "../env.js";
import { readBodyTextCapped } from "../httpGuards.js";
import { ADMIN_MCP_PATH, READ_MCP_PATH } from "../mcpEndpoints.js";
import type { PocketIdConfig } from "./pocketid.js";
import type { Identity } from "./state.js";

export type OAuthConfig = {
  publicUrl?: string;
  iconUrl?: string;
  /** PocketID identity provider. When unset, interactive authorization is disabled. */
  pocketId?: PocketIdConfig;
};

// ─── CORS headers (required for browser-based OAuth discovery) ────────────────

export const OAUTH_CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
} as const;

/**
 * Optional allowlist of who may sign in, from MCP_ALLOWED_SUBJECTS (comma
 * separated OIDC `sub` values or emails). Unset means PocketID's own per-client
 * group restriction remains the only gate, which is the pre-existing behaviour.
 *
 * An email only matches when the provider asserted it verified: an account
 * whose owner can edit their own email would otherwise be able to claim a
 * listed address. The subject cannot be edited and is the better key.
 */
function allowedSubjects(): string[] {
  return readCsvEnv("MCP_ALLOWED_SUBJECTS", { lowercase: true });
}

export function isAllowedSubject(identity: Identity, allowed = allowedSubjects()): boolean {
  if (allowed.length === 0) return true;
  const candidates = [identity.subject, identity.emailVerified ? identity.email : undefined]
    .filter(Boolean)
    .map((v) => v!.toLowerCase());
  return candidates.some((value) => allowed.includes(value));
}

export function oauthError(error: string, status = 400): Response {
  return Response.json({ error }, { status, headers: OAUTH_CORS_HEADERS });
}

// ─── URL helpers ──────────────────────────────────────────────────────────────

export function baseUrl(config: OAuthConfig, req: Request): string {
  return config.publicUrl ? config.publicUrl.replace(/\/$/, "") : new URL(req.url).origin;
}

export function mcpUrl(config: OAuthConfig, req: Request): string {
  return `${baseUrl(config, req)}/mcp`;
}

/**
 * The two resources this server issues tokens for (RFC 8707). Every token is
 * bound to one of them, and the tier it opens follows from which.
 */
export function ownResources(config: OAuthConfig, req: Request): { admin: string; read: string } {
  const root = baseUrl(config, req);
  return { admin: `${root}${ADMIN_MCP_PATH}`, read: `${root}${READ_MCP_PATH}` };
}

/** Redirect URI registered with PocketID for this server (the OIDC callback). */
export function callbackUri(config: OAuthConfig, req: Request): string {
  return `${baseUrl(config, req)}/oauth/callback`;
}

/**
 * RFC 8707 §2: a token bound to a resource is only valid at that resource.
 * Compared on origin + path with the fragment and any trailing slash ignored,
 * so `https://host/mcp` and `https://host/mcp/` are the same audience.
 */
export function resourceMatches(tokenResource: string, expected: string): boolean {
  try {
    const a = new URL(tokenResource);
    const b = new URL(expected);
    const path = (url: URL) => url.pathname.replace(/\/+$/u, "");
    return a.origin === b.origin && path(a) === path(b);
  } catch {
    return false;
  }
}

/**
 * Parse an OAuth request body (JSON or application/x-www-form-urlencoded) with
 * the size cap enforced during the read. Throws RequestBodyTooLargeError when
 * the body is oversized; callers translate that to a 413 response.
 */
export async function parseFormOrJson(req: Request): Promise<Record<string, string>> {
  const ct = req.headers.get("content-type") ?? "";
  const text = await readBodyTextCapped(req);
  if (ct.includes("application/json")) {
    let body: Record<string, unknown> = {};
    try { if (text) body = JSON.parse(text) as Record<string, unknown>; } catch { /* malformed → empty */ }
    return Object.fromEntries(Object.entries(body).map(([k, v]) => [k, String(v ?? "")]));
  }
  const form = new URLSearchParams(text);
  return Object.fromEntries([...form.entries()].map(([k, v]) => [k, String(v)]));
}
