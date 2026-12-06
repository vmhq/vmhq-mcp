/**
 * OAuth 2.1 discovery metadata, 401 protected-resource challenge, and dynamic
 * client registration.
 *
 *   RFC 7591 – Dynamic Client Registration
 *   RFC 8414 – Authorization Server Metadata
 *   RFC 9728 – OAuth 2.0 Protected Resource Metadata
 */
import { randomBytes } from "node:crypto";
import { readBodyTextCapped, RequestBodyTooLargeError } from "../httpGuards.js";
import { log } from "../logger.js";
import {
  expandRedirectUris,
  isAllowedRedirectTarget,
  isRegistrableRedirectUri,
  redirectTargetLabel,
} from "./redirectUri.js";
import { baseUrl, OAUTH_CORS_HEADERS, oauthError, type OAuthConfig } from "./shared.js";
import { clients, reserveClientSlot, saveState, type RegisteredClient } from "./state.js";

// ─── Discovery metadata ───────────────────────────────────────────────────────

/**
 * 401 response with RFC 9728 WWW-Authenticate header.
 *
 * `resourcePath` is the MCP endpoint being protected, so a server exposing more
 * than one (e.g. /mcp and /mcp/read) points each at its own metadata document
 * instead of at a single one describing a resource the client never asked for.
 */
export function unauthorized(config: OAuthConfig, req: Request, resourcePath = "/mcp"): Response {
  const root = baseUrl(config, req);
  const metadataUrl = `${root}/.well-known/oauth-protected-resource${resourcePath === "/mcp" ? "" : resourcePath}`;
  return Response.json(
    { error: "unauthorized" },
    {
      status: 401,
      headers: {
        "WWW-Authenticate": `Bearer realm="${root}", resource_metadata="${metadataUrl}"`,
        ...OAUTH_CORS_HEADERS,
      },
    },
  );
}

/** RFC 9728 – /.well-known/oauth-protected-resource[/path] */
export function protectedResourceMetadata(config: OAuthConfig, req: Request, resourcePath = "/mcp"): Response {
  const root = baseUrl(config, req);
  return Response.json(
    {
      resource: `${root}${resourcePath}`,
      authorization_servers: [root],
      bearer_methods_supported: ["header"],
      scopes_supported: ["mcp"],
    },
    { headers: OAUTH_CORS_HEADERS },
  );
}

/** RFC 8414 – /.well-known/oauth-authorization-server */
export function authorizationServerMetadata(config: OAuthConfig, req: Request): Response {
  const root = baseUrl(config, req);
  return Response.json(
    {
      issuer: root,
      authorization_endpoint: `${root}/oauth/authorize`,
      token_endpoint: `${root}/oauth/token`,
      registration_endpoint: `${root}/oauth/register`,
      revocation_endpoint: `${root}/oauth/revoke`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["mcp"],
      ...(config.iconUrl ? { logo_uri: config.iconUrl } : {}),
    },
    { headers: OAUTH_CORS_HEADERS },
  );
}

// ─── RFC 7591 – dynamic client registration ───────────────────────────────────

export async function registerClient(req: Request): Promise<Response> {
  let body: Record<string, unknown> = {};
  try {
    const text = await readBodyTextCapped(req);
    if (text) body = JSON.parse(text) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) return oauthError("invalid_request", 413);
    /* malformed/empty body → treat as empty */
  }

  const requested = Array.isArray(body.redirect_uris)
    ? (body.redirect_uris as unknown[]).filter((u): u is string => typeof u === "string" && isRegistrableRedirectUri(u))
    : [];

  // Registration is public, so an unrestricted destination is an open invitation
  // to phish an authorization code. Reject here rather than at authorize time,
  // so a client that cannot work finds out immediately.
  const rejected = requested.filter((uri) => !isAllowedRedirectTarget(uri));
  if (rejected.length > 0) {
    log("error", "oauth_register_redirect_host_not_allowed", {
      hosts: rejected.map((uri) => redirectTargetLabel(uri)),
    });
    return oauthError("invalid_redirect_uris");
  }

  const redirectUris = expandRedirectUris(requested);

  if (redirectUris.length === 0) {
    return oauthError("invalid_redirect_uris");
  }

  // Registration is public; the table it fills must not be.
  if (!reserveClientSlot()) {
    log("error", "oauth_register_client_table_full", { clients: clients.size });
    return oauthError("temporarily_unavailable", 503);
  }

  const clientId = `vmhq_${randomBytes(18).toString("base64url")}`;
  const clientIdIssuedAt = Math.floor(Date.now() / 1000);
  const client: RegisteredClient = {
    clientId,
    clientIdIssuedAt,
    redirectUris,
    clientName: typeof body.client_name === "string" ? body.client_name.slice(0, 256) : undefined,
  };
  clients.set(clientId, client);
  saveState();

  log("info", "oauth_client_registered", { clientId, redirectUriCount: redirectUris.length });

  return Response.json(
    {
      client_id: clientId,
      client_id_issued_at: clientIdIssuedAt,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      scope: "mcp",
      ...(client.clientName ? { client_name: client.clientName } : {}),
    },
    { status: 201, headers: OAUTH_CORS_HEADERS },
  );
}
