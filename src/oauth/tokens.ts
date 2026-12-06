/**
 * OAuth 2.1 token lifecycle endpoints and bearer verification:
 *   POST /oauth/token  – authorization_code + refresh_token rotation (RFC 6749 / OAuth 2.1)
 *   POST /oauth/revoke – family revocation (RFC 7009)
 *   verifyAccessToken / isOAuthAccessToken – resource-bound bearer verification (RFC 8707)
 */
import { randomBytes } from "node:crypto";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import { RequestBodyTooLargeError } from "../httpGuards.js";
import { log } from "../logger.js";
import { redirectUriMatches } from "./redirectUri.js";
import {
  isAllowedSubject,
  OAUTH_CORS_HEADERS,
  oauthError,
  parseFormOrJson,
  resourceMatches,
} from "./shared.js";
import {
  accessTokens,
  actorFor,
  clients,
  codes,
  consumedRefreshTokens,
  refreshTokens,
  REFRESH_TOKEN_TTL_S,
  revokeFamily,
  saveState,
  SESSION_MAX_S,
  sha256,
  TOKEN_TTL_S,
  type Identity,
} from "./state.js";

// ─── POST /oauth/token ────────────────────────────────────────────────────────

/**
 * Mints an access token, plus the refresh token that will replace it, and
 * returns the RFC 6749 token response. `familyId` ties the pair together so a
 * later rotation — or a revocation — can reach every credential descended from
 * one authorization.
 */
function issueTokens(params: {
  clientId: string;
  scopes: string[];
  resource?: string;
  identity?: Identity;
  familyId: string;
  /** Hard end of the session; neither token outlives it. */
  familyExpiresAt: number;
}): Response {
  const { clientId, scopes, resource, identity, familyId, familyExpiresAt } = params;
  const accessToken = `vmhq_mcp_${randomBytes(32).toString("base64url")}`;
  const refreshToken = `vmhq_rt_${randomBytes(32).toString("base64url")}`;
  const now = Date.now();
  const accessExpiresAt = Math.min(now + TOKEN_TTL_S * 1000, familyExpiresAt);
  const refreshExpiresAt = Math.min(now + REFRESH_TOKEN_TTL_S * 1000, familyExpiresAt);

  accessTokens.set(sha256(accessToken), {
    clientId,
    scopes,
    resource,
    identity,
    familyId,
    familyExpiresAt,
    expiresAt: accessExpiresAt,
  });
  refreshTokens.set(sha256(refreshToken), {
    clientId,
    scopes,
    resource,
    identity,
    familyId,
    familyExpiresAt,
    expiresAt: refreshExpiresAt,
  });
  saveState();

  return Response.json(
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: Math.max(1, Math.floor((accessExpiresAt - now) / 1000)),
      refresh_token: refreshToken,
      scope: scopes.join(" "),
    },
    {
      headers: {
        ...OAUTH_CORS_HEADERS,
        // RFC 6749 §5.1: a response carrying credentials must not be cached.
        "Cache-Control": "no-store",
        Pragma: "no-cache",
      },
    },
  );
}

export async function exchangeToken(req: Request): Promise<Response> {
  let params: Record<string, string>;
  try {
    params = await parseFormOrJson(req);
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) return oauthError("invalid_request", 413);
    throw err;
  }
  const { grant_type: grantType = "" } = params;

  if (grantType === "refresh_token") {
    return exchangeRefreshToken(params);
  }
  if (grantType !== "authorization_code") {
    return oauthError("unsupported_grant_type");
  }

  const {
    code = "",
    redirect_uri: redirectUri = "",
    client_id: clientId = "",
    code_verifier: codeVerifier = "",
    resource = "",
  } = params;

  const ac = codes.get(code);
  // Single-use: delete immediately (even on failure)
  if (codes.delete(code)) saveState();

  if (!ac) {
    return oauthError("invalid_grant");
  }
  if (ac.expiresAt < Date.now()) {
    return oauthError("invalid_grant");
  }
  if (ac.clientId !== clientId) {
    return oauthError("invalid_grant");
  }
  // A client pruned between authorizing and redeeming no longer exists as far
  // as this server is concerned, so its code should not still buy a token.
  if (!clients.has(clientId)) {
    log("error", "oauth_token_client_unknown", { clientId });
    return oauthError("invalid_grant");
  }
  // RFC 8252 §7.3: match redirect URI port-agnostic for loopback
  if (!redirectUriMatches(redirectUri, ac.redirectUri)) {
    return oauthError("invalid_grant");
  }
  // PKCE S256 verification
  if (sha256(codeVerifier) !== ac.codeChallenge) {
    return oauthError("invalid_grant");
  }
  // RFC 8707: if resource was bound at authorize time it must match token request
  if (ac.resource && resource && !resourceMatches(resource, ac.resource)) {
    return oauthError("invalid_target");
  }

  log("info", "oauth_access_token_issued", {
    clientId,
    actor: actorFor(ac.identity),
    expiresIn: TOKEN_TTL_S,
  });

  return issueTokens({
    clientId,
    scopes: ac.scopes,
    resource: ac.resource,
    identity: ac.identity,
    familyId: randomBytes(12).toString("hex"),
    familyExpiresAt: Date.now() + SESSION_MAX_S * 1000,
  });
}

/**
 * Refresh grant with rotation (OAuth 2.1 §4.3.1 for public clients).
 *
 * The presented token is consumed and replaced. A token presented after it was
 * already rotated away cannot be a mistake by a well-behaved client — either
 * the client's copy or the server's was stolen — so the entire family is
 * revoked rather than the request merely refused.
 */
function exchangeRefreshToken(params: Record<string, string>): Response {
  const { refresh_token: presented = "", client_id: clientId = "" } = params;
  if (!presented) return oauthError("invalid_request");
  // OAuth 2.1 §4.3.1: a public client identifies itself on every token
  // request. Without it the check below would be skipped rather than failed.
  if (!clientId) return oauthError("invalid_request");

  const hash = sha256(presented);
  const stored = refreshTokens.get(hash);

  if (!stored) {
    const consumed = consumedRefreshTokens.get(hash);
    if (consumed) {
      // A token that was already rotated away is being presented again. A
      // correct client never does this, so treat it as a leak and take down
      // everything descended from that authorization, not just this request.
      const revoked = revokeFamily(consumed.familyId);
      saveState();
      log("error", "oauth_refresh_reuse_detected", {
        clientId,
        familyId: consumed.familyId,
        revokedCredentials: revoked,
      });
    }
    return oauthError("invalid_grant");
  }

  refreshTokens.delete(hash);
  consumedRefreshTokens.set(hash, { familyId: stored.familyId, expiresAt: stored.expiresAt });

  if (stored.expiresAt < Date.now()) {
    saveState();
    return oauthError("invalid_grant");
  }
  if (stored.clientId !== clientId) {
    saveState();
    return oauthError("invalid_grant");
  }
  // The session's hard end is inherited, never extended, by a refresh.
  const familyExpiresAt = stored.familyExpiresAt ?? Date.now() + SESSION_MAX_S * 1000;
  if (familyExpiresAt <= Date.now()) {
    saveState();
    log("info", "oauth_session_max_lifetime_reached", { clientId, familyId: stored.familyId });
    return oauthError("invalid_grant");
  }
  // The allowlist is re-read here so that removing someone from
  // MCP_ALLOWED_SUBJECTS ends their session at the next refresh rather than
  // leaving it renewable until someone notices.
  if (!stored.identity || !isAllowedSubject(stored.identity)) {
    saveState();
    log("error", "oauth_refresh_subject_not_allowed", { clientId, actor: actorFor(stored.identity) });
    return oauthError("invalid_grant");
  }

  log("info", "oauth_access_token_refreshed", {
    clientId: stored.clientId,
    actor: actorFor(stored.identity),
    familyId: stored.familyId,
  });

  return issueTokens({
    clientId: stored.clientId,
    scopes: stored.scopes,
    resource: stored.resource,
    identity: stored.identity,
    familyId: stored.familyId,
    familyExpiresAt,
  });
}

// ─── POST /oauth/revoke ───────────────────────────────────────────────────────

export async function revokeToken(req: Request): Promise<Response> {
  let params: Record<string, string>;
  try {
    params = await parseFormOrJson(req);
  } catch (err) {
    if (err instanceof RequestBodyTooLargeError) return oauthError("invalid_request", 413);
    throw err;
  }
  const token = params.token ?? "";
  if (!token) return oauthError("invalid_request");

  // RFC 7009: the caller may present either token type, and the endpoint always
  // answers 200. Revoking either one takes down the whole family, so a user who
  // revokes "the token" they have does not leave its sibling alive.
  const hash = sha256(token);
  const familyId = accessTokens.get(hash)?.familyId ?? refreshTokens.get(hash)?.familyId;

  let revoked = 0;
  if (familyId) {
    revoked = revokeFamily(familyId);
  } else {
    if (accessTokens.delete(hash)) revoked++;
    if (refreshTokens.delete(hash)) revoked++;
  }

  if (revoked > 0) {
    saveState();
    log("info", "oauth_token_revoked", { revokedCredentials: revoked, ...(familyId ? { familyId } : {}) });
  }

  return Response.json({}, { headers: OAUTH_CORS_HEADERS });
}

// ─── Token verification ───────────────────────────────────────────────────────

/**
 * Verifies an OAuth access token and returns structured AuthInfo.
 * Returns undefined if the token is invalid or expired.
 *
 * `expectedResources` are the resource identifiers this server answers for. A
 * token carrying a `resource` must name one of them: without the check, a token
 * this server issued for a different audience would still open /mcp.
 *
 * Tokens with no `resource` were issued before every token was bound to an
 * endpoint. They are judged as if bound to `unboundResource` (the read
 * endpoint, from index.ts), so they keep working there and no longer open the
 * admin tier. Without an `unboundResource` they are refused whenever an
 * audience is expected at all.
 *
 * A token with no identity is refused: everything reachable through it is
 * logged by actor, and "legacy" is not an actor. Such tokens predate identity
 * recording by long enough that any still on disk are stale, not in use.
 * The subject allowlist is re-checked on every call for the same reason it is
 * re-checked on refresh: a person removed from it should lose access now, not
 * when their token happens to expire.
 */
export function verifyAccessToken(
  token: string,
  expectedResources?: string[],
  unboundResource?: string,
): AuthInfo | undefined {
  if (!token) return undefined;
  const hash = sha256(token);
  const stored = accessTokens.get(hash);
  if (!stored) return undefined;
  if (stored.expiresAt <= Date.now()) {
    // Drop it from memory, but don't block this request on a synchronous disk write:
    // the timestamp check above already rejects it on every future lookup regardless
    // of map presence, and the periodic prune persists the cleanup eventually.
    accessTokens.delete(hash);
    return undefined;
  }
  if (!stored.identity) {
    log("error", "oauth_token_without_identity_rejected", { clientId: stored.clientId });
    accessTokens.delete(hash);
    return undefined;
  }
  if (!isAllowedSubject(stored.identity)) {
    log("error", "oauth_token_subject_not_allowed", { clientId: stored.clientId, actor: actorFor(stored.identity) });
    return undefined;
  }
  // Legacy persisted state may hold an invalid resource; never throw here.
  let resourceUrl: URL | undefined;
  if (stored.resource) {
    try {
      resourceUrl = new URL(stored.resource);
    } catch {
      resourceUrl = undefined;
    }
  }

  const audience = stored.resource ?? unboundResource;
  if (expectedResources && expectedResources.length > 0) {
    if (!audience || !expectedResources.some((expected) => resourceMatches(audience, expected))) {
      log("error", "oauth_token_resource_mismatch", {
        clientId: stored.clientId,
        actor: actorFor(stored.identity),
        tokenResource: stored.resource ?? "unbound",
      });
      return undefined;
    }
  }
  return {
    token,
    clientId: stored.clientId,
    scopes: stored.scopes,
    expiresAt: Math.floor(stored.expiresAt / 1000),
    ...(resourceUrl ? { resource: resourceUrl } : {}),
    extra: {
      actor: actorFor(stored.identity),
      identity: stored.identity,
      ...(stored.familyId ? { familyId: stored.familyId } : {}),
    },
  };
}

/** Returns true if the token is a valid, non-expired OAuth access token. */
export function isOAuthAccessToken(token: string): boolean {
  return verifyAccessToken(token) !== undefined;
}
