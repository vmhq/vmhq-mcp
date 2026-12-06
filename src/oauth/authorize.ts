/**
 * Interactive OAuth 2.1 authorization flow:
 *   GET  /oauth/authorize – validates client/PKCE/resource, renders consent page
 *   POST /oauth/authorize – verifies same-origin + browser cookie, redirects to PocketID
 *   GET  /oauth/callback  – exchanges PocketID code, verifies identity, issues MCP code
 */
import { randomBytes } from "node:crypto";
import { log } from "../logger.js";
import { isAdminClient } from "./adminClients.js";
import { buildPocketIdAuthUrl, exchangePocketIdCode } from "./pocketid.js";
import {
  isAllowedRedirectTarget,
  isRegistrableRedirectUri,
  redirectTargetLabel,
  redirectUriMatches,
} from "./redirectUri.js";
import {
  baseUrl,
  callbackUri,
  isAllowedSubject,
  ownResources,
  parseFormOrJson,
  resourceMatches,
  type OAuthConfig,
} from "./shared.js";
import {
  actorFor,
  admitPendingAuth,
  clients,
  codes,
  CODE_TTL_MS,
  pendingAuth,
  PENDING_TTL_MS,
  pruneExpiredOAuthState,
  saveState,
  sha256,
  type Identity,
} from "./state.js";
import {
  buildAuthorizationRedirectUrl,
  renderAuthorizeConsent,
  renderAuthorizeError,
  renderAuthorizeSuccess,
} from "./views.js";

function consentCookieName(txn: string): string {
  return `vmhq_consent_${txn}`;
}

function browserMatches(req: Request, txn: string, hash: string | undefined): boolean {
  if (!hash || !/^[A-Za-z0-9_-]{32}$/.test(txn)) return false;
  const cookies = (req.headers.get("cookie") ?? "").split(";").map((v) => v.trim());
  const value = cookies.find((v) => v.startsWith(`${consentCookieName(txn)}=`))?.split("=")[1];
  return !!value && sha256(value) === hash;
}

// ─── GET /oauth/authorize ─────────────────────────────────────────────────────

/**
 * Entry point for the MCP client's authorization request. Validates the client,
 * redirect URI, and PKCE, stores a pending transaction, then shows the consent
 * page before redirecting the browser to PocketID. PocketID returns to
 * GET /oauth/callback once the user signs in.
 */
export async function beginAuthorize(req: Request, config: OAuthConfig): Promise<Response> {
  if (!config.pocketId) {
    log("error", "oauth_pocketid_not_configured", {});
    return renderAuthorizeError(
      "Identity provider is not configured. Set POCKETID_ISSUER, POCKETID_CLIENT_ID and POCKETID_CLIENT_SECRET.",
    );
  }

  const url = new URL(req.url);
  const get = (k: string) => url.searchParams.get(k) ?? "";
  const clientId = get("client_id");
  const redirectUri = get("redirect_uri");
  const codeChallenge = get("code_challenge");
  const codeChallengeMethod = get("code_challenge_method");
  const state = get("state");
  const scope = get("scope") || "mcp";
  const resource = get("resource");

  // RFC 8707 §2.1: the resource parameter must be an absolute URI. Validate it
  // here so no garbage reaches the persisted state or verifyAccessToken.
  if (resource) {
    try {
      new URL(resource);
    } catch {
      return renderAuthorizeError("The resource indicator must be a valid absolute URL.");
    }
  }

  // Every token names the endpoint it opens. A request for some other server's
  // resource is refused rather than minted into a token nothing here accepts,
  // and a request that names none gets the read tier: RFC 8707 makes the
  // parameter optional, and an unbound token used to open /mcp as well.
  const own = ownResources(config, req);
  const boundResource = resource
    ? [own.admin, own.read].find((candidate) => resourceMatches(resource, candidate))
    : own.read;
  if (!boundResource) {
    log("error", "oauth_authorize_foreign_resource", { resource });
    return renderAuthorizeError(
      `This server only issues tokens for its own MCP endpoints: ${own.admin} or ${own.read}.`,
    );
  }

  // 1. Client must exist and redirect URI must be registered (port-agnostic for loopback)
  const client = clients.get(clientId);
  if (!client) {
    log("error", "oauth_authorize_client_not_found", { clientId });
    return renderAuthorizeError(
      "This client is no longer registered. Please remove this MCP server from your client and re-add it to trigger fresh registration.",
    );
  }
  const matchedUri = client.redirectUris.find((r) => redirectUriMatches(redirectUri, r));
  if (!matchedUri || !isRegistrableRedirectUri(redirectUri)) {
    log("error", "oauth_authorize_invalid_redirect_uri", { clientId, redirectUri });
    return renderAuthorizeError("The redirect URI is not registered for this client.");
  }
  // Re-checked here so a client persisted before the allowlist existed, or from
  // a state file restored by hand, cannot bypass it.
  if (!isAllowedRedirectTarget(redirectUri)) {
    log("error", "oauth_authorize_redirect_host_not_allowed", { clientId, host: redirectTargetLabel(redirectUri) });
    return renderAuthorizeError(
      `Authorization codes may not be sent to ${redirectTargetLabel(redirectUri)}. Add it to MCP_ALLOWED_REDIRECT_HOSTS if this client is yours.`,
    );
  }

  // 2. PKCE: must be S256
  if (!codeChallenge || codeChallengeMethod !== "S256") {
    log("error", "oauth_authorize_invalid_pkce", { clientId });
    return renderAuthorizeError("PKCE validation failed. The client must use the S256 code challenge method.");
  }

  // 3. The admin tier is a root shell on the hypervisor. Registration is
  // public, so a client registered minutes ago by someone else can send the
  // one person who can sign in a perfectly ordinary looking consent link.
  // With MCP_ADMIN_CLIENT_IDS set, only the clients listed there can ask.
  if (boundResource === own.admin && !isAdminClient(clientId)) {
    log("error", "oauth_admin_client_not_pinned", { clientId, redirectHost: redirectTargetLabel(redirectUri) });
    return renderAuthorizeError(
      `This client may not use the admin endpoint. If it is your own client, add ${clientId} to MCP_ADMIN_CLIENT_IDS and connect again. If you did not start this connection yourself, stop here.`,
    );
  }

  // 4. Stash the pending request and show the consent page. Pending
  // transactions live in memory only: this handler is public, and it used to
  // rewrite the whole state file on every call.
  pruneExpiredOAuthState();

  const txn = randomBytes(24).toString("base64url");
  const browserSecret = randomBytes(32).toString("base64url");
  const pkceVerifier = randomBytes(32).toString("base64url");
  admitPendingAuth(clientId);
  pendingAuth.set(txn, {
    browserHash: sha256(browserSecret),
    approved: false,
    clientId,
    redirectUri,
    codeChallenge,
    state,
    scopes: scope.split(/\s+/).filter(Boolean),
    resource: boundResource,
    pkceVerifier,
    expiresAt: Date.now() + PENDING_TTL_MS,
  });

  const response = renderAuthorizeConsent(txn, {
    redirectUri,
    clientName: client.clientName,
    providerOrigin: config.pocketId ? new URL(config.pocketId.issuer).origin : undefined,
  });
  response.headers.set(
    "Set-Cookie",
    `${consentCookieName(txn)}=${browserSecret}; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age=600${new URL(callbackUri(config, req)).protocol === "https:" ? "; Secure" : ""}`,
  );
  response.headers.set("Cache-Control", "no-store");
  log("info", "oauth_authorize_consent_shown", { clientId, redirectHost: redirectTargetLabel(redirectUri) });
  return response;
}

// ─── POST /oauth/authorize ────────────────────────────────────────────────────

/** A same-origin POST and a per-transaction browser cookie are both required. */
export async function approveAuthorize(req: Request, config: OAuthConfig): Promise<Response> {
  if (req.method !== "POST" || req.headers.get("origin") !== new URL(baseUrl(config, req)).origin) {
    return renderAuthorizeError("Invalid consent origin.");
  }
  let params: Record<string, string>;
  try { params = await parseFormOrJson(req); } catch { return renderAuthorizeError("Invalid consent request."); }
  const txn = params.transaction ?? "";
  const pending = pendingAuth.get(txn);
  if (!pending || pending.expiresAt <= Date.now() || pending.approved || !browserMatches(req, txn, pending.browserHash) || !config.pocketId) {
    return renderAuthorizeError("Invalid or expired consent transaction.");
  }
  pending.approved = true;
  let authUrl: string;
  try {
    authUrl = await buildPocketIdAuthUrl(config.pocketId, callbackUri(config, req), {
      state: txn,
      codeChallenge: sha256(pending.pkceVerifier),
    });
  } catch (err) {
    pendingAuth.delete(txn);
    log("error", "oauth_pocketid_discovery_failed", {
      error: err instanceof Error ? err.message : String(err),
    });
    return renderAuthorizeError("Could not reach the identity provider. Please try again later.");
  }

  log("info", "oauth_authorize_consent_approved", { clientId: pending.clientId, redirectHost: redirectTargetLabel(pending.redirectUri) });
  return new Response(null, { status: 303, headers: { Location: authUrl, "Cache-Control": "no-store" } });
}

// ─── GET /oauth/callback ──────────────────────────────────────────────────────

/**
 * PocketID redirects here after the user authenticates. Exchanges the PocketID
 * code, then issues our own authorization code bound to the original MCP client
 * request and redirects the browser back to the MCP client's redirect URI.
 */
export async function oauthCallback(req: Request, config: OAuthConfig): Promise<Response> {
  const url = new URL(req.url);
  const code = url.searchParams.get("code") ?? "";
  const txn = url.searchParams.get("state") ?? "";
  const providerError = url.searchParams.get("error");

  if (providerError) {
    log("error", "oauth_pocketid_returned_error", { error: providerError });
    return renderAuthorizeError("The identity provider denied the sign-in request.");
  }

  const pending = pendingAuth.get(txn);
  if (!pending || pending.expiresAt < Date.now()) {
    if (pending) pendingAuth.delete(txn);
    log("error", "oauth_callback_unknown_transaction", {});
    return renderAuthorizeError("Your sign-in session expired or is invalid. Please try connecting again.");
  }
  if (!pending.approved || !browserMatches(req, txn, pending.browserHash)) {
    return renderAuthorizeError("Consent is missing, expired or belongs to a different browser.");
  }
  // Single-use: consume the pending transaction immediately
  pendingAuth.delete(txn);

  if (!code) {
    return renderAuthorizeError("Missing authorization code from the identity provider.");
  }
  if (!config.pocketId) {
    return renderAuthorizeError("Identity provider is not configured.");
  }

  const result = await exchangePocketIdCode(
    config.pocketId,
    callbackUri(config, req),
    code,
    pending.pkceVerifier,
  );
  if (!result.ok) {
    log("error", "oauth_pocketid_exchange_failed", { error: result.error });
    if (result.error === "pocketid_id_token_missing") {
      return renderAuthorizeError(
        "The identity provider did not return an id_token, so the sign-in cannot be attributed to anyone. Make sure POCKETID_SCOPES includes openid.",
      );
    }
    return renderAuthorizeError("Sign-in with the identity provider failed. Please try again.");
  }

  const identity: Identity = {
    subject: result.identity.subject,
    ...(result.identity.email ? { email: result.identity.email } : {}),
    ...(result.identity.emailVerified ? { emailVerified: true } : {}),
  };

  // Checked before any credential is minted, so a rejected person never holds
  // even a short-lived authorization code.
  if (!isAllowedSubject(identity)) {
    log("error", "oauth_subject_not_allowed", { actor: actorFor(identity) });
    return renderAuthorizeError("This account is not allowed to access this server.");
  }

  // Issue our own authorization code bound to the original MCP client request
  const mcpCode = randomBytes(24).toString("base64url");
  codes.set(mcpCode, {
    clientId: pending.clientId,
    redirectUri: pending.redirectUri,
    codeChallenge: pending.codeChallenge,
    scopes: pending.scopes.length ? pending.scopes : ["mcp"],
    resource: pending.resource,
    identity,
    expiresAt: Date.now() + CODE_TTL_MS,
  });
  saveState();

  const redirectUrl = buildAuthorizationRedirectUrl(pending.redirectUri, mcpCode, pending.state);

  log("info", "oauth_authorization_code_issued", {
    clientId: pending.clientId,
    actor: actorFor(identity),
    redirectHost: redirectTargetLabel(redirectUrl),
  });
  return renderAuthorizeSuccess(redirectUrl);
}
