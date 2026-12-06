/**
 * OAuth 2.1 implementation for MCP servers. Public entry point.
 *
 * Importing this module triggers persisted-state load and the prune interval
 * (see ./oauth/state.ts). Implementation is split across:
 *   ./oauth/state.ts       – in-memory maps + disk persistence
 *   ./oauth/redirectUri.ts – RFC 8252 redirect URI validation/matching
 *   ./oauth/pocketid.ts    – PocketID (OIDC) upstream identity provider client
 *   ./oauth/views.ts       – authorization consent, error, and success HTML
 *   ./oauth/shared.ts      – shared types, CORS headers, URL/body/resource helpers
 *   ./oauth/metadata.ts    – RFC 9728/8414 discovery, 401 challenge, RFC 7591 DCR
 *   ./oauth/authorize.ts   – /oauth/authorize (GET/POST) and /oauth/callback
 *   ./oauth/tokens.ts      – /oauth/token, /oauth/revoke, and bearer verification
 *   ./oauth/sessions.ts    – admin session inventory and revocation
 */
export type { OAuthConfig } from "./oauth/shared.js";
export { OAUTH_CORS_HEADERS, mcpUrl } from "./oauth/shared.js";
export {
  authorizationServerMetadata,
  protectedResourceMetadata,
  registerClient,
  unauthorized,
} from "./oauth/metadata.js";
export {
  approveAuthorize,
  beginAuthorize,
  oauthCallback,
} from "./oauth/authorize.js";
export {
  exchangeToken,
  isOAuthAccessToken,
  revokeToken,
  verifyAccessToken,
} from "./oauth/tokens.js";
export type { SessionSummary } from "./oauth/sessions.js";
export { listSessions, revokeSessions } from "./oauth/sessions.js";
export type { PocketIdConfig } from "./oauth/pocketid.js";
export { resetPocketIdDiscoveryCache } from "./oauth/pocketid.js";
export {
  CLAUDE_WEB_AUTH_CALLBACK,
  canonicalRedirectUri,
} from "./oauth/redirectUri.js";
export { isAdminClient } from "./oauth/adminClients.js";
export {
  constantTimeEqual,
  pruneExpiredOAuthState,
  reloadPersistedOAuthState,
} from "./oauth/state.js";
