/**
 * Administrative session inventory and revocation (for the admin-tier vmhq_sessions tool).
 */
import { log } from "../logger.js";
import { accessTokens, actorFor, clients, refreshTokens, saveState, type Identity } from "./state.js";

export type SessionSummary = {
  clientId: string;
  clientName?: string;
  actor: string;
  /** OIDC subject, the value to put in MCP_ALLOWED_SUBJECTS. */
  subject?: string;
  scopes: string[];
  expiresAt: string;
  /** Whether the session can renew itself past the access token's expiry. */
  renewable: boolean;
  familyId?: string;
};

/**
 * Active sessions, one per access token. Deliberately returns no token value
 * and no hash: this is an inventory for deciding what to revoke, and a listing
 * that leaked credentials would be worse than no listing at all.
 */
export function listSessions(now = Date.now()): SessionSummary[] {
  const renewableFamilies = new Set<string>();
  for (const token of refreshTokens.values()) {
    if (token.expiresAt > now) renewableFamilies.add(token.familyId);
  }

  const sessions: SessionSummary[] = [];
  for (const token of accessTokens.values()) {
    if (token.expiresAt <= now) continue;
    const clientName = clients.get(token.clientId)?.clientName;
    sessions.push({
      clientId: token.clientId,
      ...(clientName ? { clientName } : {}),
      actor: actorFor(token.identity),
      ...(token.identity?.subject ? { subject: token.identity.subject } : {}),
      scopes: token.scopes,
      expiresAt: new Date(token.expiresAt).toISOString(),
      renewable: token.familyId ? renewableFamilies.has(token.familyId) : false,
      ...(token.familyId ? { familyId: token.familyId } : {}),
    });
  }

  return sessions.sort((a, b) => a.expiresAt.localeCompare(b.expiresAt));
}

/**
 * Revokes sessions by person, by client, or all of them, removing the access
 * and refresh tokens together so a cut session cannot renew itself. Returns how
 * many credentials were dropped.
 */
export function revokeSessions(filter: { actor?: string; clientId?: string; all?: boolean }): number {
  const actor = filter.actor?.trim().toLowerCase();
  const matches = (token: { clientId: string; identity?: Identity }): boolean => {
    if (filter.all) return true;
    if (filter.clientId && token.clientId === filter.clientId) return true;
    if (actor) {
      const candidates = [token.identity?.subject, token.identity?.email, actorFor(token.identity)];
      return candidates.some((value) => value?.toLowerCase() === actor);
    }
    return false;
  };

  let revoked = 0;
  for (const [hash, token] of accessTokens) {
    if (matches(token)) { accessTokens.delete(hash); revoked++; }
  }
  for (const [hash, token] of refreshTokens) {
    if (matches(token)) { refreshTokens.delete(hash); revoked++; }
  }

  if (revoked > 0) {
    saveState();
    log("info", "oauth_sessions_revoked", { revokedCredentials: revoked, ...filter });
  }

  return revoked;
}
