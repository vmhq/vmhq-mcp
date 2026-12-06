import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { authorizeRequest, s256, setupOAuthTestSuite, testConfig } from "./helpers/oauthHarness.js";

const h = setupOAuthTestSuite(".oauth-identity-test-state.json");

/**
 * The access token is what carries a root shell on the hypervisor, so who holds
 * one has to be answerable, and a leaked one has to be both short-lived and
 * cuttable. These cover the identity bound to the token and the refresh
 * lifecycle that replaces the old 30-day bearer.
 */
describe("identity bound to the token", () => {
  test("the signed-in person is carried from PocketID through to the access token", async () => {
    const token = await h.fullFlowAccessToken();
    const info = h.oauth.verifyAccessToken(token)!;
    expect(info.extra?.actor).toBe("vicente@example.com");
    expect(info.extra?.identity).toEqual({ subject: "user-123", email: "vicente@example.com", emailVerified: true });
  });

  test("falls back to the subject when the provider asserts no email", async () => {
    h.setIdTokenOverride({ claims: { sub: "user-456", email: undefined } });
    const token = await h.fullFlowAccessToken();
    expect(h.oauth.verifyAccessToken(token)!.extra?.actor).toBe("user-456");
  });

  test("rejects an id_token signed by the wrong key", async () => {
    h.setIdTokenOverride({ signWithWrongKey: true });
    expect(await h.callbackFails()).toContain("Sign-in with the identity provider failed");
  });

  test("rejects an id_token from another issuer or for another audience", async () => {
    h.setIdTokenOverride({ issuer: "https://evil.example.com" });
    expect(await h.callbackFails()).toContain("Sign-in with the identity provider failed");
    h.setIdTokenOverride({ audience: "some-other-client" });
    expect(await h.callbackFails()).toContain("Sign-in with the identity provider failed");
  });

  test("rejects an expired id_token", async () => {
    h.setIdTokenOverride({ expSecondsFromNow: -60 });
    expect(await h.callbackFails()).toContain("Sign-in with the identity provider failed");
  });

  test("says what to fix when the provider returns no id_token at all", async () => {
    h.setIdTokenOverride({ omit: true });
    expect(await h.callbackFails()).toContain("POCKETID_SCOPES includes openid");
  });

  test("a token persisted before identities existed no longer authenticates", async () => {
    const { accessTokens, sha256 } = await import("../src/oauth/state.js");
    const legacy = "vmhq_mcp_legacy_token";
    accessTokens.set(sha256(legacy), {
      clientId: "legacy",
      scopes: ["mcp"],
      expiresAt: Date.now() + 60_000,
    });
    // Nothing reachable through a token may go unattributed, so a token that
    // names nobody is refused and dropped rather than logged as "legacy".
    expect(h.oauth.verifyAccessToken(legacy)).toBeUndefined();
    expect(accessTokens.has(sha256(legacy))).toBe(false);
  });

  test("the oldest persisted token format (a bare expiry) is dropped on load", async () => {
    const state = await import("../src/oauth/state.js");
    const hash = state.sha256("vmhq_mcp_numeric_format");
    state.saveState();
    const raw = JSON.parse(readFileSync(h.statePath, "utf-8")) as { accessTokens: unknown[] };
    raw.accessTokens.push([hash, Date.now() + 60_000]);
    writeFileSync(h.statePath, JSON.stringify(raw));
    state.reloadPersistedOAuthState();
    expect(state.accessTokens.has(hash)).toBe(false);
  });
});

describe("MCP_ALLOWED_SUBJECTS", () => {
  const VAR = "MCP_ALLOWED_SUBJECTS";
  afterEach(() => { delete process.env[VAR]; });

  test("unset lets anyone PocketID authenticated through", async () => {
    expect(await h.fullFlowAccessToken()).toBeTruthy();
  });

  test("matches on email or subject", async () => {
    process.env[VAR] = "vicente@example.com";
    expect(await h.fullFlowAccessToken()).toBeTruthy();
    process.env[VAR] = "user-123";
    expect(await h.fullFlowAccessToken()).toBeTruthy();
  });

  test("an email only matches when the provider asserts it verified", async () => {
    process.env[VAR] = "vicente@example.com";
    h.setIdTokenOverride({ claims: { email_verified: false } });
    expect(await h.callbackFails()).toContain("not allowed to access this server");
    h.setIdTokenOverride({ claims: { email_verified: undefined } });
    expect(await h.callbackFails()).toContain("not allowed to access this server");
    // The subject is unaffected.
    process.env[VAR] = "user-123";
    h.setIdTokenOverride({ claims: { email_verified: false } });
    expect(await h.fullFlowAccessToken()).toBeTruthy();
  });

  test("blocks an account that is not listed, before any code is issued", async () => {
    process.env[VAR] = "someone-else@example.com";
    expect(await h.callbackFails()).toContain("not allowed to access this server");
  });

  test("removing a person from the allowlist ends their existing session", async () => {
    const tokens = await h.fullFlowSession();
    expect(h.oauth.verifyAccessToken(tokens.access_token)).toBeDefined();

    process.env[VAR] = "someone-else@example.com";
    // The access token stops working immediately, not at its expiry...
    expect(h.oauth.verifyAccessToken(tokens.access_token)).toBeUndefined();
    // ...and the refresh token cannot bring it back.
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: tokens.clientId });
    expect(res.status).toBe(400);
  });
});

describe("MCP_ADMIN_CLIENT_IDS", () => {
  afterEach(() => { delete process.env.MCP_ADMIN_CLIENT_IDS; });

  function beginFor(clientId: string, resource: string): Promise<Response> {
    return h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: "https://pin.example.com/cb",
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        resource,
      }),
      testConfig,
    );
  }

  test("an unlisted client cannot start an admin authorization", async () => {
    const clientId = await h.register("https://pin.example.com/cb");
    process.env.MCP_ADMIN_CLIENT_IDS = "vmhq_someone_else";
    const res = await beginFor(clientId, "https://mcp.example.com/mcp");
    expect(res.status).toBe(400);
    const html = await res.text();
    expect(html).toContain("may not use the admin endpoint");
    expect(html).toContain(clientId);
  });

  test("an unlisted client can still ask for the read endpoint", async () => {
    const clientId = await h.register("https://pin.example.com/cb");
    process.env.MCP_ADMIN_CLIENT_IDS = "vmhq_someone_else";
    expect((await beginFor(clientId, "https://mcp.example.com/mcp/read")).status).toBe(200);
  });

  test("a listed client gets the admin endpoint, and is never aged out", async () => {
    const { clients, CLIENT_TTL_MS } = await import("../src/oauth/state.js");
    const clientId = await h.register("https://pin.example.com/cb");
    process.env.MCP_ADMIN_CLIENT_IDS = clientId;
    expect((await beginFor(clientId, "https://mcp.example.com/mcp")).status).toBe(200);

    clients.get(clientId)!.clientIdIssuedAt = Math.floor((Date.now() - CLIENT_TTL_MS - 1000) / 1000);
    h.oauth.pruneExpiredOAuthState();
    expect(clients.has(clientId)).toBe(true);
  });

  test("unset keeps every client eligible", async () => {
    const clientId = await h.register("https://pin.example.com/cb");
    expect((await beginFor(clientId, "https://mcp.example.com/mcp")).status).toBe(200);
  });
});
