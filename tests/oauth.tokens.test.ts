import { describe, expect, test } from "bun:test";
import { authorizeRequest, formRequest, s256, setupOAuthTestSuite, testConfig } from "./helpers/oauthHarness.js";

const h = setupOAuthTestSuite(".oauth-tokens-test-state.json");

// ─── RFC 8707 – resource indicators ──────────────────────────────────────────

describe("RFC 8707 resource indicators", () => {
  test("resource is stored in token and returned in AuthInfo", async () => {
    const resource = "https://mcp.example.com/mcp";
    const { tokenRes } = await h.fullFlow({
      redirectUri: "https://resource-test.example.com/cb",
      resource,
    });
    expect(tokenRes.status).toBe(200);
    const { access_token } = (await tokenRes.json()) as { access_token: string };
    const info = h.oauth.verifyAccessToken(access_token);
    expect(info?.resource?.toString()).toBe(resource);
  });

  test("token exchange rejects mismatched resource indicator", async () => {
    const redirectUri = "https://mismatch.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "resource-mismatch-verifier";
    const { code } = await h.authorizeViaPocketId({
      clientId,
      redirectUri,
      codeChallenge: s256(verifier),
      resource: "https://mcp.example.com/mcp",
    });

    const tokenRes = await h.oauth.exchangeToken(
      formRequest("https://mcp.example.com/oauth/token", {
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: verifier,
        resource: "https://different-server.example.com/mcp",
      }),
    );
    expect(tokenRes.status).toBe(400);
    const body = (await tokenRes.json()) as { error: string };
    expect(body.error).toBe("invalid_target");
  });

  test("token exchange succeeds when resource matches", async () => {
    const resource = "https://mcp.example.com/mcp";
    const redirectUri = "https://resource-match.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "resource-match-verifier";
    const { code } = await h.authorizeViaPocketId({
      clientId,
      redirectUri,
      codeChallenge: s256(verifier),
      resource,
    });
    const tokenRes = await h.oauth.exchangeToken(
      formRequest("https://mcp.example.com/oauth/token", {
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: verifier,
        resource,
      }),
    );
    expect(tokenRes.status).toBe(200);
  });

  // Characterization test (RFC 8707 §2.2): omitting `resource` in the token
  // request is conformant — the issued token keeps the resource bound to the
  // authorization code at authorize time.
  test("token exchange without resource keeps the authorize-time resource bound to the token", async () => {
    const resource = "https://mcp.example.com/mcp";
    const redirectUri = "https://resource-omission.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "verifier-8707-omission";
    const { code } = await h.authorizeViaPocketId({
      clientId,
      redirectUri,
      codeChallenge: s256(verifier),
      resource,
    });
    // omitting `resource` entirely in the token request
    const tokenRes = await h.oauth.exchangeToken(
      formRequest("https://mcp.example.com/oauth/token", {
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: verifier,
      }),
    );
    expect(tokenRes.status).toBe(200);
    const body = (await tokenRes.json()) as { access_token: string };
    const info = h.oauth.verifyAccessToken(body.access_token);
    expect(info?.resource?.toString()).toBe(resource);
  });
});

// ─── Token revocation ─────────────────────────────────────────────────────────

describe("token revocation", () => {
  test("revoked token is no longer valid", async () => {
    const { tokenRes } = await h.fullFlow({ redirectUri: "https://revoke-test.example.com/cb" });
    const { access_token } = (await tokenRes.json()) as { access_token: string };
    expect(h.oauth.isOAuthAccessToken(access_token)).toBe(true);

    const revokeRes = await h.oauth.revokeToken(
      formRequest("https://mcp.example.com/oauth/revoke", { token: access_token }),
    );
    expect(revokeRes.status).toBe(200);
    expect(h.oauth.isOAuthAccessToken(access_token)).toBe(false);
    expect(h.oauth.verifyAccessToken(access_token)).toBeUndefined();
  });

  test("revoking an unknown token returns 200 (RFC 7009 §2.2)", async () => {
    const res = await h.oauth.revokeToken(
      formRequest("https://mcp.example.com/oauth/revoke", { token: "not-a-real-token" }),
    );
    expect(res.status).toBe(200);
  });
});

// ─── Resource indicator validation (RFC 8707 §2.1) ───────────────────────────

describe("resource indicator validation", () => {
  test("authorize rejects a non-URL resource indicator", async () => {
    const clientId = await h.register("https://client.example.com/cb");
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: "https://client.example.com/cb",
        code_challenge: s256("verifier-resource"),
        code_challenge_method: "S256",
        resource: "not-a-url",
      }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("resource");
  });

  test("verifyAccessToken tolerates a persisted invalid resource value", async () => {
    const { accessTokens } = await import("../src/oauth/state.js");
    const token = "bad-resource-token";
    accessTokens.set(s256(token), {
      clientId: "some-client",
      scopes: ["mcp"],
      resource: "not a url",
      identity: { subject: "user-123", email: "vicente@example.com" },
      expiresAt: Date.now() + 60_000,
    });
    const info = h.oauth.verifyAccessToken(token);
    expect(info).toBeDefined();
    expect(info?.resource).toBeUndefined();
  });
});

describe("token lifetimes", () => {
  test("access tokens last a day and refresh tokens carry the long tail", async () => {
    const { TOKEN_TTL_S, REFRESH_TOKEN_TTL_S } = await import("../src/oauth/state.js");
    expect(TOKEN_TTL_S).toBe(60 * 60 * 24);
    expect(REFRESH_TOKEN_TTL_S).toBe(60 * 60 * 24 * 30);
  });

  test("clients are pruned against the longest credential they can hold", async () => {
    // A client pruned before its own refresh token expires would break the
    // refresh grant it was issued for.
    const { CLIENT_TTL_MS, REFRESH_TOKEN_TTL_S } = await import("../src/oauth/state.js");
    expect(CLIENT_TTL_MS).toBeGreaterThan(REFRESH_TOKEN_TTL_S * 1000);
  });
});

describe("refresh tokens", () => {
  test("the token response carries a refresh token and a one-day access token", async () => {
    const tokens = await h.fullFlowTokens();
    expect(tokens.refresh_token).toBeTruthy();
    expect(tokens.expires_in).toBe(60 * 60 * 24);
  });

  test("a refresh token buys a new access token that keeps the identity", async () => {
    const first = await h.fullFlowSession();
    const refreshed = await h.refresh(first.refresh_token, first.clientId);
    expect(refreshed.access_token).not.toBe(first.access_token);
    expect(h.oauth.verifyAccessToken(refreshed.access_token)!.extra?.actor).toBe("vicente@example.com");
  });

  test("rotation invalidates the refresh token that was just used", async () => {
    const first = await h.fullFlowSession();
    await h.refresh(first.refresh_token, first.clientId);
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: first.clientId });
    expect(res.status).toBe(400);
  });

  test("replaying a rotated refresh token revokes the whole family", async () => {
    const first = await h.fullFlowSession();
    const second = await h.refresh(first.refresh_token, first.clientId);

    // The thief replays the token the legitimate client already spent.
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: first.refresh_token, client_id: first.clientId });
    expect(res.status).toBe(400);

    // Everything descended from that authorization is gone, including the
    // credentials the legitimate client was still holding.
    expect(h.oauth.verifyAccessToken(second.access_token)).toBeUndefined();
    const afterReuse = await h.postToken({ grant_type: "refresh_token", refresh_token: second.refresh_token, client_id: first.clientId });
    expect(afterReuse.status).toBe(400);
  });

  test("a refresh without client_id is refused, not waved through", async () => {
    const tokens = await h.fullFlowSession();
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("invalid_request");
    // Refusing an incomplete request must not spend the token.
    expect((await h.refresh(tokens.refresh_token, tokens.clientId)).access_token).toBeTruthy();
  });

  test("the token response is marked uncacheable", async () => {
    const { tokenRes } = await h.fullFlow({ redirectUri: "https://client.example.com/cb" });
    expect(tokenRes.headers.get("cache-control")).toBe("no-store");
    expect(tokenRes.headers.get("pragma")).toBe("no-cache");
  });

  test("a session ends at its hard limit no matter how often it refreshes", async () => {
    const { accessTokens, refreshTokens, sha256, SESSION_MAX_S } = await import("../src/oauth/state.js");
    const first = await h.fullFlowSession();
    const stored = refreshTokens.get(sha256(first.refresh_token))!;
    expect(stored.familyExpiresAt).toBeGreaterThan(Date.now() + (SESSION_MAX_S - 60) * 1000);

    // Push the family to within a minute of its end: the next pair is capped.
    const soon = Date.now() + 60_000;
    stored.familyExpiresAt = soon;
    const second = await h.refresh(first.refresh_token, first.clientId);
    expect(second.expires_in).toBeLessThanOrEqual(60);
    expect(accessTokens.get(sha256(second.access_token))!.expiresAt).toBeLessThanOrEqual(soon);
    expect(refreshTokens.get(sha256(second.refresh_token))!.expiresAt).toBeLessThanOrEqual(soon);

    // Past the end, the refresh token is refused even though it is unspent.
    refreshTokens.get(sha256(second.refresh_token))!.familyExpiresAt = Date.now() - 1;
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: second.refresh_token, client_id: first.clientId });
    expect(res.status).toBe(400);
  });

  test("an unknown refresh token is refused without touching anything else", async () => {
    const live = await h.fullFlowTokens();
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: "vmhq_rt_never_issued" });
    expect(res.status).toBe(400);
    expect(h.oauth.verifyAccessToken(live.access_token)).toBeDefined();
  });

  test("a refresh token cannot be used by a different client", async () => {
    const tokens = await h.fullFlowTokens();
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: "someone-else" });
    expect(res.status).toBe(400);
  });

  test("metadata advertises the refresh grant", async () => {
    const meta = await h.oauth.authorizationServerMetadata(testConfig, new Request("https://mcp.example.com/x")).json();
    expect(meta.grant_types_supported).toContain("refresh_token");
  });
});

describe("revocation", () => {
  test("revoking the access token also kills its refresh token", async () => {
    const tokens = await h.fullFlowTokens();
    await h.oauth.revokeToken(formRequest("https://mcp.example.com/oauth/revoke", { token: tokens.access_token }));
    expect(h.oauth.verifyAccessToken(tokens.access_token)).toBeUndefined();
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    expect(res.status).toBe(400);
  });

  test("listSessions reports who holds a token and never leaks the token itself", async () => {
    const tokens = await h.fullFlowTokens();
    const sessions = h.oauth.listSessions();
    // Earlier tests leave sessions behind whose refresh token was spent or
    // capped, so look for the one this flow just minted: newest and renewable.
    const mine = sessions.filter((s) => s.actor === "vicente@example.com");
    expect(mine.length).toBeGreaterThan(0);
    // The subject is listed, since it is what MCP_ALLOWED_SUBJECTS should hold.
    expect(mine.at(-1)!.subject).toBe("user-123");
    expect(mine.at(-1)!.renewable).toBe(true);
    const serialized = JSON.stringify(sessions);
    expect(serialized).not.toContain(tokens.access_token);
    expect(serialized).not.toContain(tokens.refresh_token);
  });

  test("revokeSessions cuts a person off, refresh token included", async () => {
    const tokens = await h.fullFlowTokens();
    const revoked = h.oauth.revokeSessions({ actor: "vicente@example.com" });
    expect(revoked).toBeGreaterThanOrEqual(2);
    expect(h.oauth.verifyAccessToken(tokens.access_token)).toBeUndefined();
    const res = await h.postToken({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    expect(res.status).toBe(400);
  });

  test("revokeSessions with no matching filter changes nothing", async () => {
    const tokens = await h.fullFlowTokens();
    expect(h.oauth.revokeSessions({ actor: "nobody@example.com" })).toBe(0);
    expect(h.oauth.verifyAccessToken(tokens.access_token)).toBeDefined();
  });
});

/**
 * A token bound to a resource is only valid at that resource (RFC 8707 §2).
 * Without the check, a token this server issued for one audience still opened
 * /mcp, which is the whole point of binding it in the first place.
 */
describe("token audience", () => {
  const OURS = ["https://mcp.example.com/mcp", "https://mcp.example.com/mcp/read"];

  async function tokenBoundTo(resource?: string): Promise<string> {
    const { tokenRes } = await h.fullFlow({
      redirectUri: "https://audience.example.com/cb",
      ...(resource ? { resource } : {}),
    });
    expect(tokenRes.status).toBe(200);
    return ((await tokenRes.json()) as { access_token: string }).access_token;
  }

  test("a resource belonging to another server is refused before any token exists", async () => {
    const clientId = await h.register("https://audience.example.com/cb");
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: "https://audience.example.com/cb",
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        resource: "https://someone-else.example.com/mcp",
      }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("only issues tokens for its own MCP endpoints");
  });

  test("a persisted token bound to another server is refused", async () => {
    const { accessTokens, sha256 } = await import("../src/oauth/state.js");
    const token = "vmhq_mcp_foreign_audience";
    accessTokens.set(sha256(token), {
      clientId: "c",
      scopes: ["mcp"],
      resource: "https://someone-else.example.com/mcp",
      identity: { subject: "user-123" },
      expiresAt: Date.now() + 60_000,
    });
    expect(h.oauth.verifyAccessToken(token, OURS)).toBeUndefined();
  });

  test("a token bound to this server is accepted at either endpoint", async () => {
    const token = await tokenBoundTo("https://mcp.example.com/mcp");
    expect(h.oauth.verifyAccessToken(token, OURS)).toBeDefined();
    // Both paths are the same server; the tool tier is decided by the route.
    expect(h.oauth.verifyAccessToken(token, ["https://mcp.example.com/mcp/read"])).toBeUndefined();
  });

  test("a trailing slash is not an audience mismatch", async () => {
    const token = await tokenBoundTo("https://mcp.example.com/mcp");
    expect(h.oauth.verifyAccessToken(token, ["https://mcp.example.com/mcp/"])).toBeDefined();
  });

  test("an authorization that names no resource is bound to the read endpoint", async () => {
    const token = await tokenBoundTo();
    expect(h.oauth.verifyAccessToken(token)?.resource?.toString()).toBe("https://mcp.example.com/mcp/read");
    expect(h.oauth.verifyAccessToken(token, ["https://mcp.example.com/mcp/read"])).toBeDefined();
    expect(h.oauth.verifyAccessToken(token, ["https://mcp.example.com/mcp"])).toBeUndefined();
  });

  test("a token persisted without a resource counts as a read-endpoint token", async () => {
    const { accessTokens, sha256 } = await import("../src/oauth/state.js");
    const token = "vmhq_mcp_unbound_legacy";
    accessTokens.set(sha256(token), {
      clientId: "c",
      scopes: ["mcp"],
      identity: { subject: "user-123" },
      expiresAt: Date.now() + 60_000,
    });
    const READ = "https://mcp.example.com/mcp/read";
    expect(h.oauth.verifyAccessToken(token, OURS, READ)).toBeDefined();
    expect(h.oauth.verifyAccessToken(token, ["https://mcp.example.com/mcp"], READ)).toBeUndefined();
    // With nothing to assume, an unbound token is refused wherever an audience is expected.
    expect(h.oauth.verifyAccessToken(token, OURS)).toBeUndefined();
  });

  test("no expected resources configured means no audience check", async () => {
    // MCP_PUBLIC_URL unset: the server cannot name itself, so it cannot judge.
    const token = await tokenBoundTo("https://mcp.example.com/mcp");
    expect(h.oauth.verifyAccessToken(token, [])).toBeDefined();
    expect(h.oauth.verifyAccessToken(token)).toBeDefined();
  });
});

describe("client must still be registered at redemption", () => {
  test("a code from a pruned client no longer buys a token", async () => {
    const redirectUri = "https://pruned.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "correct-horse-battery-staple";
    const { code } = await h.authorizeViaPocketId({ clientId, redirectUri, codeChallenge: s256(verifier) });

    // The client ages out between authorizing and redeeming.
    const { clients } = await import("../src/oauth/state.js");
    clients.delete(clientId);

    const res = await h.postToken({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_grant" });
  });
});
