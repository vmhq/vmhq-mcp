import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { POCKETID_AUTHORIZE, authorizeRequest, formRequest, redirectUrlFromSuccessPage, s256, setupOAuthTestSuite, testConfig } from "./helpers/oauthHarness.js";

const h = setupOAuthTestSuite(".oauth-authorize-test-state.json");

describe("browser-bound consent", () => {
  test("rejects missing/foreign cookies, cross-origin POSTs, callback before approval and replay", async () => {
    const clientId = await h.register("https://client.example.com/cb");
    const page = await h.oauth.beginAuthorize(authorizeRequest({client_id:clientId, redirect_uri:"https://client.example.com/cb",code_challenge:s256("a".repeat(43)),code_challenge_method:"S256"}), testConfig);
    const html = await page.text();
    expect(html).not.toContain(POCKETID_AUTHORIZE);
    expect(page.headers.get("set-cookie")).toContain("HttpOnly");
    expect(page.headers.get("set-cookie")).toContain("Secure");
    const txn = html.match(/name="transaction" value="([^"]+)"/)![1]!;
    const cookie = page.headers.get("set-cookie")!.split(";")[0]!;
    const approve = (cookieValue: string, origin = "https://mcp.example.com") => h.oauth.approveAuthorize(new Request("https://mcp.example.com/oauth/authorize", {method:"POST",headers:{cookie:cookieValue,origin},body:new URLSearchParams({transaction:txn})}),testConfig);
    const callback = (cookieValue: string) => h.oauth.oauthCallback(new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`,{headers:{cookie:cookieValue}}),testConfig);
    expect((await callback(cookie)).status).toBe(400);
    expect((await approve("")).status).toBe(400);
    expect((await approve(cookie+"wrong")).status).toBe(400);
    expect((await approve(cookie,"https://attacker.example")).status).toBe(400);
    expect((await approve(cookie)).status).toBe(303);
    expect((await approve(cookie)).status).toBe(400);
    // A transferred IdP link does not grant access in the recipient's browser.
    expect((await callback("")).status).toBe(400);
    expect((await callback(cookie+"wrong")).status).toBe(400);
    expect((await callback(cookie)).status).toBe(200);
    expect((await callback(cookie)).status).toBe(400);
  });
});

// ─── GET /oauth/authorize (redirect to PocketID) ──────────────────────────────

describe("GET /oauth/authorize", () => {
  test("shows a consent page linking to PocketID with PKCE and a transaction state", async () => {
    const redirectUri = "https://client.example.com/callback";
    const clientId = await h.register(redirectUri);
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "client-state",
      }),
      testConfig,
    );
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("Approve and sign in with PocketID");
    const location = new URL(await h.pocketIdUrlFromConsentPage(html, res));
    expect(location.origin + location.pathname).toBe(POCKETID_AUTHORIZE);
    expect(location.searchParams.get("client_id")).toBe("mcp-client");
    expect(location.searchParams.get("redirect_uri")).toBe("https://mcp.example.com/oauth/callback");
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    expect(location.searchParams.get("code_challenge")).toBeTruthy();
    expect(location.searchParams.get("state")).toBeTruthy();
  });

  test("errors when PocketID is not configured", async () => {
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({ client_id: "vmhq_x", redirect_uri: "https://x/cb", code_challenge: "c", code_challenge_method: "S256" }),
      { publicUrl: "https://mcp.example.com" },
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("not configured");
  });

  test("errors with client_not_found when client is unknown", async () => {
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: "vmhq_nonexistent",
        redirect_uri: "https://client.example.com/callback",
        code_challenge: "c",
        code_challenge_method: "S256",
      }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("no longer registered");
  });

  test("errors with invalid PKCE when challenge absent or not S256", async () => {
    const redirectUri = "https://client.example.com/callback";
    const clientId = await h.register(redirectUri);
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: "",
        code_challenge_method: "",
      }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("PKCE validation failed");
  });
});

// ─── GET /oauth/callback ──────────────────────────────────────────────────────

describe("GET /oauth/callback", () => {
  test("errors on unknown transaction", async () => {
    const res = await h.oauth.oauthCallback(
      new Request("https://mcp.example.com/oauth/callback?code=x&state=does-not-exist"),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("expired or is invalid");
  });

  test("errors and evicts an expired pending transaction before consent checks", async () => {
    const clientId = await h.register("https://client.example.com/cb");
    const page = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: "https://client.example.com/cb",
        code_challenge: s256("a".repeat(43)),
        code_challenge_method: "S256",
      }),
      testConfig,
    );
    const html = await page.text();
    const txn = html.match(/name="transaction" value="([^"]+)"/)![1]!;
    const cookie = page.headers.get("set-cookie")!.split(";")[0]!;
    await h.oauth.approveAuthorize(
      new Request("https://mcp.example.com/oauth/authorize", {
        method: "POST",
        headers: { origin: "https://mcp.example.com", cookie },
        body: new URLSearchParams({ transaction: txn }),
      }),
      testConfig,
    );
    const { pendingAuth } = await import("../src/oauth/state.js");
    pendingAuth.get(txn)!.expiresAt = Date.now() - 1;

    const res = await h.oauth.oauthCallback(
      new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`, { headers: { cookie } }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("expired or is invalid");
    expect(pendingAuth.has(txn)).toBe(false);
  });

  test("errors when PocketID returns an error param", async () => {
    const res = await h.oauth.oauthCallback(
      new Request("https://mcp.example.com/oauth/callback?error=access_denied&state=whatever"),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("denied");
  });

  test("errors when PocketID token exchange fails", async () => {
    const redirectUri = "https://client.example.com/callback";
    const clientId = await h.register(redirectUri);
    const beginRes = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
      }),
      testConfig,
    );
    const txn = new URL(await h.pocketIdUrlFromConsentPage(await beginRes.text(), beginRes)).searchParams.get("state")!;

    h.setPocketIdTokenShouldFail(true);
    const res = await h.oauth.oauthCallback(
      new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`, { headers: { cookie: h.consentCookies.get(txn) ?? "" } }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("failed");
  });
});

// ─── Authorization code + token exchange flow ─────────────────────────────────

describe("authorization code flow", () => {
  test("issues code and exchanges for token (HTTPS redirect URI)", async () => {
    const { tokenRes } = await h.fullFlow({ redirectUri: "https://client.example.com/callback" });
    expect(tokenRes.status).toBe(200);
    const body = (await tokenRes.json()) as { access_token: string; token_type: string; scope: string };
    expect(body.token_type).toBe("Bearer");
    expect(body.scope).toBe("mcp");
    expect(h.oauth.isOAuthAccessToken(body.access_token)).toBe(true);
  });

  test("verifyAccessToken returns AuthInfo with clientId and scopes", async () => {
    const { tokenRes, clientId } = await h.fullFlow({ redirectUri: "https://client2.example.com/cb" });
    const { access_token } = (await tokenRes.json()) as { access_token: string };
    const info = h.oauth.verifyAccessToken(access_token);
    expect(info).toBeDefined();
    expect(info?.clientId).toBe(clientId);
    expect(info?.scopes).toContain("mcp");
    expect(info?.token).toBe(access_token);
  });

  test("authorization code survives reload from disk (container restart)", async () => {
    const redirectUri = "https://persist.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "persist-verifier-restart";
    const { code } = await h.authorizeViaPocketId({ clientId, redirectUri, codeChallenge: s256(verifier) });

    const saved = JSON.parse(readFileSync(h.statePath, "utf-8")) as {
      authorizationCodes?: Array<[string, unknown]>;
    };
    expect(saved.authorizationCodes?.some(([c]) => c === code)).toBe(true);

    h.oauth.reloadPersistedOAuthState();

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
  });

  test("authorization code is single-use", async () => {
    const redirectUri = "https://once.example.com/cb";
    const clientId = await h.register(redirectUri);
    const verifier = "single-use-verifier-abc";
    const { code } = await h.authorizeViaPocketId({ clientId, redirectUri, codeChallenge: s256(verifier) });
    const baseFields = { grant_type: "authorization_code", code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier };

    await h.oauth.exchangeToken(formRequest("https://mcp.example.com/oauth/token", baseFields));
    const replay = await h.oauth.exchangeToken(formRequest("https://mcp.example.com/oauth/token", baseFields));
    expect(replay.status).toBe(400);
  });

  test("client state is forwarded in the final redirect", async () => {
    const redirectUri = "https://stateful.example.com/cb";
    const clientId = await h.register(redirectUri);
    const { finalState } = await h.authorizeViaPocketId({
      clientId,
      redirectUri,
      codeChallenge: s256("v"),
      state: "xyz123",
    });
    expect(finalState).toBe("xyz123");
  });

  test("token exchange accepts JSON body", async () => {
    const redirectUri = "http://127.0.0.1:9876/callback";
    const clientId = await h.register(redirectUri);
    const verifier = "json-verifier-test";
    const { code } = await h.authorizeViaPocketId({ clientId, redirectUri, codeChallenge: s256(verifier) });

    const tokenRes = await h.oauth.exchangeToken(
      new Request("https://mcp.example.com/oauth/token", {
        method: "POST",
        body: JSON.stringify({ grant_type: "authorization_code", code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(tokenRes.status).toBe(200);
    const body = (await tokenRes.json()) as { token_type: string };
    expect(body.token_type).toBe("Bearer");
  });
});

// ─── RFC 8252 §7.3 – loopback port-agnostic matching ─────────────────────────

describe("Claude web redirect URI", () => {
  test("success page redirects legacy claude.ai/callback to api/mcp/auth_callback", async () => {
    const clientId = await h.register("https://claude.ai/callback");
    const verifier = "claude-web-verifier";
    const { code, finalState } = await h.authorizeViaPocketId({
      clientId,
      redirectUri: "https://claude.ai/callback",
      codeChallenge: s256(verifier),
      state: "claude-state",
    });
    expect(finalState).toBe("claude-state");

    const tokenRes = await h.oauth.exchangeToken(
      formRequest("https://mcp.example.com/oauth/token", {
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://claude.ai/callback",
        client_id: clientId,
        code_verifier: verifier,
      }),
    );
    expect(tokenRes.status).toBe(200);
  });

  test("callback redirect URL uses the canonical Claude web callback host", async () => {
    const clientId = await h.register("https://claude.ai/callback");
    const fields = {
      client_id: clientId,
      redirect_uri: "https://claude.ai/callback",
      code_challenge: s256("v"),
      code_challenge_method: "S256",
      state: "s",
    };
    const beginRes = await h.oauth.beginAuthorize(authorizeRequest(fields), testConfig);
    const txn = new URL(await h.pocketIdUrlFromConsentPage(await beginRes.text(), beginRes)).searchParams.get("state")!;
    const cbRes = await h.oauth.oauthCallback(
      new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`, { headers: { cookie: h.consentCookies.get(txn) ?? "" } }),
      testConfig,
    );
    const redirectUrl = redirectUrlFromSuccessPage(await cbRes.text());
    expect(redirectUrl).toContain("https://claude.ai/api/mcp/auth_callback");
    expect(redirectUrl).toContain("code=");
  });
});

describe("RFC 8252 loopback port-agnostic redirect URI matching", () => {
  test("token exchange succeeds when port differs from registered URI (native app ephemeral port)", async () => {
    const { tokenRes } = await h.fullFlow({
      redirectUri: "http://127.0.0.1:9000/callback",
      tokenRedirectUri: "http://127.0.0.1:9001/callback",
    });
    expect(tokenRes.status).toBe(200);
  });

  test("authorize accepts loopback redirect URI with different port from registered", async () => {
    const clientId = await h.register("http://localhost:8000/cb");
    const { code } = await h.authorizeViaPocketId({
      clientId,
      redirectUri: "http://localhost:8888/cb",
      codeChallenge: s256("verifier"),
    });
    expect(code).toBeTruthy();
  });

  test("non-loopback URIs still require exact match", async () => {
    const clientId = await h.register("https://app.example.com/callback");
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: "https://app.example.com/different",
        code_challenge: s256("verifier"),
        code_challenge_method: "S256",
      }),
      testConfig,
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("redirect URI is not registered");
  });
});

// ─── Scope passthrough ────────────────────────────────────────────────────────

describe("scope passthrough", () => {
  test("custom scopes from authorize are preserved in token response", async () => {
    const { tokenRes } = await h.fullFlow({
      redirectUri: "https://scope-test.example.com/cb",
      scope: "mcp read write",
    });
    const body = (await tokenRes.json()) as { scope: string };
    expect(body.scope.split(" ")).toEqual(expect.arrayContaining(["mcp", "read", "write"]));
  });
});

describe("pending authorizations", () => {
  test("are capped per client, oldest first", async () => {
    const { pendingAuth, MAX_PENDING_AUTH_PER_CLIENT } = await import("../src/oauth/state.js");
    pendingAuth.clear();
    const clientId = await h.register("https://pending.example.com/cb");
    for (let i = 0; i < MAX_PENDING_AUTH_PER_CLIENT + 2; i++) {
      await h.oauth.beginAuthorize(
        authorizeRequest({ client_id: clientId, redirect_uri: "https://pending.example.com/cb", code_challenge: s256(`v${i}`), code_challenge_method: "S256" }),
        testConfig,
      );
    }
    const mine = [...pendingAuth.values()].filter((p) => p.clientId === clientId);
    expect(mine.length).toBe(MAX_PENDING_AUTH_PER_CLIENT);
    // The survivors are the newest ones.
    expect(mine.at(-1)!.codeChallenge).toBe(s256(`v${MAX_PENDING_AUTH_PER_CLIENT + 1}`));
  });

  test("are capped in total", async () => {
    const { pendingAuth, admitPendingAuth } = await import("../src/oauth/state.js");
    pendingAuth.clear();
    for (let i = 0; i < 5; i++) {
      admitPendingAuth(`c${i}`, { total: 3, perClient: 3 });
      pendingAuth.set(`t${i}`, { clientId: `c${i}`, redirectUri: "x", codeChallenge: "x", state: "", scopes: [], pkceVerifier: "v", expiresAt: Date.now() + 60_000 });
    }
    expect([...pendingAuth.keys()]).toEqual(["t2", "t3", "t4"]);
  });

  test("a flood cannot push out a pinned client's sign-in", async () => {
    const { pendingAuth, admitPendingAuth } = await import("../src/oauth/state.js");
    pendingAuth.clear();
    process.env.MCP_ADMIN_CLIENT_IDS = "mine";
    try {
      pendingAuth.set("own", { clientId: "mine", redirectUri: "x", codeChallenge: "x", state: "", scopes: [], pkceVerifier: "v", expiresAt: Date.now() + 60_000 });
      for (let i = 0; i < 10; i++) {
        admitPendingAuth(`flood${i}`, { total: 3, perClient: 3 });
        pendingAuth.set(`f${i}`, { clientId: `flood${i}`, redirectUri: "x", codeChallenge: "x", state: "", scopes: [], pkceVerifier: "v", expiresAt: Date.now() + 60_000 });
      }
      expect(pendingAuth.has("own")).toBe(true);
      expect(pendingAuth.size).toBe(3);
    } finally {
      delete process.env.MCP_ADMIN_CLIENT_IDS;
    }
  });

  test("are never written to disk, so an anonymous authorize costs no write", async () => {
    const { pendingAuth } = await import("../src/oauth/state.js");
    const clientId = await h.register("https://pending.example.com/cb");
    const before = readFileSync(h.statePath, "utf-8");
    const res = await h.oauth.beginAuthorize(
      authorizeRequest({ client_id: clientId, redirect_uri: "https://pending.example.com/cb", code_challenge: s256("w"), code_challenge_method: "S256" }),
      testConfig,
    );
    expect(res.status).toBe(200);
    expect(pendingAuth.size).toBeGreaterThan(0);
    const after = readFileSync(h.statePath, "utf-8");
    expect(after).toBe(before);
    expect(JSON.parse(after).pendingAuth).toBeUndefined();
  });

  test("do not keep a client from being evicted to make room", async () => {
    const { clients, pendingAuth, refreshTokens, accessTokens, codes, reserveClientSlot } = await import("../src/oauth/state.js");
    clients.clear();
    refreshTokens.clear();
    accessTokens.clear();
    codes.clear();
    pendingAuth.clear();
    for (let i = 0; i < 3; i++) {
      clients.set(`p${i}`, { clientId: `p${i}`, clientIdIssuedAt: 1000 + i, redirectUris: ["http://localhost/cb"] });
      pendingAuth.set(`t${i}`, { clientId: `p${i}`, redirectUri: "http://localhost/cb", codeChallenge: "x", state: "", scopes: [], pkceVerifier: "v", expiresAt: Date.now() + 60_000 });
    }
    expect(reserveClientSlot(3)).toBe(true);
    expect(clients.has("p0")).toBe(false);
  });
});
