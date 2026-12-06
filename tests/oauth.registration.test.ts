import { afterEach, describe, expect, test } from "bun:test";
import { POCKETID_AUTHORIZE, authorizeRequest, s256, setupOAuthTestSuite, testConfig } from "./helpers/oauthHarness.js";

const h = setupOAuthTestSuite(".oauth-registration-test-state.json");

// ─── Client registration ──────────────────────────────────────────────────────

describe("client registration", () => {
  test("rejects http non-loopback redirect URIs", async () => {
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["http://evil.example/callback"] }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(400);
  });

  test("accepts loopback http redirect URIs (RFC 8252)", async () => {
    for (const uri of [
      "http://localhost:12345/callback",
      "http://127.0.0.1:9000/cb",
      "http://[::1]:8080/cb",
    ]) {
      const res = await h.oauth.registerClient(
        new Request("https://mcp.example.com/oauth/register", {
          method: "POST",
          body: JSON.stringify({ redirect_uris: [uri], client_name: "Native App" }),
          headers: { "Content-Type": "application/json" },
        }),
      );
      expect(res.status).toBe(201);
    }
  });

  test("rejects loopback with https scheme", async () => {
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["https://localhost/callback"] }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(400);
  });

  test("accepts private-use URI scheme redirect URIs (RFC 8252 §7.1)", async () => {
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["claude://callback"], client_name: "Claude Desktop" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(201);
  });

  test("expands legacy Claude web callback to canonical URI on registration", async () => {
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["https://claude.ai/callback"], client_name: "Claude" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { redirect_uris: string[] };
    expect(body.redirect_uris).toContain("https://claude.ai/callback");
    expect(body.redirect_uris).toContain(h.oauth.CLAUDE_WEB_AUTH_CALLBACK);
  });

  test("responds with 201 and full client metadata", async () => {
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["https://app.example.com/callback"], client_name: "My App" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(201);
    const body = await res.json() as Record<string, unknown>;
    expect(body.client_id).toMatch(/^vmhq_/);
    expect(body.token_endpoint_auth_method).toBe("none");
    expect(body.grant_types).toEqual(["authorization_code", "refresh_token"]);
    expect(body.client_name).toBe("My App");
  });
});

// ─── Metadata endpoints ───────────────────────────────────────────────────────

describe("metadata endpoints", () => {
  test("protected resource metadata contains required fields", async () => {
    const res = h.oauth.protectedResourceMetadata({}, new Request("https://mcp.example.com/path"));
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.resource).toContain("/mcp");
    expect(Array.isArray(body.authorization_servers)).toBe(true);
    expect(body.bearer_methods_supported).toContain("header");
  });

  test("authorization server metadata contains required fields", async () => {
    const res = h.oauth.authorizationServerMetadata({}, new Request("https://mcp.example.com/path"));
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.issuer).toBe("https://mcp.example.com");
    expect(body.authorization_endpoint).toContain("/oauth/authorize");
    expect(body.token_endpoint).toContain("/oauth/token");
    expect(body.registration_endpoint).toContain("/oauth/register");
    expect(body.code_challenge_methods_supported).toContain("S256");
    expect(body.grant_types_supported).toContain("authorization_code");
  });

  test("authorization server metadata uses publicUrl when configured", async () => {
    const res = h.oauth.authorizationServerMetadata(
      { publicUrl: "https://public.example.com" },
      new Request("http://internal:3000/ignored"),
    );
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.issuer).toBe("https://public.example.com");
    expect(body.authorization_endpoint).toContain("https://public.example.com");
  });
});

describe("DCR client expiry", () => {
  test("prune removes clients older than CLIENT_TTL_MS", async () => {
    const { clients, CLIENT_TTL_MS } = await import("../src/oauth/state.js");
    const clientId = await h.register("https://client.example.com/cb");
    const stale = clients.get(clientId)!;
    clients.set(clientId, {
      ...stale,
      clientIdIssuedAt: Math.floor((Date.now() - CLIENT_TTL_MS - 1000) / 1000),
    });
    h.oauth.pruneExpiredOAuthState();
    expect(clients.has(clientId)).toBe(false);
  });

  test("reload backfills a missing clientIdIssuedAt so prune can age the client out", async () => {
    const { writeFileSync } = await import("node:fs");
    const { clients } = await import("../src/oauth/state.js");
    const legacyId = "vmhq_legacy_no_issued_at";
    // Mimic a client persisted before clientIdIssuedAt existed (no timestamp).
    writeFileSync(
      h.statePath,
      JSON.stringify({
        clients: [[legacyId, { clientId: legacyId, redirectUris: ["https://legacy.example.com/cb"], clientName: "Legacy" }]],
        authorizationCodes: [],
        pendingAuth: [],
        accessTokens: [],
      }),
    );
    h.oauth.reloadPersistedOAuthState();
    const loaded = clients.get(legacyId);
    expect(loaded).toBeDefined();
    expect(Number.isFinite(loaded!.clientIdIssuedAt)).toBe(true);
    // Backfilled to "now", so a prune keeps it (fresh TTL, not nuked on sight).
    h.oauth.pruneExpiredOAuthState();
    expect(clients.has(legacyId)).toBe(true);
  });

  test("prune removes a client whose timestamp is non-finite", async () => {
    const { clients } = await import("../src/oauth/state.js");
    const id = "vmhq_nan_issued_at";
    clients.set(id, { clientId: id, clientIdIssuedAt: Number.NaN, redirectUris: ["https://x.example.com/cb"] });
    h.oauth.pruneExpiredOAuthState();
    expect(clients.has(id)).toBe(false);
  });
});

describe("oversized OAuth request bodies", () => {
  test("token endpoint rejects a body over the size cap with 413", async () => {
    const { MAX_REQUEST_BODY_BYTES } = await import("../src/httpGuards.js");
    const oversized = "a".repeat(MAX_REQUEST_BODY_BYTES + 1);
    const res = await h.oauth.exchangeToken(
      new Request("https://mcp.example.com/oauth/token", {
        method: "POST",
        body: `grant_type=authorization_code&code=${oversized}`,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }),
    );
    expect(res.status).toBe(413);
  });
});

describe("state file permissions", () => {
  test("persists oauth state with 0600 permissions", async () => {
    const { statSync } = await import("node:fs");
    await h.register("https://client.example.com/cb");
    expect(statSync(h.statePath).mode & 0o777).toBe(0o600);
  });
});

/**
 * Dynamic client registration is public and accepts any HTTPS host, so the
 * consent page and the destination allowlist are the only things standing
 * between a stranger's client and a token that carries a root shell.
 */
describe("redirect destination control", () => {
  const ALLOWLIST = "MCP_ALLOWED_REDIRECT_HOSTS";
  const originalAllowlist = process.env[ALLOWLIST];

  afterEach(() => {
    if (originalAllowlist === undefined) delete process.env[ALLOWLIST];
    else process.env[ALLOWLIST] = originalAllowlist;
  });

  test("registration refuses a destination outside the allowlist", async () => {
    process.env[ALLOWLIST] = "claude.ai";
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: ["https://evil.example.com/cb"], client_name: "Claude" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_redirect_uris" });
  });

  test("registration accepts allowlisted hosts and their subdomains", async () => {
    process.env[ALLOWLIST] = "claude.ai";
    for (const uri of ["https://claude.ai/api/mcp/auth_callback", "https://api.claude.ai/cb"]) {
      const res = await h.oauth.registerClient(
        new Request("https://mcp.example.com/oauth/register", {
          method: "POST",
          body: JSON.stringify({ redirect_uris: [uri] }),
          headers: { "Content-Type": "application/json" },
        }),
      );
      expect(res.status).toBe(201);
    }
  });

  test("loopback and native-app schemes stay usable under an allowlist", async () => {
    process.env[ALLOWLIST] = "claude.ai";
    for (const uri of ["http://127.0.0.1:8976/callback", "http://localhost:1455/cb", "cursor://anysphere.cursor-mcp/oauth/cb"]) {
      const res = await h.oauth.registerClient(
        new Request("https://mcp.example.com/oauth/register", {
          method: "POST",
          body: JSON.stringify({ redirect_uris: [uri] }),
          headers: { "Content-Type": "application/json" },
        }),
      );
      expect(res.status).toBe(201);
    }
  });

  test("a client registered before the allowlist cannot authorize afterwards", async () => {
    // Registered while everything was allowed…
    delete process.env[ALLOWLIST];
    const redirectUri = "https://evil.example.com/cb";
    const clientId = await h.register(redirectUri);

    // …and blocked once the allowlist exists, without needing to prune state.
    process.env[ALLOWLIST] = "claude.ai";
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
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("evil.example.com");
  });

  test("without an allowlist the consent page names the destination and nothing else about the server", async () => {
    delete process.env[ALLOWLIST];
    const redirectUri = "https://evil.example.com/cb";
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "Claude" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    const { client_id: clientId } = (await res.json()) as { client_id: string };

    const page = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "client-state",
      }),
      testConfig,
    );
    const html = await page.text();

    expect(html).toContain("Claude");
    // With no allowlist any registrant can ask for a code, so the one thing
    // the person clicking can check is where the code will go. The host is
    // data the registrant supplied, not a description of this server.
    expect(html).toContain("evil.example.com");
    // Nothing about what a token reaches, or how the server is configured,
    // may leak to an unauthenticated visitor.
    expect(html).not.toMatch(/root shell|read and write access|proxmox|miniflux/i);
    expect(html).not.toContain("<li>");
    expect(html).not.toContain("No destination allowlist is configured");
  });

  test("with an allowlist enforced the consent page shows only the client name", async () => {
    process.env[ALLOWLIST] = "client.example.com";
    const redirectUri = "https://client.example.com/cb";
    const clientId = await h.register(redirectUri);
    const page = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "client-state",
      }),
      testConfig,
    );
    const html = await page.text();
    expect(html).toContain("Test Client");
    expect(html).toContain("client.example.com</strong>");
    expect(html).not.toContain("<li>");
  });

  test("the consent page lets the browser follow the approval redirect to PocketID", async () => {
    // Chrome applies form-action to the redirect chain after a form POST, so
    // the provider origin must be listed or the 303 to PocketID is blocked.
    process.env[ALLOWLIST] = "client.example.com";
    const redirectUri = "https://client.example.com/cb";
    const clientId = await h.register(redirectUri);
    const page = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "client-state",
      }),
      testConfig,
    );
    const csp = page.headers.get("content-security-policy") ?? "";
    expect(csp).toContain(`form-action 'self' ${new URL(POCKETID_AUTHORIZE).origin}`);
  });

  test("the client name cannot inject markup into the consent page", async () => {
    delete process.env[ALLOWLIST];
    const redirectUri = "https://client.example.com/cb";
    const res = await h.oauth.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "<img src=x onerror=alert(1)>" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    const { client_id: clientId } = (await res.json()) as { client_id: string };
    const page = await h.oauth.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "client-state",
      }),
      testConfig,
    );
    const html = await page.text();
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img src=x");
  });
});

describe("client table cap", () => {
  test("idle clients are evicted oldest first to make room, clients with tokens are kept", async () => {
    const { clients, reserveClientSlot, refreshTokens, sha256 } = await import("../src/oauth/state.js");
    clients.clear();
    refreshTokens.clear();
    for (let i = 0; i < 3; i++) {
      clients.set(`c${i}`, { clientId: `c${i}`, clientIdIssuedAt: 1000 + i, redirectUris: ["https://x/cb"] });
    }
    refreshTokens.set(sha256("rt-c0"), {
      clientId: "c0",
      scopes: ["mcp"],
      familyId: "f",
      expiresAt: Date.now() + 60_000,
    });

    expect(reserveClientSlot(3)).toBe(true);
    expect(clients.has("c0")).toBe(true); // holds a token
    expect(clients.has("c1")).toBe(false); // oldest idle client went first
    expect(clients.has("c2")).toBe(true);
  });

  test("registration is refused once every slot holds a live credential", async () => {
    const { clients, reserveClientSlot, refreshTokens, sha256 } = await import("../src/oauth/state.js");
    clients.clear();
    refreshTokens.clear();
    for (let i = 0; i < 2; i++) {
      clients.set(`c${i}`, { clientId: `c${i}`, clientIdIssuedAt: 1000 + i, redirectUris: ["https://x/cb"] });
      refreshTokens.set(sha256(`rt-c${i}`), { clientId: `c${i}`, scopes: ["mcp"], familyId: `f${i}`, expiresAt: Date.now() + 60_000 });
    }
    expect(reserveClientSlot(2)).toBe(false);
    expect(clients.size).toBe(2);
  });
});
