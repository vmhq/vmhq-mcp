import { afterAll, beforeAll, beforeEach, expect } from "bun:test";
import { createHash } from "node:crypto";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey, type JWK } from "jose";

export type OAuthModule = typeof import("../../src/oauth.js");

export type IdTokenOverride = {
  claims?: Record<string, unknown>;
  issuer?: string;
  audience?: string;
  expSecondsFromNow?: number;
  signWithWrongKey?: boolean;
  omit?: boolean;
};

export type TokenResponse = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  scope: string;
};

export const POCKETID_ISSUER = "https://id.example.com";
export const POCKETID_AUTHORIZE = `${POCKETID_ISSUER}/authorize`;
export const POCKETID_TOKEN = `${POCKETID_ISSUER}/token`;
export const POCKETID_JWKS = `${POCKETID_ISSUER}/jwks`;
export const POCKETID_CLIENT_ID = "mcp-client";

const DEFAULT_CLAIMS = {
  sub: "user-123",
  email: "vicente@example.com",
  email_verified: true,
  name: "Vicente",
};

export const testConfig = {
  publicUrl: "https://mcp.example.com",
  pocketId: {
    issuer: POCKETID_ISSUER,
    clientId: POCKETID_CLIENT_ID,
    clientSecret: "mcp-secret",
    scopes: ["openid", "profile", "email"],
  },
};

export function s256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

export function formRequest(url: string, fields: Record<string, string>): Request {
  return new Request(url, {
    method: "POST",
    body: new URLSearchParams(fields),
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  });
}

export function authorizeRequest(fields: Record<string, string>): Request {
  const u = new URL("https://mcp.example.com/oauth/authorize");
  for (const [k, v] of Object.entries(fields)) u.searchParams.set(k, v);
  return new Request(u.toString());
}

export function redirectUrlFromSuccessPage(html: string): string {
  const match = html.match(/content="0;url=([^"]+)"/);
  if (!match) throw new Error("success page missing redirect URL");
  return match[1]!.replace(/&amp;/g, "&");
}

/**
 * Sets up an isolated PocketID OIDC mock + persisted OAuth state file for an
 * OAuth test file, registering `beforeAll`, `beforeEach`, and `afterAll` hooks.
 */
export function setupOAuthTestSuite(stateFileName: string) {
  const statePath = join(import.meta.dir, "..", stateFileName);
  let oauthModule: OAuthModule;
  let signingKeys: { privateKey: CryptoKey; publicJwk: JWK };
  let attackerKeys: { privateKey: CryptoKey; publicJwk: JWK };
  let idTokenOverride: IdTokenOverride | undefined;
  let pocketIdTokenShouldFail = false;
  let prevStatePath: string | undefined;
  let originalFetch: typeof globalThis.fetch;
  const consentCookies = new Map<string, string>();

  async function makeIdToken(): Promise<string> {
    const o = idTokenOverride ?? {};
    const key = o.signWithWrongKey ? attackerKeys.privateKey : signingKeys.privateKey;
    return new SignJWT({ ...DEFAULT_CLAIMS, ...(o.claims ?? {}) })
      .setProtectedHeader({ alg: "RS256" })
      .setIssuer(o.issuer ?? POCKETID_ISSUER)
      .setAudience(o.audience ?? POCKETID_CLIENT_ID)
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + (o.expSecondsFromNow ?? 3600))
      .sign(key);
  }

  function installPocketIdMock(): void {
    // @ts-expect-error - test stub matches the subset of fetch we use
    globalThis.fetch = async (input: string | URL | Request): Promise<Response> => {
      const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (urlStr.endsWith("/.well-known/openid-configuration")) {
        return Response.json({
          issuer: POCKETID_ISSUER,
          authorization_endpoint: POCKETID_AUTHORIZE,
          token_endpoint: POCKETID_TOKEN,
          jwks_uri: POCKETID_JWKS,
        });
      }
      if (urlStr === POCKETID_JWKS) {
        return Response.json({ keys: [{ ...signingKeys.publicJwk, alg: "RS256", use: "sig" }] });
      }
      if (urlStr === POCKETID_TOKEN) {
        if (pocketIdTokenShouldFail) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }
        return Response.json({
          access_token: "pocket-access",
          token_type: "Bearer",
          ...(idTokenOverride?.omit ? {} : { id_token: await makeIdToken() }),
        });
      }
      throw new Error(`unexpected fetch in test: ${urlStr}`);
    };
  }

  beforeAll(async () => {
    const [real, attacker] = await Promise.all([
      generateKeyPair("RS256", { extractable: true }),
      generateKeyPair("RS256", { extractable: true }),
    ]);
    signingKeys = { privateKey: real.privateKey, publicJwk: await exportJWK(real.publicKey) };
    attackerKeys = { privateKey: attacker.privateKey, publicJwk: await exportJWK(attacker.publicKey) };

    originalFetch = globalThis.fetch;
    prevStatePath = process.env.MCP_OAUTH_STATE_PATH;
    rmSync(statePath, { force: true });
    process.env.MCP_LOG_LEVEL = "silent";
    process.env.MCP_OAUTH_STATE_PATH = statePath;
    installPocketIdMock();
    oauthModule = await import("../../src/oauth.js");
    oauthModule.reloadPersistedOAuthState();
  });

  beforeEach(() => {
    pocketIdTokenShouldFail = false;
    idTokenOverride = undefined;
    oauthModule.resetPocketIdDiscoveryCache();
  });

  afterAll(() => {
    globalThis.fetch = originalFetch;
    if (prevStatePath === undefined) delete process.env.MCP_OAUTH_STATE_PATH;
    else process.env.MCP_OAUTH_STATE_PATH = prevStatePath;
    rmSync(statePath, { force: true });
    rmSync(`${statePath}.tmp`, { force: true });
  });

  async function register(redirectUri: string): Promise<string> {
    const res = await oauthModule.registerClient(
      new Request("https://mcp.example.com/oauth/register", {
        method: "POST",
        body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "Test Client" }),
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { client_id: string };
    return body.client_id;
  }

  /** Extract the PocketID sign-in URL from the intermediate consent page. */
  async function pocketIdUrlFromConsentPage(html: string, response: Response): Promise<string> {
    const txn = html.match(/name="transaction" value="([^"]+)"/)![1]!;
    const cookie = response.headers.get("set-cookie")!.split(";")[0]!;
    consentCookies.set(txn, cookie);
    const approved = await oauthModule.approveAuthorize(
      new Request("https://mcp.example.com/oauth/authorize", {
        method: "POST",
        headers: { origin: "https://mcp.example.com", cookie },
        body: new URLSearchParams({ transaction: txn }),
      }),
      testConfig,
    );
    expect(approved.status).toBe(303);
    return approved.headers.get("location")!;
  }

  /**
   * Drive the full bridge flow: GET /oauth/authorize → PocketID redirect →
   * GET /oauth/callback → MCP authorization code. Returns the issued MCP code.
   */
  async function authorizeViaPocketId(opts: {
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    state?: string;
    scope?: string;
    resource?: string;
  }): Promise<{ code: string; finalState: string | null }> {
    const fields: Record<string, string> = {
      client_id: opts.clientId,
      redirect_uri: opts.redirectUri,
      code_challenge: opts.codeChallenge,
      code_challenge_method: "S256",
      state: opts.state ?? "abc",
    };
    if (opts.scope) fields.scope = opts.scope;
    if (opts.resource) fields.resource = opts.resource;

    const beginRes = await oauthModule.beginAuthorize(authorizeRequest(fields), testConfig);
    expect(beginRes.status).toBe(200);
    const pocketIdUrl = await pocketIdUrlFromConsentPage(await beginRes.text(), beginRes);
    expect(pocketIdUrl).toContain(POCKETID_AUTHORIZE);
    const txn = new URL(pocketIdUrl).searchParams.get("state")!;
    expect(txn).toBeTruthy();

    const cbRes = await oauthModule.oauthCallback(
      new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`, {
        headers: { cookie: consentCookies.get(txn) ?? "" },
      }),
      testConfig,
    );
    expect(cbRes.status).toBe(200);
    const finalUrl = new URL(redirectUrlFromSuccessPage(await cbRes.text()));
    return { code: finalUrl.searchParams.get("code")!, finalState: finalUrl.searchParams.get("state") };
  }

  /** Full authorize → token exchange flow. */
  async function fullFlow(opts: {
    redirectUri: string;
    tokenRedirectUri?: string;
    verifier?: string;
    scope?: string;
    resource?: string;
  }) {
    const clientId = await register(opts.redirectUri);
    const verifier = opts.verifier ?? "correct-horse-battery-staple";
    const challenge = s256(verifier);

    const { code } = await authorizeViaPocketId({
      clientId,
      redirectUri: opts.redirectUri,
      codeChallenge: challenge,
      scope: opts.scope,
      resource: opts.resource,
    });
    expect(code).toBeTruthy();

    const tokenFields: Record<string, string> = {
      grant_type: "authorization_code",
      code,
      redirect_uri: opts.tokenRedirectUri ?? opts.redirectUri,
      client_id: clientId,
      code_verifier: verifier,
    };
    if (opts.resource) tokenFields.resource = opts.resource;

    const tokenRes = await oauthModule.exchangeToken(
      formRequest("https://mcp.example.com/oauth/token", tokenFields),
    );
    return { tokenRes, clientId, code };
  }

  async function fullFlowTokens(): Promise<TokenResponse> {
    const { tokenRes } = await fullFlow({ redirectUri: "https://client.example.com/cb" });
    expect(tokenRes.status).toBe(200);
    return (await tokenRes.json()) as TokenResponse;
  }

  async function fullFlowAccessToken(): Promise<string> {
    return (await fullFlowTokens()).access_token;
  }

  async function fullFlowSession(): Promise<TokenResponse & { clientId: string }> {
    const { tokenRes, clientId } = await fullFlow({ redirectUri: "https://client.example.com/cb" });
    expect(tokenRes.status).toBe(200);
    return { ...((await tokenRes.json()) as TokenResponse), clientId };
  }

  function postToken(fields: Record<string, string>): Promise<Response> {
    return oauthModule.exchangeToken(formRequest("https://mcp.example.com/oauth/token", fields));
  }

  async function refresh(refreshToken: string, clientId: string): Promise<TokenResponse> {
    const res = await postToken({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId });
    expect(res.status).toBe(200);
    return (await res.json()) as TokenResponse;
  }

  async function callbackFails(): Promise<string> {
    const redirectUri = "https://client.example.com/cb";
    const clientId = await register(redirectUri);
    const beginRes = await oauthModule.beginAuthorize(
      authorizeRequest({
        client_id: clientId,
        redirect_uri: redirectUri,
        code_challenge: s256("v"),
        code_challenge_method: "S256",
        state: "abc",
      }),
      testConfig,
    );
    const txn = new URL(await pocketIdUrlFromConsentPage(await beginRes.text(), beginRes)).searchParams.get("state")!;
    const cbRes = await oauthModule.oauthCallback(
      new Request(`https://mcp.example.com/oauth/callback?code=pocket-code&state=${txn}`, {
        headers: { cookie: consentCookies.get(txn) ?? "" },
      }),
      testConfig,
    );
    expect(cbRes.status).toBe(400);
    return cbRes.text();
  }

  return {
    get oauth(): OAuthModule {
      return oauthModule;
    },
    statePath,
    consentCookies,
    setIdTokenOverride(override: IdTokenOverride | undefined) {
      idTokenOverride = override;
    },
    setPocketIdTokenShouldFail(shouldFail: boolean) {
      pocketIdTokenShouldFail = shouldFail;
    },
    register,
    pocketIdUrlFromConsentPage,
    authorizeViaPocketId,
    fullFlow,
    fullFlowTokens,
    fullFlowAccessToken,
    fullFlowSession,
    postToken,
    refresh,
    callbackFails,
  };
}
