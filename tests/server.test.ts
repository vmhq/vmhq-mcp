import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import type { AppConfig } from "../src/config.js";
import { reloadPersistedOAuthState } from "../src/oauth.js";
import { createFetchHandler } from "../src/server.js";

const statePath = join(import.meta.dir, ".server-test-state.json");
const TOKEN = "t".repeat(48);

function makeConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  return {
    port: 3010,
    publicUrl: "https://mcp.example.com",
    iconUrl: "https://mcp.example.com/icon.svg",
    accessToken: TOKEN,
    staticTokenTier: "admin",
    upstreamTimeoutMs: 30_000,
    services: [
      {
        id: "searxng",
        title: "SearXNG",
        baseUrl: "http://searxng.invalid",
        auth: { type: "none" },
        defaultPathPrefix: "/",
      },
    ],
    allowedHosts: [],
    ...overrides,
  };
}

let prevStatePath: string | undefined;

beforeAll(() => {
  process.env.MCP_LOG_LEVEL = "silent";
  prevStatePath = process.env.MCP_OAUTH_STATE_PATH;
  rmSync(statePath, { force: true });
  process.env.MCP_OAUTH_STATE_PATH = statePath;
  reloadPersistedOAuthState();
});

afterAll(() => {
  if (prevStatePath === undefined) delete process.env.MCP_OAUTH_STATE_PATH;
  else process.env.MCP_OAUTH_STATE_PATH = prevStatePath;
  rmSync(statePath, { force: true });
  rmSync(`${statePath}.tmp`, { force: true });
});

describe("createFetchHandler (in-process HTTP routing)", () => {
  test("serves /health and /icon.svg with security headers and HSTS only on https publicUrl", async () => {
    const httpsHandler = createFetchHandler(makeConfig(), { iconSvg: "<svg/>" });
    const healthRes = await httpsHandler(new Request("https://mcp.example.com/health"), { socketIp: "10.0.0.1" });
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get("Strict-Transport-Security")).toContain("max-age=31536000");
    expect(healthRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await healthRes.json()).toEqual({
      status: "ok",
      name: "vmhq-mcp",
      mcpUrl: "https://mcp.example.com/mcp",
      mcpReadUrl: "https://mcp.example.com/mcp/read",
      iconUrl: "https://mcp.example.com/icon.svg",
    });

    const iconRes = await httpsHandler(new Request("https://mcp.example.com/icon.svg"), { socketIp: "10.0.0.1" });
    expect(iconRes.status).toBe(200);
    expect(iconRes.headers.get("Content-Type")).toBe("image/svg+xml");
    expect(iconRes.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await iconRes.text()).toBe("<svg/>");

    const httpHandler = createFetchHandler(makeConfig({ publicUrl: "http://localhost:3010" }));
    const httpHealth = await httpHandler(new Request("http://localhost:3010/health"), { socketIp: "10.0.0.1" });
    expect(httpHealth.headers.get("Strict-Transport-Security")).toBeNull();
  });

  test("serves RFC 9728 protected-resource metadata per MCP endpoint and 404s unknown subpaths", async () => {
    const handler = createFetchHandler(makeConfig());

    const adminMeta = await handler(new Request("https://mcp.example.com/.well-known/oauth-protected-resource"));
    expect(adminMeta.status).toBe(200);
    expect((await adminMeta.json()) as Record<string, unknown>).toMatchObject({
      resource: "https://mcp.example.com/mcp",
    });

    const readMeta = await handler(new Request("https://mcp.example.com/.well-known/oauth-protected-resource/mcp/read"));
    expect(readMeta.status).toBe(200);
    expect((await readMeta.json()) as Record<string, unknown>).toMatchObject({
      resource: "https://mcp.example.com/mcp/read",
    });

    const unknownMeta = await handler(new Request("https://mcp.example.com/.well-known/oauth-protected-resource/mcp/nope"));
    expect(unknownMeta.status).toBe(404);
  });

  test("handles CORS preflight differently for OAuth discovery vs /mcp", async () => {
    const defaultHandler = createFetchHandler(makeConfig({ corsOrigin: undefined }));
    const oauthPre = await defaultHandler(new Request("https://mcp.example.com/oauth/token", { method: "OPTIONS" }));
    expect(oauthPre.status).toBe(204);
    expect(oauthPre.headers.get("Access-Control-Allow-Origin")).toBe("*");

    const mcpPreUnset = await defaultHandler(new Request("https://mcp.example.com/mcp", { method: "OPTIONS" }));
    expect(mcpPreUnset.status).toBe(204);
    expect(mcpPreUnset.headers.get("Access-Control-Allow-Origin")).toBeNull();

    const pinnedHandler = createFetchHandler(makeConfig({ corsOrigin: "https://claude.ai" }));
    const mcpPrePinned = await pinnedHandler(new Request("https://mcp.example.com/mcp", { method: "OPTIONS" }));
    expect(mcpPrePinned.status).toBe(204);
    expect(mcpPrePinned.headers.get("Access-Control-Allow-Origin")).toBe("https://claude.ai");
  });

  test("protects /openapi.json and /docs behind admin auth", async () => {
    const readOnlyStatic = createFetchHandler(makeConfig({ staticTokenTier: "read" }));
    const denied = await readOnlyStatic(
      new Request("https://mcp.example.com/openapi.json", { headers: { Authorization: `Bearer ${TOKEN}` } }),
      { socketIp: "10.0.0.2" },
    );
    expect(denied.status).toBe(401);

    const adminStatic = createFetchHandler(makeConfig({ staticTokenTier: "admin" }));
    const specRes = await adminStatic(
      new Request("https://mcp.example.com/openapi.json", { headers: { Authorization: `Bearer ${TOKEN}` } }),
      { socketIp: "10.0.0.3" },
    );
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as { openapi: string; paths: Record<string, unknown> };
    expect(spec.openapi).toBe("3.0.3");
    expect(Object.keys(spec.paths).some((path) => path.startsWith("/searxng/"))).toBe(true);

    const docsRes = await adminStatic(
      new Request("https://mcp.example.com/docs", { headers: { Authorization: `Bearer ${TOKEN}` } }),
      { socketIp: "10.0.0.3" },
    );
    expect(docsRes.status).toBe(200);
    expect(docsRes.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    expect(await docsRes.text()).toContain("https://mcp.example.com/openapi.json");
  });

  test("rejects empty bearer tokens when staticTokenTier is off", async () => {
    const handler = createFetchHandler(makeConfig({ staticTokenTier: "off", accessToken: "" }));
    const res = await handler(
      new Request("https://mcp.example.com/mcp/read", {
        method: "POST",
        headers: { Authorization: "Bearer " },
        body: "{}",
      }),
      { socketIp: "10.0.0.4" },
    );
    expect(res.status).toBe(401);
  });
});
