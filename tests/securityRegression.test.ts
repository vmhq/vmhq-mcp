import { describe, expect, test } from "bun:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer, isReadOnlyUrl } from "../src/mcp.js";
import { callService } from "../src/serviceClient.js";
import type { ServiceDefinition } from "../src/services.js";
import { buildPocketIdAuthUrl, resetPocketIdDiscoveryCache } from "../src/oauth/pocketid.js";

const service: ServiceDefinition = { id: "miniflux", title: "Miniflux", baseUrl: "https://miniflux.example", auth: {type:"none"}, defaultPathPrefix:"/v1" };

describe("read policy regressions", () => {
  test("both MCP tools reject mutation variants before contacting upstream; admin still works", async () => {
    const original = globalThis.fetch;
    const requested: string[] = [];
    globalThis.fetch = (async (url: string | URL | Request) => { requested.push(String(url)); return Response.json({content:"ok"}); }) as unknown as typeof fetch;
    try {
      for (const tier of ["read", "admin"] as const) {
        const server = createMcpServer({services:[service],iconUrl:"https://example.com/icon.svg",tier});
        const client = new Client({name:"security-test",version:"1"});
        const [ct,st] = InMemoryTransport.createLinkedPair();
        await Promise.all([server.connect(st),client.connect(ct)]);
        try {
          const variants = [
            {name:"miniflux_operation",arguments:{operationId:"fetch_entry_content",pathParams:{entryID:1},query:{update_content:true}}},
            ...["/v1/entries/1/fetch-content?update_content=true", "/v1/entries/1/fetch-content?update_content=false&update_content=true", "/v1/entries/1/%66etch-content?update_content=true", "/v1/entries/2/../1/fetch-content?update_content=true"].map(path => ({name:"miniflux_request",arguments:{method:"GET",path}})),
          ];
          const before = requested.length;
          for (const request of variants) {
            const response = JSON.stringify(await client.callTool(request));
            expect(response.includes("not_available_on_read_tier")).toBe(tier === "read");
          }
          expect(requested.length - before).toBe(tier === "read" ? 0 : variants.length);
          await client.callTool({name:"miniflux_operation",arguments:{operationId:"fetch_entry_content",pathParams:{entryID:1},query:{update_content:false}}});
          expect(requested.at(-1)).toEndWith("update_content=false");
        } finally { await client.close(); await server.close(); }
      }
    } finally { globalThis.fetch = original; }
  });

  test("validates redirects before fetching and refuses unknown GET routes", async () => {
    expect(isReadOnlyUrl(service,new URL("https://miniflux.example/unknown"))).toBe(false);
    const original = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => { calls++; return new Response(null,{status:302,headers:{location:"/v1/entries/1/fetch-content?update_content=true"}}); }) as unknown as typeof fetch;
    try {
      const result = await callService(service,{method:"GET",path:"/v1/me"},{allowUrl:url=>isReadOnlyUrl(service,url)});
      expect(JSON.stringify(result)).toContain("not_available_on_read_tier");
      expect(calls).toBe(1);
    } finally { globalThis.fetch = original; }
  });
});

test("OIDC refuses a different discovery issuer and insecure endpoints", async () => {
  const original = globalThis.fetch;
  const config = {issuer:"https://id.example",clientId:"test",clientSecret:"test",scopes:["openid"]};
  try {
    for (const bad of [{issuer:"https://other.example"},{token_endpoint:"http://other.example/token"}]) {
      resetPocketIdDiscoveryCache();
      globalThis.fetch = (async () => Response.json({issuer:config.issuer,authorization_endpoint:config.issuer+"/authorize",token_endpoint:config.issuer+"/token",jwks_uri:config.issuer+"/jwks",...bad})) as unknown as typeof fetch;
      await expect(buildPocketIdAuthUrl(config,"https://mcp.example/callback",{state:"test",codeChallenge:"test"})).rejects.toThrow();
    }
  } finally { globalThis.fetch = original; resetPocketIdDiscoveryCache(); }
});

test("read-tier tools send the read-only credential and drop non-read headers", async () => {
  const original = globalThis.fetch;
  const seen: Array<{ auth: string | null; custom: string | null }> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    seen.push({ auth: headers.get("authorization"), custom: headers.get("x-custom") });
    return Response.json({ ok: true });
  }) as unknown as typeof fetch;
  const proxmox: ServiceDefinition = {
    id: "proxmox", title: "Proxmox", baseUrl: "https://pve.example:8006", defaultPathPrefix: "/api2/json",
    auth: { type: "static", headerName: "Authorization", value: "PVEAPIToken=admin" },
    readAuth: { type: "static", headerName: "Authorization", value: "PVEAPIToken=auditor" },
  };
  try {
    for (const tier of ["read", "admin"] as const) {
      const server = createMcpServer({ services: [proxmox], iconUrl: "https://example.com/icon.svg", tier });
      const client = new Client({ name: "security-test", version: "1" });
      const [ct, st] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(st), client.connect(ct)]);
      try {
        await client.callTool({ name: "proxmox_request", arguments: { method: "GET", path: "/api2/json/version", headers: { "X-Custom": "1" } } });
      } finally { await client.close(); await server.close(); }
    }
    expect(seen).toEqual([
      { auth: "PVEAPIToken=auditor", custom: null },
      { auth: "PVEAPIToken=admin", custom: "1" },
    ]);
  } finally { globalThis.fetch = original; }
});

test("telltaledns read tier enforces read-only endpoints and uses TELLTALEDNS_READ_TOKEN", async () => {
  const originalFetch = globalThis.fetch;
  const origToken = process.env.TELLTALEDNS_TOKEN;
  const origReadToken = process.env.TELLTALEDNS_READ_TOKEN;
  process.env.TELLTALEDNS_TOKEN = "tt_admin_secret";
  process.env.TELLTALEDNS_READ_TOKEN = "tt_read_secret";

  const seen: Array<{ url: string; auth: string | null }> = [];
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    seen.push({ url: String(url), auth: headers.get("authorization") });
    return Response.json({ ok: true });
  }) as unknown as typeof fetch;

  const telltale: ServiceDefinition = {
    id: "telltaledns",
    title: "TelltaleDNS",
    baseUrl: "https://dns.example",
    defaultPathPrefix: "/api/v1",
    auth: { type: "bearer", tokenEnv: "TELLTALEDNS_TOKEN" },
    readAuth: { type: "bearer", tokenEnv: "TELLTALEDNS_READ_TOKEN" },
  };

  try {
    const server = createMcpServer({ services: [telltale], iconUrl: "https://example.com/icon.svg", tier: "read" });
    const client = new Client({ name: "security-test", version: "1" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    try {
      const okRes = await client.callTool({ name: "telltaledns_operation", arguments: { operationId: "system_info" } });
      expect(okRes.isError).not.toBe(true);

      for (const blocked of [
        { name: "telltaledns_operation", arguments: { operationId: "backup_download" } },
        { name: "telltaledns_operation", arguments: { operationId: "blocking_pause", body: { minutes: 5 } } },
        { name: "telltaledns_request", arguments: { method: "GET", path: "/api/v1/backup" } },
        { name: "telltaledns_request", arguments: { method: "GET", path: "/api/v1/queries/stream" } },
      ]) {
        const res = JSON.stringify(await client.callTool(blocked));
        expect(res).toContain("not_available_on_read_tier");
      }

      expect(seen).toEqual([{ url: "https://dns.example/api/v1/system/info", auth: "Bearer tt_read_secret" }]);
    } finally {
      await client.close();
      await server.close();
    }
  } finally {
    globalThis.fetch = originalFetch;
    if (origToken === undefined) delete process.env.TELLTALEDNS_TOKEN;
    else process.env.TELLTALEDNS_TOKEN = origToken;
    if (origReadToken === undefined) delete process.env.TELLTALEDNS_READ_TOKEN;
    else process.env.TELLTALEDNS_READ_TOKEN = origReadToken;
  }
});
