import { describe, expect, test } from "bun:test";
import { isPrivateHost, SERVICE_REGISTRY, serviceFromRegistryEntry } from "../src/serviceRegistry.js";
import { API_CATALOGS } from "../src/apiCatalog.js";

function makeReadEnv(env: Record<string, string>) {
  return (name: string, fallback?: string): string => env[name] ?? fallback ?? "";
}

function entryFor(id: string) {
  const entry = SERVICE_REGISTRY.find((candidate) => candidate.id === id);
  if (!entry) throw new Error(`Registry entry not found: ${id}`);
  return entry;
}

describe("adguard instance", () => {
  test("adguard is disabled without ADGUARD_BASE_URL", () => {
    const service = serviceFromRegistryEntry(entryFor("adguard"), makeReadEnv({}));
    expect(service).toBeUndefined();
  });

  test("adguard builds from its own env vars", () => {
    const service = serviceFromRegistryEntry(
      entryFor("adguard"),
      makeReadEnv({
        ADGUARD_BASE_URL: "https://adguard.example.com",
        ADGUARD_USERNAME: "admin",
        ADGUARD_PASSWORD: "secret",
      }),
    );

    expect(service?.id).toBe("adguard");
    expect(service?.baseUrl).toBe("https://adguard.example.com");
    expect(service?.defaultPathPrefix).toBe("/control");
    expect(service?.auth).toEqual({
      type: "static",
      headerName: "Authorization",
      value: `Basic ${Buffer.from("admin:secret").toString("base64")}`,
    });
  });

  test("adguard sets auth none when credentials are empty", () => {
    const service = serviceFromRegistryEntry(
      entryFor("adguard"),
      makeReadEnv({
        ADGUARD_BASE_URL: "https://adguard.example.com",
      }),
    );

    expect(service?.auth).toEqual({ type: "none" });
  });

  test("adguard throws when only one credential is set", () => {
    expect(() =>
      serviceFromRegistryEntry(
        entryFor("adguard"),
        makeReadEnv({
          ADGUARD_BASE_URL: "https://adguard.example.com",
          ADGUARD_USERNAME: "admin",
        }),
      ),
    ).toThrow("ADGUARD_USERNAME and ADGUARD_PASSWORD must be configured together.");
  });

  test("adguard catalog has expected properties", () => {
    expect(API_CATALOGS.adguard.service).toBe("adguard");
    expect(API_CATALOGS.adguard.auth).toContain("ADGUARD_USERNAME");
  });
});

describe("proxmox insecure TLS", () => {
  const baseEnv = {
    PROXMOX_BASE_URL: "https://192.168.3.10:8006",
    PROXMOX_TOKEN_ID: "root@pam!mcp",
    PROXMOX_TOKEN_SECRET: "secret",
  };

  test("TLS verification stays on by default", () => {
    const service = serviceFromRegistryEntry(entryFor("proxmox"), makeReadEnv(baseEnv));
    expect(service?.insecureTls).toBe(false);
  });

  test("PROXMOX_INSECURE_TLS=true disables verification for a private host", () => {
    const service = serviceFromRegistryEntry(
      entryFor("proxmox"),
      makeReadEnv({ ...baseEnv, PROXMOX_INSECURE_TLS: "true" }),
    );
    expect(service?.insecureTls).toBe(true);
  });

  test("other services are unaffected by the flag", () => {
    const service = serviceFromRegistryEntry(
      entryFor("miniflux"),
      makeReadEnv({ MINIFLUX_BASE_URL: "https://192.168.3.10", PROXMOX_INSECURE_TLS: "true" }),
    );
    expect(service?.insecureTls).toBe(false);
  });

  test("a non-truthy value keeps verification on and invalid values throw", () => {
    const service = serviceFromRegistryEntry(
      entryFor("proxmox"),
      makeReadEnv({ ...baseEnv, PROXMOX_INSECURE_TLS: "false" }),
    );
    expect(service?.insecureTls).toBe(false);

    expect(() =>
      serviceFromRegistryEntry(
        entryFor("proxmox"),
        makeReadEnv({ ...baseEnv, PROXMOX_INSECURE_TLS: "invalid" }),
      ),
    ).toThrow("PROXMOX_INSECURE_TLS must be a boolean");
  });

  test("throws when enabled for a public host", () => {
    expect(() =>
      serviceFromRegistryEntry(
        entryFor("proxmox"),
        makeReadEnv({ ...baseEnv, PROXMOX_BASE_URL: "https://pve.example.com:8006", PROXMOX_INSECURE_TLS: "true" }),
      ),
    ).toThrow("may only be enabled for private-network hosts");
  });
});

describe("isPrivateHost", () => {
  test("accepts loopback, RFC1918, CGNAT and local names", () => {
    for (const host of [
      "localhost",
      "127.0.0.1",
      "::1",
      "10.1.2.3",
      "192.168.3.10",
      "172.16.0.1",
      "172.31.255.254",
      "169.254.1.1",
      "100.64.0.1",
      "vmhq.local",
      "pve.internal",
      "fd00::1",
    ]) {
      expect(isPrivateHost(host)).toBe(true);
    }
  });

  test("rejects public hosts and near-miss ranges", () => {
    for (const host of [
      "example.com",
      "8.8.8.8",
      "172.15.0.1",
      "172.32.0.1",
      "192.169.0.1",
      "100.63.0.1",
      "100.128.0.1",
      "2606:4700::1111",
    ]) {
      expect(isPrivateHost(host)).toBe(false);
    }
  });
});

describe("proxmox read-only token", () => {
  const baseEnv = {
    PROXMOX_BASE_URL: "https://192.168.3.10:8006",
    PROXMOX_TOKEN_ID: "root@pam!mcp",
    PROXMOX_TOKEN_SECRET: "secret",
  };

  test("is absent unless configured", () => {
    const service = serviceFromRegistryEntry(entryFor("proxmox"), makeReadEnv(baseEnv));
    expect(service?.readAuth).toBeUndefined();
  });

  test("becomes the read tier's credential when both halves are set", () => {
    const service = serviceFromRegistryEntry(
      entryFor("proxmox"),
      makeReadEnv({ ...baseEnv, PROXMOX_READ_TOKEN_ID: "mcp@pve!audit", PROXMOX_READ_TOKEN_SECRET: "ro" }),
    );
    expect(service?.readAuth).toEqual({ type: "static", headerName: "Authorization", value: "PVEAPIToken=mcp@pve!audit=ro" });
  });

  test("refuses half a token", () => {
    expect(() =>
      serviceFromRegistryEntry(entryFor("proxmox"), makeReadEnv({ ...baseEnv, PROXMOX_READ_TOKEN_ID: "mcp@pve!audit" })),
    ).toThrow("PROXMOX_READ_TOKEN_ID and PROXMOX_READ_TOKEN_SECRET must be configured together.");
  });
});

describe("telltaledns instance", () => {
  const baseEnv = {
    TELLTALEDNS_BASE_URL: "https://192.168.1.53:8053",
  };

  test("is disabled without TELLTALEDNS_BASE_URL", () => {
    const service = serviceFromRegistryEntry(entryFor("telltaledns"), makeReadEnv({}));
    expect(service).toBeUndefined();
  });

  test("builds with bearer auth, /api/v1 prefix, and system/info pingPath", () => {
    const service = serviceFromRegistryEntry(entryFor("telltaledns"), makeReadEnv(baseEnv));
    expect(service).toMatchObject({
      id: "telltaledns",
      title: "TelltaleDNS",
      baseUrl: "https://192.168.1.53:8053",
      auth: { type: "bearer", tokenEnv: "TELLTALEDNS_TOKEN" },
      defaultPathPrefix: "/api/v1",
      pingPath: "/api/v1/system/info",
      insecureTls: false,
    });
    expect(service?.readAuth).toBeUndefined();
  });

  test("uses TELLTALEDNS_READ_TOKEN for readAuth when configured", () => {
    const service = serviceFromRegistryEntry(
      entryFor("telltaledns"),
      makeReadEnv({ ...baseEnv, TELLTALEDNS_READ_TOKEN: "tt_ro_secret" }),
    );
    expect(service?.readAuth).toEqual({ type: "bearer", tokenEnv: "TELLTALEDNS_READ_TOKEN" });
  });

  test("TELLTALEDNS_INSECURE_TLS=true works on private hosts and throws on public hosts", () => {
    const privateService = serviceFromRegistryEntry(
      entryFor("telltaledns"),
      makeReadEnv({ ...baseEnv, TELLTALEDNS_INSECURE_TLS: "true" }),
    );
    expect(privateService?.insecureTls).toBe(true);

    expect(() =>
      serviceFromRegistryEntry(
        entryFor("telltaledns"),
        makeReadEnv({ TELLTALEDNS_BASE_URL: "https://dns.example.com", TELLTALEDNS_INSECURE_TLS: "true" }),
      ),
    ).toThrow("may only be enabled for private-network hosts");
  });

  test("catalog has unique operationIds, /api/v1 paths, and marks sensitive GETs destructive", () => {
    const catalog = API_CATALOGS.telltaledns;
    expect(catalog.service).toBe("telltaledns");
    expect(catalog.auth).toContain("TELLTALEDNS_TOKEN");
    expect(catalog.endpoints.length).toBeGreaterThan(50);

    const ids = new Set<string>();
    for (const endpoint of catalog.endpoints) {
      expect(ids.has(endpoint.operationId)).toBe(false);
      ids.add(endpoint.operationId);
      expect(endpoint.path.startsWith("/api/v1/")).toBe(true);
    }

    expect(catalog.endpoints.find((e) => e.operationId === "backup_download")?.destructive).toBe(true);
    expect(catalog.endpoints.find((e) => e.operationId === "support_package_map")?.destructive).toBe(true);
  });
});

describe("service enabled flags", () => {
  test("every registry entry declares its <SERVICE>_ENABLED flag", () => {
    for (const entry of SERVICE_REGISTRY) {
      expect(entry.enabledEnv).toBe(`${entry.id.toUpperCase()}_ENABLED`);
    }
  });

  test("disables a service when <SERVICE>_ENABLED is false/0/no/off even if *_BASE_URL is set", () => {
    for (const value of ["false", "FALSE", " 0 ", "no", "off"]) {
      const service = serviceFromRegistryEntry(
        entryFor("adguard"),
        makeReadEnv({
          ADGUARD_BASE_URL: "https://adguard.example.com",
          ADGUARD_USERNAME: "admin",
          ADGUARD_PASSWORD: "secret",
          ADGUARD_ENABLED: value,
        }),
      );
      expect(service).toBeUndefined();
    }
  });

  test("keeps a service enabled when <SERVICE>_ENABLED is unset, empty, or truthy", () => {
    for (const value of [undefined, "", "   ", "true", "TRUE", "1", "yes", "on"]) {
      const env: Record<string, string> = {
        ADGUARD_BASE_URL: "https://adguard.example.com",
        ...(value === undefined ? {} : { ADGUARD_ENABLED: value }),
      };
      expect(serviceFromRegistryEntry(entryFor("adguard"), makeReadEnv(env))?.id).toBe("adguard");
    }
  });

  test("treats a whitespace-only *_BASE_URL as disabled", () => {
    const service = serviceFromRegistryEntry(
      entryFor("miniflux"),
      makeReadEnv({ MINIFLUX_BASE_URL: "   " }),
    );
    expect(service).toBeUndefined();
  });

  test("skips credential and TLS validation when the service is explicitly disabled", () => {
    expect(() =>
      serviceFromRegistryEntry(
        entryFor("proxmox"),
        makeReadEnv({
          PROXMOX_BASE_URL: "https://pve.example.com:8006",
          PROXMOX_TOKEN_ID: "root@pam!mcp",
          PROXMOX_INSECURE_TLS: "true",
          PROXMOX_ENABLED: "false",
        }),
      ),
    ).not.toThrow();
  });

  test("rejects an invalid boolean value so a typo cannot silently leave a service exposed", () => {
    expect(() =>
      serviceFromRegistryEntry(
        entryFor("adguard"),
        makeReadEnv({
          ADGUARD_BASE_URL: "https://adguard.example.com",
          ADGUARD_ENABLED: "flase",
        }),
      ),
    ).toThrow("ADGUARD_ENABLED must be a boolean");
  });
});
