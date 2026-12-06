import { afterEach, describe, expect, test } from "bun:test";
import { loadConfig, loadProxmoxSshConfig } from "../src/config.js";

const original = process.env.MCP_ACCESS_TOKEN;
afterEach(() => {
  if (original === undefined) delete process.env.MCP_ACCESS_TOKEN;
  else process.env.MCP_ACCESS_TOKEN = original;
});

describe("MCP_ACCESS_TOKEN strength", () => {
  test("rejects tokens shorter than 32 characters", () => {
    process.env.MCP_ACCESS_TOKEN = "change-me";
    expect(() => loadConfig()).toThrow("MCP_ACCESS_TOKEN");
  });

  test("accepts a 48-character token", () => {
    process.env.MCP_ACCESS_TOKEN = "x".repeat(48);
    expect(() => loadConfig()).not.toThrow();
  });
});

const SSH_ENV_VARS = [
  "PROXMOX_SSH_ENABLED",
  "PROXMOX_SSH_HOST",
  "PROXMOX_SSH_PORT",
  "PROXMOX_SSH_USER",
  "PROXMOX_SSH_HOST_FINGERPRINT",
  "PROXMOX_SSH_ALLOWED_VMIDS",
  "PROXMOX_SSH_SUDO",
  "PROXMOX_SSH_CONTAINER_SHELL",
  "PROXMOX_SSH_JOB_DIR",
  "PROXMOX_SSH_JOB_RETENTION_DAYS",
] as const;

afterEach(() => {
  for (const name of SSH_ENV_VARS) delete process.env[name];
});

describe("loadProxmoxSshConfig", () => {
  test("stays disabled until PROXMOX_SSH_HOST is set", () => {
    expect(loadProxmoxSshConfig()).toBeUndefined();
  });

  test("applies maintenance-friendly defaults for a private node", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    expect(loadProxmoxSshConfig()).toEqual({
      host: "192.168.1.10",
      port: 22,
      user: "root",
      hostFingerprint: undefined,
      timeoutMs: 120_000,
      maxOutputChars: 30_000,
      allowedVmids: undefined,
      sudo: false,
      containerShell: "/bin/sh",
      jobDir: "/var/log/vmhq-mcp",
      jobRetentionDays: 30,
    });
  });

  test("tolerates surrounding whitespace and an empty value on the container shell", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    for (const [raw, expected] of [["  /bin/bash  ", "/bin/bash"], ["", "/bin/sh"], ["   ", "/bin/sh"]] as const) {
      process.env.PROXMOX_SSH_CONTAINER_SHELL = raw;
      expect(loadProxmoxSshConfig()?.containerShell).toBe(expected);
    }
  });

  test("rejects a container shell that could break out of the pct exec command", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    for (const shell of ["/bin/sh -c 'id' #", "sh", "/bin/sh; id", "/bin/sh && id"]) {
      process.env.PROXMOX_SSH_CONTAINER_SHELL = shell;
      expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_CONTAINER_SHELL");
    }
  });

  test("reads port, user, sudo, shell and the container allowlist", () => {
    process.env.PROXMOX_SSH_HOST = "pve.local";
    process.env.PROXMOX_SSH_PORT = "2222";
    process.env.PROXMOX_SSH_USER = "mcp";
    process.env.PROXMOX_SSH_SUDO = "true";
    process.env.PROXMOX_SSH_CONTAINER_SHELL = "/bin/bash";
    process.env.PROXMOX_SSH_ALLOWED_VMIDS = "101, 102 ,103";
    process.env.PROXMOX_SSH_JOB_DIR = "/srv/vmhq-jobs";
    process.env.PROXMOX_SSH_JOB_RETENTION_DAYS = "7";

    const config = loadProxmoxSshConfig();
    expect(config).toMatchObject({
      host: "pve.local",
      port: 2222,
      user: "mcp",
      sudo: true,
      containerShell: "/bin/bash",
      allowedVmids: [101, 102, 103],
      jobDir: "/srv/vmhq-jobs",
      jobRetentionDays: 7,
    });
  });

  test("allows PROXMOX_SSH_JOB_RETENTION_DAYS=0 to disable pruning and rejects negative values", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    process.env.PROXMOX_SSH_JOB_RETENTION_DAYS = "0";
    expect(loadProxmoxSshConfig()?.jobRetentionDays).toBe(0);

    process.env.PROXMOX_SSH_JOB_RETENTION_DAYS = "-1";
    expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_JOB_RETENTION_DAYS");
  });

  test("rejects a malformed container allowlist", () => {
    process.env.PROXMOX_SSH_HOST = "pve.local";
    process.env.PROXMOX_SSH_ALLOWED_VMIDS = "101,not-a-vmid";
    expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_ALLOWED_VMIDS");
  });

  test("treats a single-label hostname as a local node", () => {
    process.env.PROXMOX_SSH_HOST = "pve";
    expect(loadProxmoxSshConfig()?.host).toBe("pve");
  });

  test("requires a pinned host key for a public node", () => {
    process.env.PROXMOX_SSH_HOST = "pve.example.com";
    expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_HOST_FINGERPRINT");

    process.env.PROXMOX_SSH_HOST_FINGERPRINT = "SHA256:abc";
    expect(loadProxmoxSshConfig()?.hostFingerprint).toBe("SHA256:abc");
  });

  test("stays disabled when PROXMOX_SSH_ENABLED is false even if PROXMOX_SSH_HOST is set", () => {
    process.env.PROXMOX_SSH_HOST = "pve.example.com";
    for (const value of ["false", "0", "no", "off"]) {
      process.env.PROXMOX_SSH_ENABLED = value;
      expect(loadProxmoxSshConfig()).toBeUndefined();
    }

    process.env.PROXMOX_SSH_ENABLED = "true";
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    expect(loadProxmoxSshConfig()?.host).toBe("192.168.1.10");
  });

  test("rejects an invalid PROXMOX_SSH_ENABLED value", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    process.env.PROXMOX_SSH_ENABLED = "disabled";
    expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_ENABLED must be a boolean");
  });

  test("parses PROXMOX_SSH_SUDO with unified boolean rules and rejects invalid values", () => {
    process.env.PROXMOX_SSH_HOST = "192.168.1.10";
    for (const truthy of ["true", "1", "yes", "on"]) {
      process.env.PROXMOX_SSH_SUDO = truthy;
      expect(loadProxmoxSshConfig()?.sudo).toBe(true);
    }
    for (const falsy of ["false", "0", "no", "off", ""]) {
      process.env.PROXMOX_SSH_SUDO = falsy;
      expect(loadProxmoxSshConfig()?.sudo).toBe(false);
    }
    process.env.PROXMOX_SSH_SUDO = "maybe";
    expect(() => loadProxmoxSshConfig()).toThrow("PROXMOX_SSH_SUDO must be a boolean");
  });
});

/**
 * The client secret and the id_token both travel over the issuer connection,
 * so a public issuer reached over cleartext hands them to the network.
 */
describe("POCKETID_ISSUER transport", () => {
  const VARS = ["POCKETID_ISSUER", "POCKETID_CLIENT_ID", "POCKETID_CLIENT_SECRET", "MCP_PUBLIC_URL"] as const;

  afterEach(() => {
    for (const name of VARS) delete process.env[name];
  });

  function withIssuer(issuer: string): void {
    process.env.MCP_ACCESS_TOKEN = "x".repeat(48);
    process.env.MCP_PUBLIC_URL = "https://mcp.example.com";
    process.env.POCKETID_ISSUER = issuer;
    process.env.POCKETID_CLIENT_ID = "mcp";
    process.env.POCKETID_CLIENT_SECRET = "secret";
  }

  test("refuses a public issuer over http", () => {
    withIssuer("http://id.example.com");
    expect(() => loadConfig()).toThrow("POCKETID_ISSUER must use https");
  });

  test("allows http for a private host, matching the TLS carve-out", () => {
    for (const issuer of ["http://192.168.1.50:9000", "http://id.local", "http://localhost:8080"]) {
      withIssuer(issuer);
      expect(() => loadConfig()).not.toThrow();
    }
  });

  test("accepts https", () => {
    withIssuer("https://id.example.com");
    expect(() => loadConfig()).not.toThrow();
  });

  test("rejects an issuer that is not a URL at all", () => {
    withIssuer("not-a-url");
    expect(() => loadConfig()).toThrow("not a valid URL");
  });
});

describe("MCP_PUBLIC_URL with PocketID", () => {
  const VARS = ["POCKETID_ISSUER", "POCKETID_CLIENT_ID", "POCKETID_CLIENT_SECRET", "MCP_PUBLIC_URL"] as const;
  afterEach(() => {
    for (const name of VARS) delete process.env[name];
  });

  test("is required, because tokens are bound to the endpoints it names", () => {
    process.env.MCP_ACCESS_TOKEN = "x".repeat(48);
    process.env.POCKETID_ISSUER = "https://id.example.com";
    process.env.POCKETID_CLIENT_ID = "mcp";
    process.env.POCKETID_CLIENT_SECRET = "secret";
    expect(() => loadConfig()).toThrow("MCP_PUBLIC_URL is required");
    process.env.MCP_PUBLIC_URL = "https://mcp.example.com///";
    expect(loadConfig().publicUrl).toBe("https://mcp.example.com");
  });
});

describe("MCP_STATIC_TOKEN_TIER", () => {
  afterEach(() => {
    delete process.env.MCP_STATIC_TOKEN_TIER;
  });

  test("defaults to the read endpoint", () => {
    process.env.MCP_ACCESS_TOKEN = "x".repeat(48);
    expect(loadConfig().staticTokenTier).toBe("read");
  });

  test("off makes MCP_ACCESS_TOKEN optional and leaves nothing to compare against", () => {
    delete process.env.MCP_ACCESS_TOKEN;
    process.env.MCP_STATIC_TOKEN_TIER = "off";
    const config = loadConfig();
    expect(config.staticTokenTier).toBe("off");
    expect(config.accessToken).toBe("");
  });

  test("admin and read still require a strong token", () => {
    delete process.env.MCP_ACCESS_TOKEN;
    for (const tier of ["admin", "read"]) {
      process.env.MCP_STATIC_TOKEN_TIER = tier;
      expect(() => loadConfig()).toThrow("MCP_ACCESS_TOKEN");
    }
  });

  test("rejects an unknown value", () => {
    process.env.MCP_ACCESS_TOKEN = "x".repeat(48);
    process.env.MCP_STATIC_TOKEN_TIER = "root";
    expect(() => loadConfig()).toThrow("MCP_STATIC_TOKEN_TIER");
  });
});
