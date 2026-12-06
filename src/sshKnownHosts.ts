/**
 * Trust-on-first-use pinning for the Proxmox node's SSH host key.
 *
 * `PROXMOX_SSH_HOST_FINGERPRINT` is only required when the node is public, so a
 * node on a private network was reached with no host verification at all: the
 * connection that carries a root shell would accept whatever key answered.
 * Requiring the fingerprint everywhere would mean the server refuses to start
 * until an operator runs ssh-keyscan, so instead the first connection records
 * the key it saw and every later one has to match it — the same bargain ssh
 * itself makes with known_hosts.
 *
 * An explicitly configured fingerprint always wins over what is recorded here.
 */
import { readFileSync } from "node:fs";
import { writeJsonAtomic } from "./atomicFile.js";
import { log } from "./logger.js";

type KnownHostEntry = { fingerprint: string; firstSeenAt: string };

function storePath(): string {
  return process.env.PROXMOX_SSH_KNOWN_HOSTS_PATH ?? "./data/proxmox-known-hosts.json";
}

export function hostKeyFor(host: string, port: number): string {
  return `${host}:${port}`;
}

function readStore(): Record<string, KnownHostEntry> {
  try {
    const parsed = JSON.parse(readFileSync(storePath(), "utf-8")) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const entry of Object.values(parsed)) {
        if (!entry || typeof entry !== "object" || typeof entry.fingerprint !== "string" || !entry.fingerprint.startsWith("SHA256:") || !entry.fingerprint.slice(7)) {
          throw new Error("Invalid SSH known-hosts entry.");
        }
      }
      return parsed as Record<string, KnownHostEntry>;
    }
    throw new Error("Invalid SSH known-hosts store.");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  return {};
}

/** The fingerprint recorded for this host, if it has been seen before. */
export function knownHostKey(host: string, port: number): string | undefined {
  return readStore()[hostKeyFor(host, port)]?.fingerprint;
}

/**
 * Records the fingerprint seen on a first connection. Written atomically at
 * 0600, mirroring how the OAuth state file is persisted.
 *
 * Read/parse/write failures propagate to the host verifier, which refuses the
 * connection. Only a missing file permits first-use enrollment.
 */
export function rememberHostKey(host: string, port: number, fingerprint: string): void {
  const path = storePath();
  try {
    const store = readStore();
    store[hostKeyFor(host, port)] = { fingerprint, firstSeenAt: new Date().toISOString() };
    writeJsonAtomic(path, store, { pretty: true });

    log("info", "ssh_host_key_pinned", { host, port, fingerprint, path });
  } catch (error) {
    log("error", "ssh_host_key_pin_failed", {
      host,
      port,
      path,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
}

/** Drops a recorded fingerprint, for when a host key legitimately changed. */
export function forgetHostKey(host: string, port: number): void {
  const path = storePath();
  try {
    const store = readStore();
    delete store[hostKeyFor(host, port)];
    writeJsonAtomic(path, store, { pretty: true });
  } catch (error) {
    log("error", "ssh_host_key_forget_failed", {
      host,
      port,
      error: error instanceof Error ? error.message : String(error),
    });
  }
}
