import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import { Client } from "ssh2";
import { log } from "./logger.js";
import { redactCommand } from "./ssh/shell.js";
import {
  isSshFailure,
  sshError,
  type ProxmoxSshConfig,
  type SshExecFailure,
  type SshExecOptions,
  type SshExecResult,
} from "./ssh/types.js";
import { knownHostKey, rememberHostKey } from "./sshKnownHosts.js";

/**
 * SSH access to the Proxmox node. Unlike every other upstream in this server,
 * this is not an HTTP API: the Proxmox REST API has no exec endpoint for LXC
 * containers (only QEMU guests expose one, through the guest agent), so running
 * commands inside a container means SSHing into the node and calling `pct exec`.
 *
 * The tools built on top of this module hand the caller a real shell on the
 * hypervisor. Scope the SSH credential itself (dedicated user, restricted
 * sudoers, forced command) if you want narrower access than "root on the node".
 *
 * Pure helpers live under ./ssh/ (types, shell/pct builders, background jobs)
 * and are re-exported here as the single public entry point.
 */
export type {
  ProxmoxSshConfig,
  SshErrorType,
  SshExecFailure,
  SshExecOptions,
  SshExecResult,
  SshExecSuccess,
} from "./ssh/types.js";
export { isSshFailure } from "./ssh/types.js";
export type { LxcListEntry } from "./ssh/shell.js";
export {
  assertShellAllowed,
  assertVmidAllowed,
  isAllowedShell,
  lxcCommand,
  nodeCommand,
  parsePctList,
  redactCommand,
  shellQuote,
} from "./ssh/shell.js";
export type { JobPaths, JobState, JobStatus } from "./ssh/jobs.js";
export {
  JOB_ID_PATTERN,
  backgroundScript,
  jobPaths,
  jobPurgeCommand,
  jobStatusScript,
  newJobId,
  parseJobStatus,
} from "./ssh/jobs.js";

/** OpenSSH-style fingerprint of a raw public host key blob. */
export function hostKeyFingerprint(key: Buffer): string {
  return `SHA256:${createHash("sha256").update(key).digest("base64").replace(/=+$/u, "")}`;
}

function normalizeFingerprint(value: string): string {
  const trimmed = value.trim();
  return trimmed.startsWith("SHA256:") ? trimmed : `SHA256:${trimmed}`;
}

type SshCredentials = { privateKey?: string; passphrase?: string; password?: string };

/**
 * Credentials are read at call time (like service tokens elsewhere) so a
 * missing key surfaces as a normalized tool error instead of a startup crash.
 */
function resolveCredentials(): SshCredentials | { missing: string } {
  const inlineKey = process.env.PROXMOX_SSH_KEY ?? "";
  const keyPath = process.env.PROXMOX_SSH_KEY_PATH ?? "";
  const password = process.env.PROXMOX_SSH_PASSWORD ?? "";
  const passphrase = process.env.PROXMOX_SSH_KEY_PASSPHRASE || undefined;

  if (inlineKey) {
    // Tolerate keys pasted into .env as a single line with escaped newlines.
    return { privateKey: inlineKey.includes("\\n") ? inlineKey.replaceAll("\\n", "\n") : inlineKey, passphrase };
  }

  if (keyPath) {
    try {
      return { privateKey: readFileSync(keyPath, "utf8"), passphrase };
    } catch (error) {
      return { missing: `PROXMOX_SSH_KEY_PATH could not be read: ${error instanceof Error ? error.message : String(error)}` };
    }
  }

  if (password) {
    return { password };
  }

  return { missing: "Set PROXMOX_SSH_KEY, PROXMOX_SSH_KEY_PATH or PROXMOX_SSH_PASSWORD to authenticate against the Proxmox node." };
}

/** Accumulates stream output up to a character budget, counting what it drops. */
function capturedStream(maxChars: number) {
  const decoder = new StringDecoder("utf8");
  let text = "";
  let dropped = 0;

  return {
    push(chunk: Buffer): void {
      const decoded = decoder.write(chunk);
      if (!decoded) return;

      const room = maxChars - text.length;
      if (room <= 0) {
        dropped += decoded.length;
        return;
      }

      if (decoded.length <= room) {
        text += decoded;
        return;
      }

      text += decoded.slice(0, room);
      dropped += decoded.length - room;
    },
    finish(): { text: string; dropped: number } {
      const rest = decoder.end();
      if (rest) {
        const room = maxChars - text.length;
        if (room > 0) text += rest.slice(0, room);
        if (rest.length > Math.max(room, 0)) dropped += rest.length - Math.max(room, 0);
      }
      return { text, dropped };
    },
  };
}

function classifyConnectionError(error: Error & { level?: string }): SshExecFailure {
  const level = error.level ?? "";

  if (level === "client-authentication") {
    return sshError("ssh_auth_failed", `SSH authentication failed: ${error.message}`);
  }

  if (level === "client-timeout") {
    return sshError("ssh_timeout", `SSH handshake timed out: ${error.message}`, true);
  }

  return sshError("ssh_connection_error", `SSH connection failed: ${error.message}`, true);
}

/** Runs a single command over a fresh SSH connection and returns its output. */
export async function runSshCommand(
  config: ProxmoxSshConfig,
  command: string,
  options: SshExecOptions = {},
): Promise<SshExecResult> {
  if (!command.trim()) {
    return sshError("invalid_request", "command must not be empty.");
  }

  const credentials = resolveCredentials();
  if ("missing" in credentials) {
    return sshError("missing_upstream_credentials", credentials.missing);
  }

  const timeoutMs = options.timeoutMs ?? config.timeoutMs;
  const maxOutputChars = options.maxOutputChars ?? config.maxOutputChars;
  const target = options.target ?? "node";
  const startedAt = performance.now();

  log("info", "ssh_exec_started", {
    service: "proxmox_ssh",
    requestId: options.requestId,
    actor: options.actor,
    host: config.host,
    target,
    command: redactCommand(command),
  });

  const result = await new Promise<SshExecResult>((resolve) => {
    const conn = new Client();
    const stdout = capturedStream(maxOutputChars);
    const stderr = capturedStream(maxOutputChars);
    let exitCode: number | null = null;
    let exitSignal: string | undefined;
    let actualFingerprint = "";
    /** Set when a previously pinned key did not match, for the error message. */
    let expectedFingerprint = "";
    let hostStoreFailed = false;
    let settled = false;

    // On timeout the connection is dropped, but the command keeps running on
    // the target. Signalling it is not an option here: ssh2 only sends a signal
    // request while the channel is still writable (lib/Channel.js), and stdin is
    // closed as soon as the command starts so anything reading from it cannot
    // hang. Verified against a real SSH server — the request never leaves.
    // A command that may outlive its timeout belongs in background: true, where
    // proxmox_job_status owns its lifecycle because the job records its pid.
    const timer = setTimeout(() => {
      settle(sshError("ssh_timeout", `SSH command exceeded ${timeoutMs}ms and was aborted.`, true));
    }, timeoutMs);

    function settle(value: SshExecResult): void {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      conn.destroy();
      resolve(value);
    }

    conn.on("error", (error: Error & { level?: string }) => {
      if (hostStoreFailed) {
        settle(sshError("ssh_host_key_store_failed", "Cannot verify or persist the SSH host key. Check PROXMOX_SSH_KNOWN_HOSTS_PATH before retrying."));
        return;
      }
      if (config.hostFingerprint && actualFingerprint && actualFingerprint !== normalizeFingerprint(config.hostFingerprint)) {
        settle(
          sshError(
            "ssh_host_key_mismatch",
            `Host key for ${config.host} is ${actualFingerprint}, expected ${normalizeFingerprint(config.hostFingerprint)}. ` +
              "Refusing to connect; update PROXMOX_SSH_HOST_FINGERPRINT only if you know why the key changed.",
          ),
        );
        return;
      }

      if (expectedFingerprint && actualFingerprint !== expectedFingerprint) {
        settle(
          sshError(
            "ssh_host_key_mismatch",
            `Host key for ${config.host} is ${actualFingerprint}, but ${expectedFingerprint} was pinned on the first connection. ` +
              "Refusing to connect. If the node's key changed for a reason you know about, remove its entry from " +
              "PROXMOX_SSH_KNOWN_HOSTS_PATH (default ./data/proxmox-known-hosts.json) so it can be pinned again.",
          ),
        );
        return;
      }

      settle(classifyConnectionError(error));
    });

    conn.on("ready", () => {
      conn.exec(command, { pty: false }, (error, stream) => {
        if (error) {
          settle(sshError("ssh_connection_error", `Failed to open SSH exec channel: ${error.message}`, true));
          return;
        }

        stream.on("data", (chunk: Buffer) => stdout.push(chunk));
        stream.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
        stream.on("exit", (code: number | null, signal?: string) => {
          exitCode = code;
          exitSignal = signal ?? undefined;
        });
        stream.on("close", (code?: number | null, signal?: string) => {
          if (code !== undefined && code !== null) exitCode = code;
          if (signal) exitSignal = signal;

          const out = stdout.finish();
          const err = stderr.finish();

          settle({
            ok: exitCode === 0,
            host: config.host,
            user: config.user,
            target,
            command,
            exitCode,
            ...(exitSignal ? { signal: exitSignal } : {}),
            stdout: out.text,
            stderr: err.text,
            ...(out.dropped || err.dropped
              ? { truncated: { stdoutDropped: out.dropped, stderrDropped: err.dropped } }
              : {}),
            durationMs: Math.round(performance.now() - startedAt),
          });
        });

        // Always close stdin so commands that read from it cannot hang.
        stream.end(options.stdin ?? "");
      });
    });

    conn.connect({
      host: config.host,
      port: config.port,
      username: config.user,
      ...credentials,
      readyTimeout: Math.min(timeoutMs, 20_000),
      keepaliveInterval: 10_000,
      hostVerifier: (key: Buffer) => {
        actualFingerprint = hostKeyFingerprint(key);

        // An explicitly configured fingerprint is the strongest statement the
        // operator can make, so it decides on its own.
        if (config.hostFingerprint) {
          return actualFingerprint === normalizeFingerprint(config.hostFingerprint);
        }

        // Otherwise trust on first use: pin whatever answered the first time
        // and require it from then on, rather than accepting any key forever.
        try {
          const pinned = knownHostKey(config.host, config.port);
          if (!pinned) {
            rememberHostKey(config.host, config.port, actualFingerprint);
            return true;
          }

          expectedFingerprint = pinned;
          return actualFingerprint === pinned;
        } catch (error) {
          hostStoreFailed = true;
          log("error", "ssh_host_key_store_failed", { host: config.host, error: error instanceof Error ? error.message : String(error) });
          return false;
        }
      },
    });
  });

  if (isSshFailure(result)) {
    log("error", "ssh_exec_failed", {
      service: "proxmox_ssh",
      requestId: options.requestId,
      actor: options.actor,
      host: config.host,
      target,
      command: redactCommand(command),
      durationMs: Math.round(performance.now() - startedAt),
      error: result.error.type,
    });
    return result;
  }

  log(result.ok ? "info" : "error", "ssh_exec_finished", {
    service: "proxmox_ssh",
    requestId: options.requestId,
    actor: options.actor,
    host: config.host,
    target,
    command: redactCommand(command),
    exitCode: result.exitCode,
    durationMs: result.durationMs,
  });

  return result;
}
