/**
 * Shared types and error constructors for Proxmox SSH access.
 *
 * Kept free of `ssh2` imports so configuration and pure command builders do
 * not pull in the SSH transport at import time.
 */

export type ProxmoxSshConfig = {
  host: string;
  port: number;
  user: string;
  /** Pinned host key fingerprint, OpenSSH style: `SHA256:<base64>`. */
  hostFingerprint?: string;
  timeoutMs: number;
  maxOutputChars: number;
  /** When set, only these container IDs may be targeted. Undefined means all. */
  allowedVmids?: number[];
  /** Wrap commands in `sudo -n` for non-root maintenance users. */
  sudo: boolean;
  /** Shell used to interpret commands inside containers. */
  containerShell: string;
  /** Directory where background jobs write their log, pid and status files. */
  jobDir: string;
  /** Days a finished job's files are kept before a later launch prunes them. 0 disables pruning. */
  jobRetentionDays: number;
};

export type SshErrorType =
  | "missing_upstream_credentials"
  | "invalid_request"
  | "ssh_timeout"
  | "ssh_auth_failed"
  | "ssh_host_key_mismatch"
  | "ssh_host_key_store_failed"
  | "ssh_connection_error";

export type SshExecOptions = {
  /** Written to the remote command's stdin, which is then closed. */
  stdin?: string;
  timeoutMs?: number;
  maxOutputChars?: number;
  /** Label used in logs and in the response, e.g. "node" or "lxc:101". */
  target?: string;
  requestId?: string;
  /** Who is running this, for the audit trail. See RequestContext in mcp.ts. */
  actor?: string;
};

export type SshExecSuccess = {
  ok: boolean;
  host: string;
  user: string;
  target: string;
  command: string;
  exitCode: number | null;
  signal?: string;
  stdout: string;
  stderr: string;
  truncated?: { stdoutDropped: number; stderrDropped: number };
  durationMs: number;
};

export type SshExecFailure = {
  error: {
    type: SshErrorType;
    service: "proxmox_ssh";
    message: string;
    retryable: boolean;
  };
};

export type SshExecResult = SshExecSuccess | SshExecFailure;

export function isSshFailure(result: SshExecResult): result is SshExecFailure {
  return "error" in result;
}

export function sshError(type: SshErrorType, message: string, retryable = false): SshExecFailure {
  return { error: { type, service: "proxmox_ssh", message, retryable } };
}
