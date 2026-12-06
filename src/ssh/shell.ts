/**
 * Pure shell quoting, interpreter validation, audit-log redaction, and Proxmox
 * `pct` command/output helpers. No SSH transport or filesystem side effects.
 */
import type { ProxmoxSshConfig } from "./types.js";

/**
 * Single-quotes a value for POSIX shells, so a command assembled here can never
 * be broken out of by its arguments. `'` is closed, escaped and reopened.
 */
export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

/**
 * Shells accepted for `pct exec` and for the background-job launcher. The shell
 * is the one token in those commands that cannot be quoted away as a single
 * argument list entry without changing its meaning for the operator, so it is
 * restricted to a plain absolute path: no spaces, no shell metacharacters, no
 * relative lookups. Without this a caller-supplied `shell` would be spliced
 * into the node-level command and escape the container entirely, taking
 * PROXMOX_SSH_ALLOWED_VMIDS with it.
 */
const SHELL_PATTERN = /^\/[A-Za-z0-9_.\-\/]{1,127}$/u;

export function isAllowedShell(value: string): boolean {
  return SHELL_PATTERN.test(value);
}

/** Validates a caller-supplied shell, mirroring assertVmidAllowed(). */
export function assertShellAllowed(shell: string | undefined): string | undefined {
  if (shell === undefined) return undefined;
  if (!isAllowedShell(shell)) {
    return "shell must be an absolute path to an interpreter, for example /bin/bash.";
  }
  return undefined;
}

/**
 * Resolves the shell to use and refuses anything the tool layer should already
 * have rejected. Throwing here keeps the command builders safe on their own,
 * so a future call site cannot reintroduce the injection by forgetting the
 * assertShellAllowed() check.
 */
export function resolveShell(fallback: string, shell?: string): string {
  const candidate = shell || fallback;
  if (!isAllowedShell(candidate)) {
    throw new Error(`Refusing to build a command with an unsafe shell: ${candidate}`);
  }
  return candidate;
}

/**
 * Patterns whose value is replaced before a command reaches the logs. Commands
 * are logged so the audit trail says what was run, but a maintenance one-liner
 * routinely carries a secret on its argv (`mysql -pSECRET`, `curl -H "Authorization: …"`).
 *
 * This is a reduction in exposure, not a guarantee: a secret in a shape not
 * listed here still gets through. Prefer passing secrets on stdin, which is
 * never logged.
 */
const SECRET_PATTERNS: Array<[RegExp, string]> = [
  // A value is a quoted string or a run of non-space, non-quote characters.
  // Excluding quotes matters: a matcher that swallowed the closing quote left
  // the rest of the command open to the next pattern, which then ate it.
  [/((?:password|passwd|pwd|token|secret|api[-_]?key|access[-_]?key)\s*[=:]\s*)(?!\*\*\*)(?:"[^"]*"|'[^']*'|[^\s'"]+)/giu, "$1***"],
  [/(-p)(?!\s)(?!\*\*\*)(?:"[^"]*"|'[^']*'|[^\s'"]+)/gu, "$1***"],
  // A header value runs to the closing quote, not to the next space: matching
  // one token here left "Authorization: Bearer <token>" with the token in the
  // log line. The lookahead keeps it off a value an earlier pattern redacted.
  [/((?:authorization|x-auth-token|x-api-key)\s*:\s*)(?!\*\*\*)[^'"\n;&|]+/giu, "$1***"],
  [/(\bBearer\s+)(?!\*\*\*)[^\s'"]+/giu, "$1***"],
];

/** How much of a command survives into a log line. */
const MAX_LOGGED_COMMAND_CHARS = 200;

/**
 * Renders a command for logging: known secret shapes redacted, then truncated.
 * The audit trail added alongside `actor` is the reason the command is still
 * logged at all, so this trims what is written rather than dropping it.
 */
export function redactCommand(command: string, maxChars = MAX_LOGGED_COMMAND_CHARS): string {
  let redacted = command;
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    redacted = redacted.replace(pattern, replacement);
  }

  if (redacted.length <= maxChars) {
    return redacted;
  }

  return `${redacted.slice(0, maxChars)}… [${redacted.length - maxChars} more characters]`;
}

/** Wraps a command so it runs through `sudo -n` when a non-root user is configured. */
export function nodeCommand(config: ProxmoxSshConfig, command: string): string {
  return config.sudo ? `sudo -n /bin/sh -c ${shellQuote(command)}` : command;
}

export function assertVmidAllowed(config: ProxmoxSshConfig, vmid: number): string | undefined {
  if (!Number.isInteger(vmid) || vmid <= 0) {
    return "vmid must be a positive integer.";
  }

  if (config.allowedVmids && !config.allowedVmids.includes(vmid)) {
    return `Container ${vmid} is not in PROXMOX_SSH_ALLOWED_VMIDS (${config.allowedVmids.join(", ")}).`;
  }

  return undefined;
}

/** Builds the `pct exec` invocation that runs a shell command inside a container. */
export function lxcCommand(config: ProxmoxSshConfig, vmid: number, command: string, shell?: string): string {
  const containerShell = shellQuote(resolveShell(config.containerShell, shell));
  return nodeCommand(config, `pct exec ${vmid} -- ${containerShell} -c ${shellQuote(command)}`);
}

export type LxcListEntry = { vmid: number; status: string; lock?: string; name?: string };

/**
 * Parses `pct list` output. Columns are padded to the header widths, so the
 * header offsets are used to keep an empty Lock column from shifting Name.
 */
export function parsePctList(output: string): LxcListEntry[] {
  const lines = output.split("\n").filter((line) => line.trim());
  const header = lines.shift();
  if (!header || !/^\s*VMID/u.test(header)) {
    return [];
  }

  const columns = ["VMID", "Status", "Lock", "Name"].map((name) => ({ name, start: header.indexOf(name) }));
  const present = columns.filter((column) => column.start >= 0);

  return lines.flatMap((line) => {
    const values: Record<string, string> = {};

    present.forEach((column, index) => {
      const end = index + 1 < present.length ? present[index + 1]!.start : line.length;
      values[column.name] = line.slice(column.start, end).trim();
    });

    const vmid = Number(values.VMID);
    if (!Number.isInteger(vmid)) return [];

    return [
      {
        vmid,
        status: values.Status ?? "",
        ...(values.Lock ? { lock: values.Lock } : {}),
        ...(values.Name ? { name: values.Name } : {}),
      },
    ];
  });
}
