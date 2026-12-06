/**
 * Shell tools for maintaining the Proxmox node over SSH:
 * `proxmox_lxc_list`, `proxmox_lxc_exec`, `proxmox_node_exec`, and `proxmox_job_status`.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { ToolTier } from "../mcpEndpoints.js";
import {
  assertShellAllowed,
  assertVmidAllowed,
  backgroundScript,
  isSshFailure,
  jobPaths,
  jobStatusScript,
  JOB_ID_PATTERN,
  lxcCommand,
  newJobId,
  nodeCommand,
  parseJobStatus,
  parsePctList,
  runSshCommand,
  type ProxmoxSshConfig,
} from "../sshClient.js";
import { errorResult, textResult, type RequestContext } from "./shared.js";

const sshExecFields = {
  stdin: z.string().optional().describe("Optional text piped to the command's stdin. Useful for writing files, e.g. command \"tee /etc/motd\" with the file contents as stdin."),
  timeoutMs: z.number().optional().describe("Optional override for this command's timeout in milliseconds. For anything that may run for minutes prefer background: true: the MCP client gives up long before a raised timeout does, and a foreground command that hits its timeout may keep running on the target — the server asks it to stop but cannot guarantee it, whereas a background job's lifecycle is tracked by proxmox_job_status."),
  background: z.boolean().optional().describe("Run the command detached and return immediately with a jobId. Use it for long maintenance runs (apt upgrade, rsync, builds): the command keeps running on the target even after this call returns, writing stdout and stderr to a log file, and proxmox_job_status reports its progress and final exit code."),
  maxLength: z.number().optional().describe("Optional maximum length in characters for stdout and stderr. Longer output is truncated and the dropped character count is reported."),
};

/**
 * Shell tools for maintaining the Proxmox node. Registered only when
 * PROXMOX_SSH_HOST is configured, because they expose an unrestricted shell:
 * the boundary is the SSH credential itself, not this tool surface.
 *
 * On the "read" tier the two exec tools are left out entirely. Everything this
 * server reads — search results, RSS articles, bookmarks — is third-party text
 * that lands in the same model context as the tools, so a session that only
 * needs to read has no business also holding a root shell. Leaving the tools
 * unregistered is what makes that separation real: an instruction smuggled into
 * an article cannot call a tool the session was never given.
 */
export function registerProxmoxSshTools(
  server: McpServer,
  ssh: ProxmoxSshConfig,
  tier: ToolTier,
  ctx: RequestContext,
): void {
  const allowlistNote = ssh.allowedVmids
    ? ` Only these container IDs are reachable: ${ssh.allowedVmids.join(", ")}.`
    : "";

  const backgroundNote =
    " For anything that can run for minutes (apt upgrade, rsync, a build) pass background: true instead of raising timeoutMs: the command is detached, this call returns a jobId immediately, and proxmox_job_status reports progress and the final exit code.";

  /**
   * Launches a detached job and reports where its output landed. The launcher
   * itself returns as soon as the job is spawned, so it uses the normal command
   * timeout no matter how long the job will actually run.
   */
  async function launchBackgroundJob(
    vmid: number | undefined,
    command: string,
    options: { shell?: string; stdin?: string; timeoutMs?: number; maxLength?: number },
  ) {
    // A detached job reads from /dev/null, so honouring stdin here would be a
    // lie. Say so instead of dropping the input silently.
    if (options.stdin !== undefined) {
      return errorResult({
        error: {
          type: "invalid_request",
          service: "proxmox_ssh",
          message: "stdin is not supported for background jobs. Write the input to a file first (a foreground exec with stdin), then run the background command against that file.",
          retryable: false,
        },
      });
    }

    const jobId = newJobId();
    const target = vmid === undefined ? "node" : `lxc:${vmid}`;
    const script = backgroundScript(ssh, command, jobId, vmid === undefined ? undefined : options.shell || ssh.containerShell);
    const wrapped = vmid === undefined ? nodeCommand(ssh, script) : lxcCommand(ssh, vmid, script, options.shell);
    const result = await runSshCommand(ssh, wrapped, { timeoutMs: options.timeoutMs, target, ...ctx });

    if (isSshFailure(result) || !result.ok) {
      return errorResult(result, options.maxLength);
    }

    const paths = jobPaths(ssh, jobId);

    return textResult(
      {
        mode: "background",
        jobId,
        host: ssh.host,
        target,
        command,
        logPath: paths.logPath,
        statusPath: paths.statusPath,
        hint: `The job is running detached on ${target}. Check it with proxmox_job_status jobId ${jobId}${vmid === undefined ? "" : ` vmid ${vmid}`}.`,
      },
      options.maxLength,
    );
  }

  server.tool(
    "proxmox_lxc_list",
    `List the LXC containers on the Proxmox node ${ssh.host} with their VMID, status and name, by running pct list over SSH. Call this first to discover container IDs for proxmox_lxc_exec.${allowlistNote}`,
    {},
    { title: "Proxmox LXC List", readOnlyHint: true },
    async () => {
      const result = await runSshCommand(ssh, nodeCommand(ssh, "pct list"), { target: "node", ...ctx });

      if (isSshFailure(result) || !result.ok) {
        return errorResult(result);
      }

      const containers = parsePctList(result.stdout).filter(
        (entry) => !ssh.allowedVmids || ssh.allowedVmids.includes(entry.vmid),
      );

      return textResult({
        host: ssh.host,
        total: containers.length,
        containers,
        ...(containers.length === 0 ? { raw: result.stdout } : {}),
      });
    },
  );

  function registerProxmoxExecTools(): void {
    server.tool(
      "proxmox_lxc_exec",
      `Run a shell command inside an LXC container on ${ssh.host}, via pct exec over SSH. The command string is interpreted by ${ssh.containerShell} inside the container, so pipes, redirects, && and heredocs all work. The container must be running. Use proxmox_lxc_list to find VMIDs. This is a real root shell inside the container: it can install packages, edit configuration and restart services. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive).${backgroundNote}${allowlistNote}`,
      {
        vmid: z.number().int().positive().describe("Container ID (VMID), for example 101."),
        command: z.string().min(1).describe("Shell command to run inside the container, for example: systemctl restart nginx"),
        shell: z.string().optional().describe(`Shell used inside the container. Defaults to ${ssh.containerShell}; use /bin/bash when the command needs bash syntax.`),
        ...sshExecFields,
      },
      { title: "Proxmox LXC Exec", destructiveHint: true, openWorldHint: true },
      async ({ vmid, command, shell, stdin, timeoutMs, maxLength, background }: { vmid: number; command: string; shell?: string; stdin?: string; timeoutMs?: number; maxLength?: number; background?: boolean }) => {
        // The shell lands in the node-level `pct exec` command, so an unvalidated
        // value would run on the hypervisor instead of inside the container.
        const rejection = assertVmidAllowed(ssh, vmid) ?? assertShellAllowed(shell);
        if (rejection) {
          return errorResult({ error: { type: "invalid_request", service: "proxmox_ssh", message: rejection, retryable: false } });
        }

        if (background) {
          return launchBackgroundJob(vmid, command, { shell, stdin, timeoutMs, maxLength });
        }

        const result = await runSshCommand(ssh, lxcCommand(ssh, vmid, command, shell), {
          stdin,
          timeoutMs,
          maxOutputChars: maxLength,
          target: `lxc:${vmid}`,
          ...ctx,
        });

        return isSshFailure(result) ? errorResult(result, maxLength) : textResult(result, maxLength);
      },
    );

    server.tool(
      "proxmox_node_exec",
      `Run a shell command on the Proxmox node ${ssh.host} itself, over SSH. The command string is interpreted by the node shell, so pipes, redirects, && and heredocs all work. Use this to maintain the hypervisor: pct/qm lifecycle commands, pveversion, journalctl, systemctl, apt, zfs/lvm, /etc/pve configuration. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive). To run something inside a container, prefer proxmox_lxc_exec.${backgroundNote}`,
      {
        command: z.string().min(1).describe("Shell command to run on the node, for example: pveversion -v"),
        ...sshExecFields,
      },
      { title: "Proxmox Node Exec", destructiveHint: true, openWorldHint: true },
      async ({ command, stdin, timeoutMs, maxLength, background }: { command: string; stdin?: string; timeoutMs?: number; maxLength?: number; background?: boolean }) => {
        if (background) {
          return launchBackgroundJob(undefined, command, { stdin, timeoutMs, maxLength });
        }

        const result = await runSshCommand(ssh, nodeCommand(ssh, command), {
          stdin,
          timeoutMs,
          maxOutputChars: maxLength,
          target: "node",
          ...ctx,
        });

        return isSshFailure(result) ? errorResult(result, maxLength) : textResult(result, maxLength);
      },
    );
  }

  if (tier === "admin") registerProxmoxExecTools();

  server.tool(
    "proxmox_job_status",
    `Report the state of a background job started with background: true, together with the tail of its log. States: starting, running, finished (with its exit code), orphaned (the process is gone but never recorded an exit code, e.g. the node rebooted or the OOM killer stepped in) and not_found. Jobs keep their log in ${ssh.jobDir} on the target, so a finished job can still be inspected later.`,
    {
      jobId: z.string().min(1).describe("Job ID returned by proxmox_node_exec or proxmox_lxc_exec when called with background: true."),
      vmid: z.number().int().positive().optional().describe("Container the job was started in. Omit for jobs started with proxmox_node_exec."),
      tailLines: z.number().int().positive().optional().describe("How many trailing log lines to return. Defaults to 200."),
      maxLength: z.number().optional().describe("Optional maximum length in characters for the response."),
    },
    { title: "Proxmox Job Status", readOnlyHint: true },
    async ({ jobId, vmid, tailLines, maxLength }: { jobId: string; vmid?: number; tailLines?: number; maxLength?: number }) => {
      // The job ID lands in a shell path, so only IDs this server minted are
      // accepted: anything else could climb out of the job directory.
      if (!JOB_ID_PATTERN.test(jobId)) {
        return errorResult({
          error: { type: "invalid_request", service: "proxmox_ssh", message: "jobId must be a 12-character job ID returned by a background exec.", retryable: false },
        });
      }

      if (vmid !== undefined) {
        const rejection = assertVmidAllowed(ssh, vmid);
        if (rejection) {
          return errorResult({ error: { type: "invalid_request", service: "proxmox_ssh", message: rejection, retryable: false } });
        }
      }

      const script = jobStatusScript(ssh, jobId, tailLines ?? 200);
      const target = vmid === undefined ? "node" : `lxc:${vmid}`;
      const wrapped = vmid === undefined ? nodeCommand(ssh, script) : lxcCommand(ssh, vmid, script);
      const result = await runSshCommand(ssh, wrapped, { maxOutputChars: maxLength, target, ...ctx });

      if (isSshFailure(result)) {
        return errorResult(result, maxLength);
      }

      const status = parseJobStatus(jobId, result.stdout);

      return textResult({ host: ssh.host, target, ...status, ...jobPaths(ssh, jobId) }, maxLength);
    },
  );
}
