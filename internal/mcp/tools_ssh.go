package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

func (s *Server) registerProxmoxSSHTools() {
	sshCfg := *s.proxmoxSSH
	allowlistNote := ""
	if len(sshCfg.AllowedVMIDs) > 0 {
		parts := make([]string, len(sshCfg.AllowedVMIDs))
		for i, id := range sshCfg.AllowedVMIDs {
			parts[i] = fmt.Sprintf("%d", id)
		}
		allowlistNote = fmt.Sprintf(" Only these container IDs are reachable: %s.", strings.Join(parts, ", "))
	}
	backgroundNote := " For anything that can run for minutes (apt upgrade, rsync, a build) pass background: true instead of raising timeoutMs: the command is detached, this call returns a jobId immediately, and proxmox_job_status reports progress and the final exit code."

	// 1. proxmox_lxc_list (both tiers)
	s.addTool(
		ToolDefinition{
			Name:        "proxmox_lxc_list",
			Description: fmt.Sprintf("List the LXC containers on the Proxmox node %s with their VMID, status and name, by running pct list over SSH. Call this first to discover container IDs for proxmox_lxc_exec.%s", sshCfg.Host, allowlistNote),
			InputSchema: objectSchema(map[string]any{}),
			Annotations: &ToolAnnotations{Title: "Proxmox LXC List", ReadOnlyHint: boolPtr(true)},
		},
		s.listContainers,
	)

	// 2 & 3. proxmox_lxc_exec and proxmox_node_exec (admin tier ONLY)
	if s.tier == endpoints.TierAdmin {
		s.addTool(
			ToolDefinition{
				Name:        "proxmox_lxc_exec",
				Description: fmt.Sprintf("Run a shell command inside an LXC container on %s, via pct exec over SSH. The command string is interpreted by %s inside the container, so pipes, redirects, && and heredocs all work. The container must be running. Use proxmox_lxc_list to find VMIDs. This is a real root shell inside the container: it can install packages, edit configuration and restart services. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive).%s%s", sshCfg.Host, sshCfg.ContainerShell, backgroundNote, allowlistNote),
				InputSchema: objectSchema(mergeProps(map[string]any{
					"vmid":    map[string]any{"type": "integer", "minimum": 1, "description": "Container ID (VMID), for example 101."},
					"command": map[string]any{"type": "string", "minLength": 1, "description": "Shell command to run inside the container, for example: systemctl restart nginx"},
					"shell":   map[string]any{"type": "string", "description": fmt.Sprintf("Shell used inside the container. Defaults to %s; use /bin/bash when the command needs bash syntax.", sshCfg.ContainerShell)},
				}, sshExecProps()), "vmid", "command"),
				Annotations: &ToolAnnotations{Title: "Proxmox LXC Exec", DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)},
			},
			func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
				target, err := parseSSHTarget(sshCfg, args, true)
				if err != nil {
					return invalidRequest("proxmox_ssh", err.Error())
				}
				target.shell, _ = stringArg(args, "shell")
				if rejection := ssh.AssertShellAllowed(target.shell); rejection != "" {
					return invalidRequest("proxmox_ssh", rejection)
				}
				return s.execSSH(ctx, reqCtx, args, target)
			},
		)

		s.addTool(
			ToolDefinition{
				Name:        "proxmox_node_exec",
				Description: fmt.Sprintf("Run a shell command on the Proxmox node %s itself, over SSH. The command string is interpreted by the node shell, so pipes, redirects, && and heredocs all work. Use this to maintain the hypervisor: pct/qm lifecycle commands, pveversion, journalctl, systemctl, apt, zfs/lvm, /etc/pve configuration. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive). To run something inside a container, prefer proxmox_lxc_exec.%s", sshCfg.Host, backgroundNote),
				InputSchema: objectSchema(mergeProps(map[string]any{
					"command": map[string]any{"type": "string", "minLength": 1, "description": "Shell command to run on the node, for example: pveversion -v"},
				}, sshExecProps()), "command"),
				Annotations: &ToolAnnotations{Title: "Proxmox Node Exec", DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)},
			},
			func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
				return s.execSSH(ctx, reqCtx, args, sshTarget{})
			},
		)
	}

	// 4. proxmox_job_status (both tiers)
	s.addTool(
		ToolDefinition{
			Name:        "proxmox_job_status",
			Description: fmt.Sprintf("Report the state of a background job started with background: true, together with the tail of its log. States: starting, running, finished (with its exit code), orphaned (the process is gone but never recorded an exit code, e.g. the node rebooted or the OOM killer stepped in) and not_found. Jobs keep their log in %s on the target, so a finished job can still be inspected later.", sshCfg.JobDir),
			InputSchema: objectSchema(map[string]any{
				"jobId":     map[string]any{"type": "string", "minLength": 1, "description": "Job ID returned by proxmox_node_exec or proxmox_lxc_exec when called with background: true."},
				"vmid":      map[string]any{"type": "integer", "minimum": 1, "description": "Container the job was started in. Omit for jobs started with proxmox_node_exec."},
				"tailLines": map[string]any{"type": "integer", "minimum": 1, "description": "How many trailing log lines to return. Defaults to 200."},
				"maxLength": map[string]any{"type": "number", "description": "Optional maximum length in characters for the response."},
			}, "jobId"),
			Annotations: &ToolAnnotations{Title: "Proxmox Job Status", ReadOnlyHint: boolPtr(true)},
		},
		s.jobStatus,
	)
}

// A zero target runs on the node. Container IDs must be validated before use.
type sshTarget struct {
	vmid  int
	shell string
}

func parseSSHTarget(cfg ssh.Config, args map[string]any, required bool) (sshTarget, error) {
	vmid, present, valid := intArg(args, "vmid")
	if !present && !required {
		return sshTarget{}, nil
	}
	if !valid || !present {
		return sshTarget{}, errors.New("vmid must be a positive integer.")
	}
	if reason := ssh.AssertVMIDAllowed(cfg, vmid); reason != "" {
		return sshTarget{}, errors.New(reason)
	}
	return sshTarget{vmid: vmid}, nil
}

func (t sshTarget) name() string {
	if t.vmid == 0 {
		return "node"
	}
	return fmt.Sprintf("lxc:%d", t.vmid)
}

func (t sshTarget) wrap(cfg ssh.Config, command string) (string, error) {
	if t.vmid == 0 {
		return ssh.NodeCommand(cfg, command), nil
	}
	return ssh.LXCCommand(cfg, t.vmid, command, t.shell)
}

func (s *Server) listContainers(ctx context.Context, reqCtx RequestContext, _ map[string]any) ToolResult {
	sshCfg := *s.proxmoxSSH
	res := s.sshRunner(ctx, sshCfg, ssh.NodeCommand(sshCfg, "pct list"), ssh.ExecOptions{
		Target:    "node",
		RequestID: reqCtx.RequestID,
		Actor:     reqCtx.Actor,
	})

	if res.IsFailure() {
		return ErrorResult(res.Payload(), 0)
	}
	if !res.Success.OK {
		// A failed command may still include unfiltered rows in its output.
		if len(sshCfg.AllowedVMIDs) > 0 {
			filtered := *res.Success
			filtered.Stdout, filtered.Stderr = "", ""
			return ErrorResult(filtered, 0)
		}
		return ErrorResult(res.Payload(), 0)
	}

	all := ssh.ParsePctList(res.Success.Stdout)
	containers := make([]ssh.LXCListEntry, 0, len(all))
	for _, entry := range all {
		if len(sshCfg.AllowedVMIDs) == 0 || slices.Contains(sshCfg.AllowedVMIDs, entry.VMID) {
			containers = append(containers, entry)
		}
	}

	payload := map[string]any{
		"host":       sshCfg.Host,
		"total":      len(containers),
		"containers": containers,
	}
	if len(containers) == 0 && len(sshCfg.AllowedVMIDs) == 0 {
		payload["raw"] = res.Success.Stdout
	}
	return TextResult(payload, 0)
}

func (s *Server) execSSH(ctx context.Context, reqCtx RequestContext, args map[string]any, target sshTarget) ToolResult {
	sshCfg := *s.proxmoxSSH
	command, _ := stringArg(args, "command")
	stdin, hasStdin := stringArg(args, "stdin")
	if strings.TrimSpace(command) == "" {
		return invalidRequest("proxmox_ssh", "command is required.")
	}
	timeoutMs, _ := numberArg(args, "timeoutMs")
	maxLength, _ := numberArg(args, "maxLength")
	background, _ := boolArg(args, "background")

	opts := ssh.ExecOptions{Target: target.name(), RequestID: reqCtx.RequestID, Actor: reqCtx.Actor, TimeoutMs: timeoutMs}
	if background {
		if hasStdin {
			return invalidRequest("proxmox_ssh", "stdin is not supported for background jobs. Write the input to a file first (a foreground exec with stdin), then run the background command against that file.")
		}

		return s.launchBackgroundJob(ctx, target, command, opts, maxLength)
	}
	wrapped, err := target.wrap(sshCfg, command)
	if err != nil {
		return invalidRequest("proxmox_ssh", err.Error())
	}
	opts.Stdin = stdin
	opts.MaxOutputChars = maxLength
	res := s.sshRunner(ctx, sshCfg, wrapped, opts)
	if res.IsFailure() {
		return ErrorResult(res.Payload(), maxLength)
	}
	return TextResult(res.Payload(), maxLength)
}

func (s *Server) launchBackgroundJob(ctx context.Context, target sshTarget, command string, opts ssh.ExecOptions, maxLength int) ToolResult {
	sshCfg := *s.proxmoxSSH
	jobID := ssh.NewJobID()
	bgShell := target.shell
	if target.vmid != 0 && bgShell == "" {
		bgShell = sshCfg.ContainerShell
	}
	script, err := ssh.BackgroundScript(sshCfg, command, jobID, bgShell)
	if err != nil {
		return invalidRequest("proxmox_ssh", err.Error())
	}

	wrapped, err := target.wrap(sshCfg, script)
	if err != nil {
		return invalidRequest("proxmox_ssh", err.Error())
	}
	res := s.sshRunner(ctx, sshCfg, wrapped, opts)
	if res.IsFailure() || !res.Success.OK {
		return ErrorResult(res.Payload(), maxLength)
	}

	paths := ssh.GetJobPaths(sshCfg, jobID)
	hintSuffix := ""
	if target.vmid != 0 {
		hintSuffix = fmt.Sprintf(" vmid %d", target.vmid)
	}
	return TextResult(map[string]any{
		"mode":       "background",
		"jobId":      jobID,
		"host":       sshCfg.Host,
		"target":     opts.Target,
		"command":    command,
		"logPath":    paths.LogPath,
		"statusPath": paths.StatusPath,
		"hint":       fmt.Sprintf("The job is running detached on %s. Check it with proxmox_job_status jobId %s%s.", opts.Target, jobID, hintSuffix),
	}, maxLength)
}

func (s *Server) jobStatus(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
	sshCfg := *s.proxmoxSSH
	jobID, _ := stringArg(args, "jobId")
	if !ssh.JobIDPattern.MatchString(jobID) {
		return invalidRequest("proxmox_ssh", "jobId must be a 12-character job ID returned by a background exec.")
	}

	target, err := parseSSHTarget(sshCfg, args, false)
	if err != nil {
		return invalidRequest("proxmox_ssh", err.Error())
	}
	tailLines, hasTail, _ := intArg(args, "tailLines")
	if !hasTail || tailLines <= 0 {
		tailLines = 200
	}
	maxLength, _ := numberArg(args, "maxLength")

	script := ssh.JobStatusScript(sshCfg, jobID, tailLines)

	wrapped, err := target.wrap(sshCfg, script)
	if err != nil {
		return invalidRequest("proxmox_ssh", err.Error())
	}
	res := s.sshRunner(ctx, sshCfg, wrapped, ssh.ExecOptions{
		MaxOutputChars: maxLength,
		Target:         target.name(),
		RequestID:      reqCtx.RequestID,
		Actor:          reqCtx.Actor,
	})
	if res.IsFailure() {
		return ErrorResult(res.Payload(), maxLength)
	}

	status := ssh.ParseJobStatus(jobID, res.Success.Stdout)
	paths := ssh.GetJobPaths(sshCfg, jobID)
	payload := map[string]any{
		"host":       sshCfg.Host,
		"target":     target.name(),
		"jobId":      status.JobID,
		"state":      status.State,
		"log":        status.Log,
		"dir":        paths.Dir,
		"logPath":    paths.LogPath,
		"statusPath": paths.StatusPath,
		"pidPath":    paths.PIDPath,
	}
	if status.ExitCode != nil {
		payload["exitCode"] = *status.ExitCode
	}
	if status.PID != nil {
		payload["pid"] = *status.PID
	}
	if status.LogBytes != nil {
		payload["logBytes"] = *status.LogBytes
	}
	return TextResult(payload, maxLength)
}
