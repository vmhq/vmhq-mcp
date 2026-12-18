package ssh

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/vmhq/vmhq-mcp/internal/logger"
)

// RunCommand executes a single command over a fresh SSH connection and returns its output.
func RunCommand(ctx context.Context, cfg Config, command string, opts ExecOptions) ExecResult {
	if strings.TrimSpace(command) == "" {
		return MakeError(ErrInvalidRequest, "command must not be empty.", false)
	}

	creds := resolveCredentials()
	if creds.missing != "" {
		return MakeError(ErrMissingCredentials, creds.missing, false)
	}

	authMethods, err := creds.authMethods()
	if err != nil {
		return MakeError(ErrAuthFailed, fmt.Sprintf("SSH authentication failed: %v", err), false)
	}

	if opts.TimeoutMs <= 0 {
		opts.TimeoutMs = cfg.TimeoutMs
	}
	if opts.TimeoutMs <= 0 {
		opts.TimeoutMs = 120_000
	}
	if opts.MaxOutputChars <= 0 {
		opts.MaxOutputChars = cfg.MaxOutputChars
	}
	if opts.MaxOutputChars <= 0 {
		opts.MaxOutputChars = 30_000
	}
	if opts.Target == "" {
		opts.Target = "node"
	}

	startedAt := time.Now()
	fields := map[string]any{
		"service":   "proxmox_ssh",
		"requestId": opts.RequestID,
		"actor":     opts.Actor,
		"host":      cfg.Host,
		"target":    opts.Target,
		"command":   RedactCommand(command),
	}
	logger.Log(logger.LevelInfo, "ssh_exec_started", fields)
	result := executeSSH(ctx, cfg, command, opts, authMethods, startedAt)
	if result.IsFailure() {
		fields["durationMs"] = time.Since(startedAt).Milliseconds()
		fields["error"] = string(result.Failure.Error.Type)
		logger.Log(logger.LevelError, "ssh_exec_failed", fields)
		return result
	}
	lvl := logger.LevelInfo
	if !result.Success.OK {
		lvl = logger.LevelError
	}
	fields["exitCode"] = result.Success.ExitCode
	fields["durationMs"] = result.Success.DurationMs
	logger.Log(lvl, "ssh_exec_finished", fields)
	return result
}

func executeSSH(ctx context.Context, cfg Config, command string, opts ExecOptions, authMethods []gossh.AuthMethod, startedAt time.Time) ExecResult {
	timeoutMs := opts.TimeoutMs
	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	client, failure := dialSSH(execCtx, cfg, authMethods, timeoutMs)
	if failure != nil {
		return ExecResult{Failure: failure}
	}
	defer client.Close()
	stop := context.AfterFunc(execCtx, func() { _ = client.Close() })
	defer stop()

	session, err := client.NewSession()
	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return MakeError(ErrTimeout, fmt.Sprintf("SSH command exceeded %dms and was aborted.", timeoutMs), true)
		}
		return MakeError(ErrConnectionError, fmt.Sprintf("Failed to open SSH exec channel: %v", err), true)
	}
	defer session.Close()

	stdout := newCappedWriter(opts.MaxOutputChars)
	stderr := newCappedWriter(opts.MaxOutputChars)
	session.Stdout = stdout
	session.Stderr = stderr
	session.Stdin = strings.NewReader(opts.Stdin)

	runErr := session.Run(command)

	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		return MakeError(ErrTimeout, fmt.Sprintf("SSH command exceeded %dms and was aborted.", timeoutMs), true)
	}

	var (
		exitCode   *int
		exitSignal string
	)
	if runErr == nil {
		zero := 0
		exitCode = &zero
	} else {
		var exitErr *gossh.ExitError
		var missingErr *gossh.ExitMissingError
		switch {
		case errors.As(runErr, &exitErr):
			code := exitErr.ExitStatus()
			exitCode = &code
			exitSignal = exitErr.Signal()
		case errors.As(runErr, &missingErr):
			exitCode = nil
		default:
			return MakeError(ErrConnectionError, fmt.Sprintf("SSH connection failed: %v", runErr), true)
		}
	}

	outText, outDropped := stdout.Finish()
	errText, errDropped := stderr.Finish()

	var truncated *TruncatedInfo
	if outDropped > 0 || errDropped > 0 {
		truncated = &TruncatedInfo{
			StdoutDropped: outDropped,
			StderrDropped: errDropped,
		}
	}

	ok := exitCode != nil && *exitCode == 0
	return ExecResult{
		Success: &ExecSuccess{
			OK:         ok,
			Host:       cfg.Host,
			User:       cfg.User,
			Target:     opts.Target,
			Command:    command,
			ExitCode:   exitCode,
			Signal:     exitSignal,
			Stdout:     outText,
			Stderr:     errText,
			Truncated:  truncated,
			DurationMs: time.Since(startedAt).Milliseconds(),
		},
	}
}
