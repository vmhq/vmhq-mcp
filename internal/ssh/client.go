package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	gossh "golang.org/x/crypto/ssh"

	"github.com/vmhq/vmhq-mcp/internal/logger"
)

// HostKeyFingerprint computes the OpenSSH SHA256:<base64> fingerprint of a raw public key blob.
func HostKeyFingerprint(keyBlob []byte) string {
	sum := sha256.Sum256(keyBlob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func normalizeFingerprint(value string) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "SHA256:") {
		return trimmed
	}
	return "SHA256:" + trimmed
}

type credentials struct {
	privateKey string
	passphrase string
	password   string
	missing    string
}

func resolveCredentials() credentials {
	inlineKey := os.Getenv("PROXMOX_SSH_KEY")
	keyPath := os.Getenv("PROXMOX_SSH_KEY_PATH")
	password := os.Getenv("PROXMOX_SSH_PASSWORD")
	passphrase := os.Getenv("PROXMOX_SSH_KEY_PASSPHRASE")

	if inlineKey != "" {
		if strings.Contains(inlineKey, `\n`) {
			inlineKey = strings.ReplaceAll(inlineKey, `\n`, "\n")
		}
		return credentials{privateKey: inlineKey, passphrase: passphrase}
	}
	if keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return credentials{missing: fmt.Sprintf("PROXMOX_SSH_KEY_PATH could not be read: %v", err)}
		}
		return credentials{privateKey: string(raw), passphrase: passphrase}
	}
	if password != "" {
		return credentials{password: password}
	}
	return credentials{missing: "Set PROXMOX_SSH_KEY, PROXMOX_SSH_KEY_PATH or PROXMOX_SSH_PASSWORD to authenticate against the Proxmox node."}
}

// cappedWriter accumulates UTF-8 text up to maxChars runes, counting dropped runes.
type cappedWriter struct {
	mu       sync.Mutex
	maxChars int
	buf      strings.Builder
	count    int
	dropped  int
	pending  []byte
}

func newCappedWriter(maxChars int) *cappedWriter {
	return &cappedWriter{maxChars: maxChars}
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	data := append(w.pending, p...)
	w.pending = nil

	for len(data) > 0 {
		if !utf8.FullRune(data) && len(data) < utf8.UTFMax {
			w.pending = append(w.pending[:0], data...)
			break
		}
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		if w.count < w.maxChars {
			w.buf.WriteRune(r)
			w.count++
		} else {
			w.dropped++
		}
	}
	return len(p), nil
}

func (w *cappedWriter) Finish() (string, int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(w.pending) > 0 {
		r, size := utf8.DecodeRune(w.pending)
		w.pending = w.pending[size:]
		if w.count < w.maxChars {
			w.buf.WriteRune(r)
			w.count++
		} else {
			w.dropped++
		}
	}
	return w.buf.String(), w.dropped
}

var (
	errHostStoreFailed = errors.New("host_store_failed")
	errHostKeyMismatch = errors.New("host_key_mismatch")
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

	var authMethods []gossh.AuthMethod
	if creds.privateKey != "" {
		var (
			signer gossh.Signer
			err    error
		)
		if creds.passphrase != "" {
			signer, err = gossh.ParsePrivateKeyWithPassphrase([]byte(creds.privateKey), []byte(creds.passphrase))
		} else {
			signer, err = gossh.ParsePrivateKey([]byte(creds.privateKey))
		}
		if err != nil {
			return MakeError(ErrAuthFailed, fmt.Sprintf("SSH authentication failed: %v", err), false)
		}
		authMethods = append(authMethods, gossh.PublicKeys(signer))
	}
	if creds.password != "" {
		authMethods = append(authMethods, gossh.Password(creds.password))
	}

	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = cfg.TimeoutMs
	}
	if timeoutMs <= 0 {
		timeoutMs = 120_000
	}
	maxOutputChars := opts.MaxOutputChars
	if maxOutputChars <= 0 {
		maxOutputChars = cfg.MaxOutputChars
	}
	if maxOutputChars <= 0 {
		maxOutputChars = 30_000
	}
	target := opts.Target
	if target == "" {
		target = "node"
	}

	startedAt := time.Now()
	logger.Log(logger.LevelInfo, "ssh_exec_started", map[string]any{
		"service":   "proxmox_ssh",
		"requestId": opts.RequestID,
		"actor":     opts.Actor,
		"host":      cfg.Host,
		"target":    target,
		"command":   RedactCommand(command),
	})

	result := executeSSH(ctx, cfg, command, opts.Stdin, authMethods, timeoutMs, maxOutputChars, target, startedAt)

	if result.IsFailure() {
		logger.Log(logger.LevelError, "ssh_exec_failed", map[string]any{
			"service":    "proxmox_ssh",
			"requestId":  opts.RequestID,
			"actor":      opts.Actor,
			"host":       cfg.Host,
			"target":     target,
			"command":    RedactCommand(command),
			"durationMs": time.Since(startedAt).Milliseconds(),
			"error":      string(result.Failure.Error.Type),
		})
		return result
	}

	lvl := logger.LevelInfo
	if !result.Success.OK {
		lvl = logger.LevelError
	}
	logger.Log(lvl, "ssh_exec_finished", map[string]any{
		"service":    "proxmox_ssh",
		"requestId":  opts.RequestID,
		"actor":      opts.Actor,
		"host":       cfg.Host,
		"target":     target,
		"command":    RedactCommand(command),
		"exitCode":   result.Success.ExitCode,
		"durationMs": result.Success.DurationMs,
	})
	return result
}

func executeSSH(
	ctx context.Context,
	cfg Config,
	command string,
	stdin string,
	authMethods []gossh.AuthMethod,
	timeoutMs int,
	maxOutputChars int,
	target string,
	startedAt time.Time,
) ExecResult {
	var (
		actualFingerprint   string
		expectedFingerprint string
		hostStoreFailed     bool
	)

	hostKeyCallback := func(_ string, _ net.Addr, key gossh.PublicKey) error {
		actualFingerprint = HostKeyFingerprint(key.Marshal())

		if cfg.HostFingerprint != "" {
			if actualFingerprint == normalizeFingerprint(cfg.HostFingerprint) {
				return nil
			}
			return errHostKeyMismatch
		}

		pinned, err := KnownHostKey(cfg.Host, cfg.Port)
		if err != nil {
			hostStoreFailed = true
			logger.Log(logger.LevelError, "ssh_host_key_store_failed", map[string]any{
				"host":  cfg.Host,
				"error": err.Error(),
			})
			return errHostStoreFailed
		}
		if pinned == "" {
			if err := RememberHostKey(cfg.Host, cfg.Port, actualFingerprint); err != nil {
				hostStoreFailed = true
				logger.Log(logger.LevelError, "ssh_host_key_store_failed", map[string]any{
					"host":  cfg.Host,
					"error": err.Error(),
				})
				return errHostStoreFailed
			}
			return nil
		}
		expectedFingerprint = pinned
		if actualFingerprint != pinned {
			return errHostKeyMismatch
		}
		return nil
	}

	readyTimeout := time.Duration(timeoutMs) * time.Millisecond
	if readyTimeout > 20*time.Second {
		readyTimeout = 20 * time.Second
	}

	clientCfg := &gossh.ClientConfig{
		User:            cfg.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         readyTimeout,
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	dialer := &net.Dialer{Timeout: readyTimeout}
	netConn, err := dialer.DialContext(execCtx, "tcp", addr)
	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return MakeError(ErrTimeout, fmt.Sprintf("SSH handshake timed out: %v", err), true)
		}
		return MakeError(ErrConnectionError, fmt.Sprintf("SSH connection failed: %v", err), true)
	}

	// Ensure deadline on the handshake respects timeout.
	_ = netConn.SetDeadline(time.Now().Add(readyTimeout))
	sshConn, chans, reqs, err := gossh.NewClientConn(netConn, addr, clientCfg)
	if err != nil {
		_ = netConn.Close()
		if hostStoreFailed || errors.Is(err, errHostStoreFailed) {
			return MakeError(ErrHostKeyStoreFailed, "Cannot verify or persist the SSH host key. Check PROXMOX_SSH_KNOWN_HOSTS_PATH before retrying.", false)
		}
		if cfg.HostFingerprint != "" && actualFingerprint != "" && actualFingerprint != normalizeFingerprint(cfg.HostFingerprint) {
			return MakeError(
				ErrHostKeyMismatch,
				fmt.Sprintf("Host key for %s is %s, expected %s. Refusing to connect; update PROXMOX_SSH_HOST_FINGERPRINT only if you know why the key changed.",
					cfg.Host, actualFingerprint, normalizeFingerprint(cfg.HostFingerprint)),
				false,
			)
		}
		if expectedFingerprint != "" && actualFingerprint != expectedFingerprint {
			return MakeError(
				ErrHostKeyMismatch,
				fmt.Sprintf("Host key for %s is %s, but %s was pinned on the first connection. Refusing to connect. If the node's key changed for a reason you know about, remove its entry from PROXMOX_SSH_KNOWN_HOSTS_PATH (default ./data/proxmox-known-hosts.json) so it can be pinned again.",
					cfg.Host, actualFingerprint, expectedFingerprint),
				false,
			)
		}
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
			return MakeError(ErrTimeout, fmt.Sprintf("SSH handshake timed out: %v", err), true)
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return MakeError(ErrAuthFailed, fmt.Sprintf("SSH authentication failed: %v", err), false)
		}
		return MakeError(ErrConnectionError, fmt.Sprintf("SSH connection failed: %v", err), true)
	}
	_ = netConn.SetDeadline(time.Time{})

	client := gossh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	// Watch context timeout and close the connection to abort blocked execs.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-execCtx.Done():
			_ = client.Close()
		case <-done:
		}
	}()

	session, err := client.NewSession()
	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return MakeError(ErrTimeout, fmt.Sprintf("SSH command exceeded %dms and was aborted.", timeoutMs), true)
		}
		return MakeError(ErrConnectionError, fmt.Sprintf("Failed to open SSH exec channel: %v", err), true)
	}
	defer session.Close()

	stdout := newCappedWriter(maxOutputChars)
	stderr := newCappedWriter(maxOutputChars)
	session.Stdout = stdout
	session.Stderr = stderr
	session.Stdin = strings.NewReader(stdin)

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
			Target:     target,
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

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
