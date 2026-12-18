package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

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

var (
	errHostStoreFailed = errors.New("host_store_failed")
	errHostKeyMismatch = errors.New("host_key_mismatch")
)

// preferredHostKeyAlgorithms prefers Ed25519 first (matching OpenSSH and the legacy
// ssh2 client) instead of golang.org/x/crypto/ssh's default order, which negotiates
// ECDSA and RSA ahead of Ed25519 and causes host-key mismatches against Ed25519 pins.
var preferredHostKeyAlgorithms = []string{
	gossh.KeyAlgoED25519,
	gossh.KeyAlgoECDSA256,
	gossh.KeyAlgoECDSA384,
	gossh.KeyAlgoECDSA521,
	gossh.KeyAlgoRSASHA512,
	gossh.KeyAlgoRSASHA256,
	gossh.KeyAlgoRSA,
}

// hostKeyAlgorithmsForType returns the SSH host-key algorithms to offer for a pinned
// key type, or preferredHostKeyAlgorithms when no key type was recorded yet (legacy
// known-hosts entries without keyType, first-use TOFU, or explicit HostFingerprint).
func hostKeyAlgorithmsForType(keyType string) []string {
	switch keyType {
	case "":
		out := make([]string, len(preferredHostKeyAlgorithms))
		copy(out, preferredHostKeyAlgorithms)
		return out
	case gossh.KeyAlgoRSA:
		// PublicKey.Type() for RSA keys is always "ssh-rsa", while modern OpenSSH
		// servers negotiate rsa-sha2-512 or rsa-sha2-256 for the same RSA key blob.
		return []string{gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSA}
	default:
		return []string{keyType}
	}
}

// One verifier per handshake retains details needed to classify negotiation failures.
type hostVerifier struct {
	cfg              Config
	pinned           KnownHostEntry
	actual, expected string
	storeFailed      bool
}

func (v *hostVerifier) storeError(err error) error {
	v.storeFailed = true
	logger.Log(logger.LevelError, "ssh_host_key_store_failed", map[string]any{"host": v.cfg.Host, "error": err.Error()})
	return errHostStoreFailed
}

func (v *hostVerifier) verify(_ string, _ net.Addr, key gossh.PublicKey) error {
	cfg := v.cfg
	v.actual = HostKeyFingerprint(key.Marshal())

	if cfg.HostFingerprint != "" {
		if v.actual == normalizeFingerprint(cfg.HostFingerprint) {
			return nil
		}
		return errHostKeyMismatch
	}

	entry, ok, err := KnownHost(cfg.Host, cfg.Port)
	if err != nil {
		return v.storeError(err)
	}
	if !ok {
		if err := RememberHostKey(cfg.Host, cfg.Port, v.actual, key.Type()); err != nil {
			return v.storeError(err)
		}
		return nil
	}
	v.expected = entry.Fingerprint
	if v.actual != entry.Fingerprint {
		return errHostKeyMismatch
	}
	if entry.KeyType == "" && key.Type() != "" {
		if err := backfillHostKeyType(cfg.Host, cfg.Port, entry.Fingerprint, key.Type()); err != nil {
			logger.Log(logger.LevelError, "ssh_host_key_type_backfill_failed", map[string]any{
				"host":    cfg.Host,
				"port":    cfg.Port,
				"keyType": key.Type(),
				"error":   err.Error(),
			})
		}
	}
	return nil
}

// dialSSH verifies the host key before handing a connection to the executor.
func dialSSH(execCtx context.Context, cfg Config, authMethods []gossh.AuthMethod, timeoutMs int) (*gossh.Client, *ExecFailure) {
	verifier := hostVerifier{cfg: cfg}
	if cfg.HostFingerprint == "" {
		entry, ok, err := KnownHost(cfg.Host, cfg.Port)
		if err != nil {
			return nil, verifier.handshakeError(execCtx, verifier.storeError(err))
		}
		if ok {
			verifier.pinned = entry
		}
	}
	readyTimeout := time.Duration(timeoutMs) * time.Millisecond
	if readyTimeout > 20*time.Second {
		readyTimeout = 20 * time.Second
	}

	clientCfg := &gossh.ClientConfig{
		User:              cfg.User,
		Auth:              authMethods,
		HostKeyCallback:   verifier.verify,
		HostKeyAlgorithms: hostKeyAlgorithmsForType(verifier.pinned.KeyType),
		Timeout:           readyTimeout,
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	dialer := &net.Dialer{Timeout: readyTimeout}
	netConn, err := dialer.DialContext(execCtx, "tcp", addr)
	if err != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return nil, handshakeFailure(ErrTimeout, fmt.Sprintf("SSH handshake timed out: %v", err), true)
		}
		return nil, handshakeFailure(ErrConnectionError, fmt.Sprintf("SSH connection failed: %v", err), true)
	}

	// Ensure deadline on the handshake respects timeout.
	_ = netConn.SetDeadline(time.Now().Add(readyTimeout))
	sshConn, chans, reqs, err := gossh.NewClientConn(netConn, addr, clientCfg)
	if err != nil {
		_ = netConn.Close()
		return nil, verifier.handshakeError(execCtx, err)
	}
	_ = netConn.SetDeadline(time.Time{})
	return gossh.NewClient(sshConn, chans, reqs), nil
}

func handshakeFailure(kind ErrorType, message string, retryable bool) *ExecFailure {
	return MakeError(kind, message, retryable).Failure
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (v *hostVerifier) handshakeError(execCtx context.Context, err error) *ExecFailure {
	cfg := v.cfg
	if v.storeFailed || errors.Is(err, errHostStoreFailed) {
		return handshakeFailure(ErrHostKeyStoreFailed, "Cannot verify or persist the SSH host key. Check PROXMOX_SSH_KNOWN_HOSTS_PATH before retrying.", false)
	}
	if cfg.HostFingerprint != "" && v.actual != "" && v.actual != normalizeFingerprint(cfg.HostFingerprint) {
		return handshakeFailure(
			ErrHostKeyMismatch,
			fmt.Sprintf("Host key for %s is %s, expected %s. Refusing to connect; update PROXMOX_SSH_HOST_FINGERPRINT only if you know why the key changed.",
				cfg.Host, v.actual, normalizeFingerprint(cfg.HostFingerprint)),
			false,
		)
	}
	if v.expected != "" && v.actual != v.expected {
		return handshakeFailure(
			ErrHostKeyMismatch,
			fmt.Sprintf("Host key for %s is %s, but %s was pinned on the first connection. Refusing to connect. If the node's key changed for a reason you know about, remove its entry from PROXMOX_SSH_KNOWN_HOSTS_PATH (default ./data/proxmox-known-hosts.json) so it can be pinned again.",
				cfg.Host, v.actual, v.expected),
			false,
		)
	}
	var algoErr *gossh.AlgorithmNegotiationError
	if v.pinned.KeyType != "" && errors.As(err, &algoErr) && algoErr.What == "host key" {
		return handshakeFailure(
			ErrHostKeyMismatch,
			fmt.Sprintf("Host %s does not offer pinned host key type %s (%s); server offered %v. Refusing to connect. If the node's key changed for a reason you know about, remove its entry from PROXMOX_SSH_KNOWN_HOSTS_PATH (default ./data/proxmox-known-hosts.json) so it can be pinned again.",
				cfg.Host, v.pinned.KeyType, v.pinned.Fingerprint, algoErr.RequestedAlgorithms),
			false,
		)
	}
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) || isTimeoutErr(err) {
		return handshakeFailure(ErrTimeout, fmt.Sprintf("SSH handshake timed out: %v", err), true)
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return handshakeFailure(ErrAuthFailed, fmt.Sprintf("SSH authentication failed: %v", err), false)
	}
	return handshakeFailure(ErrConnectionError, fmt.Sprintf("SSH connection failed: %v", err), true)
}
