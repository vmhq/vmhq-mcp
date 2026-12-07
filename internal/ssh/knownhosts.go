package ssh

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/atomicfile"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

type knownHostEntry struct {
	Fingerprint string `json:"fingerprint"`
	FirstSeenAt string `json:"firstSeenAt"`
}

var knownHostsMu sync.Mutex

func knownHostsStorePath() string {
	if p := os.Getenv("PROXMOX_SSH_KNOWN_HOSTS_PATH"); p != "" {
		return p
	}
	return "./data/proxmox-known-hosts.json"
}

// HostKeyFor returns the store key for host:port.
func HostKeyFor(host string, port int) string {
	return fmt.Sprintf("%s:%d", host, port)
}

func readKnownHostsStore() (map[string]knownHostEntry, error) {
	raw, err := os.ReadFile(knownHostsStorePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]knownHostEntry), nil
		}
		return nil, err
	}

	var parsed map[string]knownHostEntry
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if parsed == nil {
		return nil, errors.New("Invalid SSH known-hosts store.")
	}
	for _, entry := range parsed {
		if !strings.HasPrefix(entry.Fingerprint, "SHA256:") || len(entry.Fingerprint) <= len("SHA256:") {
			return nil, errors.New("Invalid SSH known-hosts entry.")
		}
	}
	return parsed, nil
}

// KnownHostKey returns the recorded fingerprint for host:port, or "" if not yet seen.
// Any read/parse/corrupt error fails closed by returning a non-nil error.
func KnownHostKey(host string, port int) (string, error) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	store, err := readKnownHostsStore()
	if err != nil {
		return "", err
	}
	if entry, ok := store[HostKeyFor(host, port)]; ok {
		return entry.Fingerprint, nil
	}
	return "", nil
}

// RememberHostKey records a fingerprint on first connection atomically at 0600.
func RememberHostKey(host string, port int, fingerprint string) error {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	path := knownHostsStorePath()
	store, err := readKnownHostsStore()
	if err != nil {
		logger.Log(logger.LevelError, "ssh_host_key_pin_failed", map[string]any{
			"host":  host,
			"port":  port,
			"path":  path,
			"error": err.Error(),
		})
		return err
	}
	store[HostKeyFor(host, port)] = knownHostEntry{
		Fingerprint: fingerprint,
		FirstSeenAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := atomicfile.WriteJSONAtomic(path, store, true); err != nil {
		logger.Log(logger.LevelError, "ssh_host_key_pin_failed", map[string]any{
			"host":  host,
			"port":  port,
			"path":  path,
			"error": err.Error(),
		})
		return err
	}
	logger.Log(logger.LevelInfo, "ssh_host_key_pinned", map[string]any{
		"host":        host,
		"port":        port,
		"fingerprint": fingerprint,
		"path":        path,
	})
	return nil
}

// ForgetHostKey drops a recorded fingerprint for host:port.
func ForgetHostKey(host string, port int) {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	path := knownHostsStorePath()
	store, err := readKnownHostsStore()
	if err != nil {
		logger.Log(logger.LevelError, "ssh_host_key_forget_failed", map[string]any{
			"host":  host,
			"port":  port,
			"error": err.Error(),
		})
		return
	}
	delete(store, HostKeyFor(host, port))
	if err := atomicfile.WriteJSONAtomic(path, store, true); err != nil {
		logger.Log(logger.LevelError, "ssh_host_key_forget_failed", map[string]any{
			"host":  host,
			"port":  port,
			"error": err.Error(),
		})
	}
}
