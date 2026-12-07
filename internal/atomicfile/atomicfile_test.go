package atomicfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteJSONAtomic(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "nested", "state.json")

	if err := WriteJSONAtomic(target, map[string]any{"ok": true, "n": 42}, false); err != nil {
		t.Fatalf("WriteJSONAtomic failed: %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600, got %o", perm)
	}
	if _, err := os.Stat(target + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected .tmp file to be removed")
	}

	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if strings.Contains(string(raw), "\n") {
		t.Fatalf("expected compact JSON, got %q", string(raw))
	}

	// Pre-existing loose file must be replaced with 0600 permissions.
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatalf("chmod failed: %v", err)
	}
	if err := WriteJSONAtomic(target, map[string]any{"pretty": true}, true); err != nil {
		t.Fatalf("pretty WriteJSONAtomic failed: %v", err)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 after overwrite, got %o", perm)
	}
	raw, _ = os.ReadFile(target)
	if !strings.Contains(string(raw), "\n") {
		t.Fatalf("expected pretty JSON with newlines, got %q", string(raw))
	}
}
