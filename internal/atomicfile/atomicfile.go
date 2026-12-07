// Package atomicfile provides atomic owner-only (0600) JSON file persistence.
package atomicfile

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// WriteJSONAtomic persists a JSON payload atomically with owner-only (0600)
// permissions by writing to a sibling `.tmp` file, enforcing 0600 even if an
// earlier run left looser permissions behind, and renaming over filePath.
func WriteJSONAtomic(filePath string, data any, pretty bool) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}

	var (
		serialized []byte
		err        error
	)
	if pretty {
		serialized, err = json.MarshalIndent(data, "", "  ")
	} else {
		serialized, err = json.Marshal(data)
	}
	if err != nil {
		return err
	}

	tmp := filePath + ".tmp"
	if err := os.WriteFile(tmp, serialized, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filePath)
}
