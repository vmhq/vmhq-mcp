package oauth

import (
	"encoding/json"
	"os"

	"github.com/vmhq/vmhq-mcp/internal/atomicfile"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

func (s *Store) resolvedStatePath() string {
	if s.statePath != "" {
		return s.statePath
	}
	if p := os.Getenv("MCP_OAUTH_STATE_PATH"); p != "" {
		return p
	}
	return "./data/oauth-state.json"
}

// persistedState matches the exact JSON schema written by the original Bun/TS server
// (arrays of [key, value] tuples) so existing production data files migrate seamlessly.
type persistedState struct {
	Clients               [][2]json.RawMessage `json:"clients"`
	AuthorizationCodes    [][2]json.RawMessage `json:"authorizationCodes"`
	AccessTokens          [][2]json.RawMessage `json:"accessTokens"`
	RefreshTokens         [][2]json.RawMessage `json:"refreshTokens"`
	ConsumedRefreshTokens [][2]json.RawMessage `json:"consumedRefreshTokens"`
}

// Decode each tuple independently so a malformed or legacy numeric token
// cannot discard the other records in an otherwise readable file.
func decodeMapEntries[V any](pairs [][2]json.RawMessage, keep func(*V) bool) map[string]*V {
	entries := make(map[string]*V, len(pairs))
	for _, pair := range pairs {
		var key string
		var value V
		if json.Unmarshal(pair[0], &key) != nil || json.Unmarshal(pair[1], &value) != nil {
			continue
		}
		if keep(&value) {
			entries[key] = &value
		}
	}
	return entries
}

func (s *Store) loadLocked() {
	var saved persistedState
	raw, err := os.ReadFile(s.resolvedStatePath())
	if err == nil {
		if err = json.Unmarshal(raw, &saved); err != nil {
			saved = persistedState{}
		}
	}
	if err != nil && !os.IsNotExist(err) {
		logger.Log(logger.LevelError, "oauth_state_load_failed", map[string]any{"error": err.Error()})
	}
	now := s.nowMs()
	s.pendingAuth = make(map[string]*PendingAuth)
	s.clients = decodeMapEntries(saved.Clients, func(c *RegisteredClient) bool {
		if c.ClientIDIssuedAt <= 0 {
			c.ClientIDIssuedAt = now / 1000
		}
		return true
	})
	s.codes = decodeMapEntries(saved.AuthorizationCodes, func(c *AuthorizationCode) bool { return c.ExpiresAt > now })
	s.accessTokens = decodeMapEntries(saved.AccessTokens, func(t *StoredToken) bool { return t.ExpiresAt > now })
	s.refreshTokens = decodeMapEntries(saved.RefreshTokens, func(t *StoredRefreshToken) bool { return t.ExpiresAt > now })
	s.consumedRefreshTokens = decodeMapEntries(saved.ConsumedRefreshTokens, func(t *ConsumedRefreshToken) bool { return t.ExpiresAt > now })
}

func encodeMapEntries[V any](m map[string]*V) [][2]any {
	out := make([][2]any, 0, len(m))
	for k, v := range m {
		out = append(out, [2]any{k, v})
	}
	return out
}

func (s *Store) saveLocked() {
	payload := map[string]any{
		"clients":               encodeMapEntries(s.clients),
		"authorizationCodes":    encodeMapEntries(s.codes),
		"accessTokens":          encodeMapEntries(s.accessTokens),
		"refreshTokens":         encodeMapEntries(s.refreshTokens),
		"consumedRefreshTokens": encodeMapEntries(s.consumedRefreshTokens),
	}
	if err := atomicfile.WriteJSONAtomic(s.resolvedStatePath(), payload, false); err != nil {
		logger.Log(logger.LevelError, "oauth_state_persist_failed", map[string]any{
			"error": err.Error(),
		})
	}
}

// Reload clears in-memory state and reloads from disk.
func (s *Store) Reload() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
}
