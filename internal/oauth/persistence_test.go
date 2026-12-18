package oauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyStateReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := NewStore(StoreOptions{NoPruner: true, StatePath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	store.nowMs = func() int64 { return 2000 }
	store.pendingAuth["pending"] = &PendingAuth{}
	const fixture = `{
 "clients":[["one",{"clientId":"one"}],["two",{"clientId":"two","clientIdIssuedAt":1}]],
 "authorizationCodes":[["expired",{"expiresAt":2000}],["live",{"expiresAt":3000}]],
 "accessTokens":[["numeric",3000],["live",{"expiresAt":3000}],["expired",{"expiresAt":1000}]],
 "refreshTokens":[["live",{"expiresAt":3000,"familyId":"f"}],[42,{"expiresAt":3000}]],
 "consumedRefreshTokens":[["used",{"expiresAt":3000,"familyId":"f"}],["expired",{"expiresAt":2000}]]
 }`
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	store.Reload()
	if len(store.pendingAuth) != 0 || len(store.clients) != 2 || store.clients["one"].ClientIDIssuedAt != 2 || store.clients["two"].ClientIDIssuedAt != 1 {
		t.Fatal("unexpected pending or registered clients")
	}
	if len(store.codes) != 1 || store.codes["live"] == nil || len(store.accessTokens) != 1 || store.accessTokens["live"] == nil || len(store.refreshTokens) != 1 || store.refreshTokens["live"] == nil || len(store.consumedRefreshTokens) != 1 || store.consumedRefreshTokens["used"] == nil {
		t.Fatal("unexpected live credentials after reload")
	}
	store.mu.Lock()
	store.saveLocked()
	store.mu.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string][][2]json.RawMessage
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{"clients": 2, "authorizationCodes": 1, "accessTokens": 1, "refreshTokens": 1, "consumedRefreshTokens": 1} {
		if len(saved[key]) != want {
			t.Errorf("%s: expected %d tuples, got %d", key, want, len(saved[key]))
		}
	}
}
