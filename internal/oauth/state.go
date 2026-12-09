package oauth

import (
	"encoding/json"
	"math"
	"net/http"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/atomicfile"
	"github.com/vmhq/vmhq-mcp/internal/env"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

const (
	CodeTTLMs               = 5 * 60 * 1000  // 5 min
	PendingTTLMs            = 10 * 60 * 1000 // 10 min
	MaxRegisteredClients    = 200
	MaxPendingAuth          = 100
	MaxPendingAuthPerClient = 3
)

// RegisteredClient represents an RFC 7591 dynamically registered OAuth client.
type RegisteredClient struct {
	ClientID         string   `json:"clientId"`
	ClientIDIssuedAt int64    `json:"clientIdIssuedAt"`
	RedirectURIs     []string `json:"redirectUris"`
	ClientName       string   `json:"clientName,omitempty"`
	// MetadataDocument marks a client whose client_id is a Client ID Metadata
	// Document URL; its redirect URIs come from that document.
	MetadataDocument bool `json:"metadataDocument,omitempty"`
}

// Identity holds the PocketID-verified user identity bound to a code or token.
type Identity struct {
	Subject       string `json:"subject"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"emailVerified,omitempty"`
}

// ActorFor returns a log-friendly actor string (email if present, else subject, else "legacy").
func ActorFor(identity *Identity) string {
	if identity == nil {
		return "legacy"
	}
	if identity.Email != "" {
		return identity.Email
	}
	if identity.Subject != "" {
		return identity.Subject
	}
	return "legacy"
}

// AuthorizationCode is a single-use MCP authorization code.
type AuthorizationCode struct {
	ClientID      string    `json:"clientId"`
	RedirectURI   string    `json:"redirectUri"`
	CodeChallenge string    `json:"codeChallenge"`
	Scopes        []string  `json:"scopes"`
	Resource      string    `json:"resource,omitempty"`
	Identity      *Identity `json:"identity,omitempty"`
	ExpiresAt     int64     `json:"expiresAt"` // unix ms
}

// StoredToken represents a persisted access token hash record.
type StoredToken struct {
	ClientID        string    `json:"clientId"`
	Scopes          []string  `json:"scopes"`
	Resource        string    `json:"resource,omitempty"`
	Identity        *Identity `json:"identity,omitempty"`
	FamilyID        string    `json:"familyId,omitempty"`
	FamilyExpiresAt int64     `json:"familyExpiresAt,omitempty"` // unix ms
	ExpiresAt       int64     `json:"expiresAt"`                 // unix ms
}

// StoredRefreshToken represents a persisted rotating refresh token hash record.
type StoredRefreshToken struct {
	ClientID        string    `json:"clientId"`
	Scopes          []string  `json:"scopes"`
	Resource        string    `json:"resource,omitempty"`
	Identity        *Identity `json:"identity,omitempty"`
	FamilyID        string    `json:"familyId"`
	FamilyExpiresAt int64     `json:"familyExpiresAt,omitempty"` // unix ms
	ExpiresAt       int64     `json:"expiresAt"`                 // unix ms
}

// ConsumedRefreshToken tracks rotated-away refresh token hashes for reuse detection.
type ConsumedRefreshToken struct {
	FamilyID  string `json:"familyId"`
	ExpiresAt int64  `json:"expiresAt"` // unix ms
}

// PendingAuth tracks an in-flight browser-bound authorization transaction (memory-only).
type PendingAuth struct {
	BrowserHash   string
	Approved      bool
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	State         string
	Scopes        []string
	Resource      string
	PKCEVerifier  string
	ExpiresAt     int64 // unix ms
	createdSeq    uint64
}

// Store owns all OAuth state (in-memory maps + atomic disk persistence) safely across goroutines.
type Store struct {
	mu sync.RWMutex

	clients               map[string]*RegisteredClient
	codes                 map[string]*AuthorizationCode
	pendingAuth           map[string]*PendingAuth
	pendingSeq            uint64
	accessTokens          map[string]*StoredToken
	refreshTokens         map[string]*StoredRefreshToken
	consumedRefreshTokens map[string]*ConsumedRefreshToken

	statePath       string // optional override; empty reads MCP_OAUTH_STATE_PATH dynamically
	tokenTTLS       int64
	refreshTTLS     int64
	sessionMaxS     int64
	clientTTLMs     int64
	nowMs           func() int64
	pocketID        *PocketIDClient
	cimd            *CIMDFetcher
	stopPrune       chan struct{}
	closeOnce       sync.Once
}

// StoreOptions configures a new OAuth Store.
type StoreOptions struct {
	StatePath string
	PocketID  *PocketIDClient
	NoPruner  bool
	// CIMDTransport overrides the public-only transport used to fetch Client
	// ID Metadata Documents (tests only).
	CIMDTransport http.RoundTripper
}

// NewStore creates a Store, reads TTL env vars, loads persisted state from disk,
// and starts the hourly prune goroutine (unless NoPruner is true).
func NewStore(opts StoreOptions) (*Store, error) {
	tokenTTLS, err := env.ReadPositiveInt("MCP_OAUTH_TOKEN_TTL_S", 60*60*24, "seconds")
	if err != nil {
		return nil, err
	}
	refreshTTLS, err := env.ReadPositiveInt("MCP_OAUTH_REFRESH_TTL_S", 60*60*24*30, "seconds")
	if err != nil {
		return nil, err
	}
	sessionMaxS, err := env.ReadPositiveInt("MCP_OAUTH_SESSION_MAX_S", 60*60*24*90, "seconds")
	if err != nil {
		return nil, err
	}

	maxTTL := int64(tokenTTLS)
	if int64(refreshTTLS) > maxTTL {
		maxTTL = int64(refreshTTLS)
	}
	clientTTLMs := (maxTTL + 30*24*60*60) * 1000

	pClient := opts.PocketID
	if pClient == nil {
		pClient = NewPocketIDClient(nil)
	}

	s := &Store{
		clients:               make(map[string]*RegisteredClient),
		codes:                 make(map[string]*AuthorizationCode),
		pendingAuth:           make(map[string]*PendingAuth),
		accessTokens:          make(map[string]*StoredToken),
		refreshTokens:         make(map[string]*StoredRefreshToken),
		consumedRefreshTokens: make(map[string]*ConsumedRefreshToken),
		statePath:             opts.StatePath,
		tokenTTLS:             int64(tokenTTLS),
		refreshTTLS:           int64(refreshTTLS),
		sessionMaxS:           int64(sessionMaxS),
		clientTTLMs:           clientTTLMs,
		nowMs:                 func() int64 { return time.Now().UnixMilli() },
		pocketID:              pClient,
		cimd:                  NewCIMDFetcher(opts.CIMDTransport),
		stopPrune:             make(chan struct{}),
	}

	s.loadLocked()
	if !opts.NoPruner {
		go s.pruneLoop()
	}
	return s, nil
}

// Close stops the background pruner goroutine.
func (s *Store) Close() {
	s.closeOnce.Do(func() { close(s.stopPrune) })
}

func (s *Store) pruneLoop() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.PruneExpired(s.nowMs())
		case <-s.stopPrune:
			return
		}
	}
}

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

func (s *Store) loadLocked() {
	raw, err := os.ReadFile(s.resolvedStatePath())
	if err != nil {
		return // fresh start
	}
	var saved persistedState
	if err := json.Unmarshal(raw, &saved); err != nil {
		return
	}

	now := s.nowMs()
	for _, pair := range saved.Clients {
		var id string
		var c RegisteredClient
		if json.Unmarshal(pair[0], &id) != nil || json.Unmarshal(pair[1], &c) != nil {
			continue
		}
		if c.ClientIDIssuedAt <= 0 {
			c.ClientIDIssuedAt = now / 1000
		}
		s.clients[id] = &c
	}

	for _, pair := range saved.AuthorizationCodes {
		var code string
		var ac AuthorizationCode
		if json.Unmarshal(pair[0], &code) != nil || json.Unmarshal(pair[1], &ac) != nil {
			continue
		}
		if ac.ExpiresAt > now {
			s.codes[code] = &ac
		}
	}

	for _, pair := range saved.AccessTokens {
		var hash string
		var tok StoredToken
		// Legacy numeric format (expiresAt only) fails object unmarshal and is dropped.
		if json.Unmarshal(pair[0], &hash) != nil || json.Unmarshal(pair[1], &tok) != nil {
			continue
		}
		if tok.ExpiresAt > now {
			s.accessTokens[hash] = &tok
		}
	}

	for _, pair := range saved.RefreshTokens {
		var hash string
		var tok StoredRefreshToken
		if json.Unmarshal(pair[0], &hash) != nil || json.Unmarshal(pair[1], &tok) != nil {
			continue
		}
		if tok.ExpiresAt > now {
			s.refreshTokens[hash] = &tok
		}
	}

	for _, pair := range saved.ConsumedRefreshTokens {
		var hash string
		var entry ConsumedRefreshToken
		if json.Unmarshal(pair[0], &hash) != nil || json.Unmarshal(pair[1], &entry) != nil {
			continue
		}
		if entry.ExpiresAt > now {
			s.consumedRefreshTokens[hash] = &entry
		}
	}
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
	s.clients = make(map[string]*RegisteredClient)
	s.codes = make(map[string]*AuthorizationCode)
	s.pendingAuth = make(map[string]*PendingAuth)
	s.accessTokens = make(map[string]*StoredToken)
	s.refreshTokens = make(map[string]*StoredRefreshToken)
	s.consumedRefreshTokens = make(map[string]*ConsumedRefreshToken)
	s.loadLocked()
}

// PruneExpired drops expired codes, pending authorizations, tokens, consumed
// refresh tokens, and unpinned aged-out clients.
func (s *Store) PruneExpired(nowMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(nowMs)
}

func (s *Store) pruneExpiredLocked(nowMs int64) {
	if nowMs <= 0 {
		nowMs = s.nowMs()
	}
	dirty := false

	for code, ac := range s.codes {
		if ac.ExpiresAt <= nowMs {
			delete(s.codes, code)
			dirty = true
		}
	}
	for txn, p := range s.pendingAuth {
		if p.ExpiresAt <= nowMs {
			delete(s.pendingAuth, txn)
		}
	}
	for hash, tok := range s.accessTokens {
		if tok.ExpiresAt <= nowMs {
			delete(s.accessTokens, hash)
			dirty = true
		}
	}
	for hash, tok := range s.refreshTokens {
		if tok.ExpiresAt <= nowMs {
			delete(s.refreshTokens, hash)
			dirty = true
		}
	}
	for hash, entry := range s.consumedRefreshTokens {
		if entry.ExpiresAt <= nowMs {
			delete(s.consumedRefreshTokens, hash)
			dirty = true
		}
	}

	pinned := AdminClientIDs()
	for id, client := range s.clients {
		if slices.Contains(pinned, id) {
			continue
		}
		var issuedAtMs int64
		if client.ClientIDIssuedAt > 0 && float64(client.ClientIDIssuedAt) < math.MaxInt64/1000 {
			issuedAtMs = client.ClientIDIssuedAt * 1000
		}
		if issuedAtMs+s.clientTTLMs <= nowMs {
			delete(s.clients, id)
			dirty = true
		}
	}

	if dirty {
		s.saveLocked()
	}
}

func (s *Store) clientsWithCredentialsLocked() map[string]struct{} {
	live := make(map[string]struct{})
	for _, tok := range s.accessTokens {
		live[tok.ClientID] = struct{}{}
	}
	for _, tok := range s.refreshTokens {
		live[tok.ClientID] = struct{}{}
	}
	for _, code := range s.codes {
		live[code.ClientID] = struct{}{}
	}
	for _, id := range AdminClientIDs() {
		live[id] = struct{}{}
	}
	return live
}

func (s *Store) admitPendingAuthLocked(clientID string, totalLimit, perClientLimit int) {
	type txnEntry struct {
		txn string
		seq uint64
		cid string
	}

	// Collect entries sorted oldest-first by createdSeq.
	all := make([]txnEntry, 0, len(s.pendingAuth))
	own := make([]txnEntry, 0)
	for txn, p := range s.pendingAuth {
		e := txnEntry{txn: txn, seq: p.createdSeq, cid: p.ClientID}
		all = append(all, e)
		if p.ClientID == clientID {
			own = append(own, e)
		}
	}
	sort.Slice(own, func(i, j int) bool { return own[i].seq < own[j].seq })
	toDropOwn := len(own) - perClientLimit + 1
	for i := 0; i < toDropOwn && i < len(own); i++ {
		delete(s.pendingAuth, own[i].txn)
	}

	if len(s.pendingAuth) < totalLimit {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
	pinned := AdminClientIDs()
	for _, e := range all {
		if len(s.pendingAuth) < totalLimit {
			break
		}
		if _, exists := s.pendingAuth[e.txn]; !exists {
			continue
		}
		if slices.Contains(pinned, e.cid) {
			continue
		}
		delete(s.pendingAuth, e.txn)
	}
}

func (s *Store) reserveClientSlotLocked(maxClients int) bool {
	if len(s.clients) < maxClients {
		return true
	}
	live := s.clientsWithCredentialsLocked()
	idle := make([]*RegisteredClient, 0)
	for _, client := range s.clients {
		if _, busy := live[client.ClientID]; !busy {
			idle = append(idle, client)
		}
	}
	sort.Slice(idle, func(i, j int) bool {
		if idle[i].ClientIDIssuedAt != idle[j].ClientIDIssuedAt {
			return idle[i].ClientIDIssuedAt < idle[j].ClientIDIssuedAt
		}
		return idle[i].ClientID < idle[j].ClientID
	})
	for _, client := range idle {
		if len(s.clients) < maxClients {
			break
		}
		delete(s.clients, client.ClientID)
	}
	return len(s.clients) < maxClients
}

func (s *Store) revokeFamilyLocked(familyID string) int {
	revoked := 0
	for hash, tok := range s.accessTokens {
		if tok.FamilyID == familyID {
			delete(s.accessTokens, hash)
			revoked++
		}
	}
	for hash, tok := range s.refreshTokens {
		if tok.FamilyID == familyID {
			delete(s.refreshTokens, hash)
			revoked++
		}
	}
	return revoked
}
