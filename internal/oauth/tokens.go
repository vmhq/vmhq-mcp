package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

// AuthInfo carries verified caller metadata for an authenticated OAuth request.
type AuthInfo struct {
	Token     string
	ClientID  string
	Scopes    []string
	ExpiresAt int64 // unix seconds
	Resource  string
	Actor     string
	Identity  Identity
	FamilyID  string
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) issueTokensLocked(
	w http.ResponseWriter,
	clientID string,
	scopes []string,
	resource string,
	identity *Identity,
	familyID string,
	familyExpiresAt int64,
) {
	accessToken := "vmhq_mcp_" + randomBase64URL(32)
	refreshToken := "vmhq_rt_" + randomBase64URL(32)
	now := s.nowMs()
	accessExpiresAt := min(now+s.tokenTTLS*1000, familyExpiresAt)
	refreshExpiresAt := min(now+s.refreshTTLS*1000, familyExpiresAt)

	var idCopy *Identity
	if identity != nil {
		cp := *identity
		idCopy = &cp
	}
	scopesCopy := append([]string(nil), scopes...)

	s.accessTokens[SHA256Base64URL(accessToken)] = &StoredToken{
		ClientID:        clientID,
		Scopes:          scopesCopy,
		Resource:        resource,
		Identity:        idCopy,
		FamilyID:        familyID,
		FamilyExpiresAt: familyExpiresAt,
		ExpiresAt:       accessExpiresAt,
	}
	s.refreshTokens[SHA256Base64URL(refreshToken)] = &StoredRefreshToken{
		ClientID:        clientID,
		Scopes:          scopesCopy,
		Resource:        resource,
		Identity:        idCopy,
		FamilyID:        familyID,
		FamilyExpiresAt: familyExpiresAt,
		ExpiresAt:       refreshExpiresAt,
	}
	s.saveLocked()

	expiresIn := (accessExpiresAt - now) / 1000
	if expiresIn < 1 {
		expiresIn = 1
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"refresh_token": refreshToken,
		"scope":         strings.Join(scopesCopy, " "),
	}, map[string]string{
		"Cache-Control": "no-store",
		"Pragma":        "no-cache",
	})
}

// ExchangeToken handles POST /oauth/token for authorization_code and refresh_token grants.
func (s *Store) ExchangeToken(w http.ResponseWriter, req *http.Request) {
	params, err := ParseFormOrJSON(req)
	if err != nil {
		if errors.Is(err, httpguards.ErrRequestBodyTooLarge) {
			writeOAuthError(w, "invalid_request", http.StatusRequestEntityTooLarge)
			return
		}
		writeOAuthError(w, "invalid_request", http.StatusBadRequest)
		return
	}

	grantType := params["grant_type"]
	if grantType == "refresh_token" {
		s.exchangeRefreshToken(w, params)
		return
	}
	if grantType != "authorization_code" {
		writeOAuthError(w, "unsupported_grant_type", http.StatusBadRequest)
		return
	}

	code := params["code"]
	redirectURI := params["redirect_uri"]
	clientID := params["client_id"]
	codeVerifier := params["code_verifier"]
	resource := params["resource"]

	s.mu.Lock()
	defer s.mu.Unlock()

	ac, exists := s.codes[code]
	if exists {
		// Single-use: delete immediately even on failure.
		delete(s.codes, code)
		s.saveLocked()
	}

	now := s.nowMs()
	if !exists || ac.ExpiresAt < now || ac.ClientID != clientID {
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	if _, clientExists := s.clients[clientID]; !clientExists {
		logger.Log(logger.LevelError, "oauth_token_client_unknown", map[string]any{"clientId": clientID})
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	if !RedirectURIMatches(redirectURI, ac.RedirectURI) {
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	if SHA256Base64URL(codeVerifier) != ac.CodeChallenge {
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	if ac.Resource != "" && resource != "" && !ResourceMatches(resource, ac.Resource) {
		writeOAuthError(w, "invalid_target", http.StatusBadRequest)
		return
	}

	logger.Log(logger.LevelInfo, "oauth_access_token_issued", map[string]any{
		"clientId":  clientID,
		"actor":     ActorFor(ac.Identity),
		"expiresIn": s.tokenTTLS,
	})

	s.issueTokensLocked(
		w,
		clientID,
		ac.Scopes,
		ac.Resource,
		ac.Identity,
		randomHex(12),
		now+s.sessionMaxS*1000,
	)
}

func (s *Store) exchangeRefreshToken(w http.ResponseWriter, params map[string]string) {
	presented := params["refresh_token"]
	clientID := params["client_id"]
	if presented == "" || clientID == "" {
		writeOAuthError(w, "invalid_request", http.StatusBadRequest)
		return
	}

	hash := SHA256Base64URL(presented)

	s.mu.Lock()
	defer s.mu.Unlock()

	stored, exists := s.refreshTokens[hash]
	if !exists {
		if consumed, replayed := s.consumedRefreshTokens[hash]; replayed {
			revoked := s.revokeFamilyLocked(consumed.FamilyID)
			s.saveLocked()
			logger.Log(logger.LevelError, "oauth_refresh_reuse_detected", map[string]any{
				"clientId":           clientID,
				"familyId":           consumed.FamilyID,
				"revokedCredentials": revoked,
			})
		}
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}

	delete(s.refreshTokens, hash)
	s.consumedRefreshTokens[hash] = &ConsumedRefreshToken{
		FamilyID:  stored.FamilyID,
		ExpiresAt: stored.ExpiresAt,
	}

	now := s.nowMs()
	if stored.ExpiresAt < now || stored.ClientID != clientID {
		s.saveLocked()
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}

	familyExpiresAt := stored.FamilyExpiresAt
	if familyExpiresAt == 0 {
		familyExpiresAt = now + s.sessionMaxS*1000
	}
	if familyExpiresAt <= now {
		s.saveLocked()
		logger.Log(logger.LevelInfo, "oauth_session_max_lifetime_reached", map[string]any{
			"clientId": clientID,
			"familyId": stored.FamilyID,
		})
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}

	if stored.Identity == nil || !IsAllowedSubject(*stored.Identity) {
		s.saveLocked()
		logger.Log(logger.LevelError, "oauth_refresh_subject_not_allowed", map[string]any{
			"clientId": clientID,
			"actor":    ActorFor(stored.Identity),
		})
		writeOAuthError(w, "invalid_grant", http.StatusBadRequest)
		return
	}

	logger.Log(logger.LevelInfo, "oauth_access_token_refreshed", map[string]any{
		"clientId": stored.ClientID,
		"actor":    ActorFor(stored.Identity),
		"familyId": stored.FamilyID,
	})

	s.issueTokensLocked(
		w,
		stored.ClientID,
		stored.Scopes,
		stored.Resource,
		stored.Identity,
		stored.FamilyID,
		familyExpiresAt,
	)
}

// RevokeToken handles POST /oauth/revoke (RFC 7009), revoking the whole family.
func (s *Store) RevokeToken(w http.ResponseWriter, req *http.Request) {
	params, err := ParseFormOrJSON(req)
	if err != nil {
		if errors.Is(err, httpguards.ErrRequestBodyTooLarge) {
			writeOAuthError(w, "invalid_request", http.StatusRequestEntityTooLarge)
			return
		}
		writeOAuthError(w, "invalid_request", http.StatusBadRequest)
		return
	}

	token := params["token"]
	if token == "" {
		writeOAuthError(w, "invalid_request", http.StatusBadRequest)
		return
	}

	hash := SHA256Base64URL(token)

	s.mu.Lock()
	var familyID string
	if tok, ok := s.accessTokens[hash]; ok && tok.FamilyID != "" {
		familyID = tok.FamilyID
	} else if rt, ok := s.refreshTokens[hash]; ok && rt.FamilyID != "" {
		familyID = rt.FamilyID
	}

	revoked := 0
	if familyID != "" {
		revoked = s.revokeFamilyLocked(familyID)
	} else {
		if _, ok := s.accessTokens[hash]; ok {
			delete(s.accessTokens, hash)
			revoked++
		}
		if _, ok := s.refreshTokens[hash]; ok {
			delete(s.refreshTokens, hash)
			revoked++
		}
	}
	if revoked > 0 {
		s.saveLocked()
		fields := map[string]any{"revokedCredentials": revoked}
		if familyID != "" {
			fields["familyId"] = familyID
		}
		logger.Log(logger.LevelInfo, "oauth_token_revoked", fields)
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{}, nil)
}

// VerifyAccessToken checks a bearer token against expiry, identity presence,
// subject allowlist, and RFC 8707 expected resources.
func (s *Store) VerifyAccessToken(token string, expectedResources []string, unboundResource string) *AuthInfo {
	if token == "" {
		return nil
	}
	hash := SHA256Base64URL(token)

	s.mu.Lock()
	stored, exists := s.accessTokens[hash]
	if !exists {
		s.mu.Unlock()
		return nil
	}
	now := s.nowMs()
	if stored.ExpiresAt <= now {
		delete(s.accessTokens, hash)
		s.mu.Unlock()
		return nil
	}
	if stored.Identity == nil {
		logger.Log(logger.LevelError, "oauth_token_without_identity_rejected", map[string]any{"clientId": stored.ClientID})
		delete(s.accessTokens, hash)
		s.mu.Unlock()
		return nil
	}
	tokCopy := *stored
	idCopy := *stored.Identity
	tokCopy.Scopes = append([]string(nil), stored.Scopes...)
	s.mu.Unlock()

	if !IsAllowedSubject(idCopy) {
		logger.Log(logger.LevelError, "oauth_token_subject_not_allowed", map[string]any{
			"clientId": tokCopy.ClientID,
			"actor":    ActorFor(&idCopy),
		})
		return nil
	}

	resourceStr := ""
	if tokCopy.Resource != "" {
		if u, err := url.Parse(tokCopy.Resource); err == nil && u.Scheme != "" && u.Host != "" {
			resourceStr = u.String()
		}
	}

	audience := tokCopy.Resource
	if audience == "" {
		audience = unboundResource
	}
	if len(expectedResources) > 0 {
		matched := false
		if audience != "" {
			for _, exp := range expectedResources {
				if ResourceMatches(audience, exp) {
					matched = true
					break
				}
			}
		}
		if !matched {
			tokRes := tokCopy.Resource
			if tokRes == "" {
				tokRes = "unbound"
			}
			logger.Log(logger.LevelError, "oauth_token_resource_mismatch", map[string]any{
				"clientId":      tokCopy.ClientID,
				"actor":         ActorFor(&idCopy),
				"tokenResource": tokRes,
			})
			return nil
		}
	}

	return &AuthInfo{
		Token:     token,
		ClientID:  tokCopy.ClientID,
		Scopes:    tokCopy.Scopes,
		ExpiresAt: tokCopy.ExpiresAt / 1000,
		Resource:  resourceStr,
		Actor:     ActorFor(&idCopy),
		Identity:  idCopy,
		FamilyID:  tokCopy.FamilyID,
	}
}

// IsOAuthAccessToken reports whether token is a valid, non-expired OAuth access token.
func (s *Store) IsOAuthAccessToken(token string) bool {
	return s.VerifyAccessToken(token, nil, "") != nil
}
