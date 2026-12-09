package oauth

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/services"
)

var txnPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

func consentCookieName(txn string) string {
	return "vmhq_consent_" + txn
}

func browserMatches(req *http.Request, txn, hash string) bool {
	if hash == "" || !txnPattern.MatchString(txn) {
		return false
	}
	c, err := req.Cookie(consentCookieName(txn))
	if err != nil || c.Value == "" {
		return false
	}
	return SHA256Base64URL(c.Value) == hash
}

// consentOriginAllowed accepts the consent POST only when the browser marks it
// as same-origin: an exact Origin match, or, when the browser withholds the
// origin ("null" or absent, e.g. under a strict referrer policy), the
// browser-set Sec-Fetch-Site: same-origin header that page script cannot forge.
func consentOriginAllowed(req *http.Request, expected string) bool {
	origin := req.Header.Get("Origin")
	if origin != "" && origin != "null" {
		return origin == expected
	}
	return req.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// BeginAuthorize handles GET /oauth/authorize: validates client, redirect URI,
// PKCE S256, resource indicator, and admin client pinning, then sets the
// browser-bound cookie and renders the consent page.
func (s *Store) BeginAuthorize(w http.ResponseWriter, req *http.Request, cfg Config) {
	if cfg.PocketID == nil {
		logger.Log(logger.LevelError, "oauth_pocketid_not_configured", nil)
		RenderAuthorizeError(w, "Identity provider is not configured. Set POCKETID_ISSUER, POCKETID_CLIENT_ID and POCKETID_CLIENT_SECRET.")
		return
	}

	q := req.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	state := q.Get("state")
	scope := q.Get("scope")
	if scope == "" {
		scope = "mcp"
	}
	resource := q.Get("resource")

	if resource != "" {
		parsedRes, err := url.Parse(resource)
		if err != nil || parsedRes.Scheme == "" || parsedRes.Host == "" {
			RenderAuthorizeError(w, "The resource indicator must be a valid absolute URL.")
			return
		}
	}

	adminRes, readRes := OwnResources(cfg, req)
	boundResource := readRes
	if resource != "" {
		switch {
		case ResourceMatches(resource, adminRes):
			boundResource = adminRes
		case ResourceMatches(resource, readRes):
			boundResource = readRes
		default:
			logger.Log(logger.LevelError, "oauth_authorize_foreign_resource", map[string]any{"resource": resource})
			RenderAuthorizeError(w, fmt.Sprintf("This server only issues tokens for its own MCP endpoints: %s or %s.", adminRes, readRes))
			return
		}
	}

	metadataHost := ""
	if IsClientIDMetadataURL(clientID) {
		if cfg.DisableCIMD {
			logger.Log(logger.LevelError, "oauth_authorize_cimd_disabled", map[string]any{"clientId": clientID})
			RenderAuthorizeError(w, "This server does not accept URL client IDs (MCP_OAUTH_CIMD=false). Use dynamic client registration instead.")
			return
		}
		md, err := s.cimd.Fetch(req.Context(), clientID)
		if err != nil {
			logger.Log(logger.LevelError, "oauth_authorize_cimd_fetch_failed", map[string]any{
				"clientId": clientID,
				"error":    err.Error(),
			})
			RenderAuthorizeError(w, "Could not load this client's metadata document. Please try again later.")
			return
		}
		if !s.upsertMetadataClient(md) {
			logger.Log(logger.LevelError, "oauth_register_client_table_full", map[string]any{"clientId": clientID})
			RenderAuthorizeError(w, "Too many registered clients. Please try again later.")
			return
		}
		if u, err := url.Parse(clientID); err == nil {
			metadataHost = u.Host
		}
	}

	s.mu.RLock()
	client, exists := s.clients[clientID]
	var registeredURIs []string
	var clientName string
	if exists {
		registeredURIs = append([]string(nil), client.RedirectURIs...)
		clientName = client.ClientName
	}
	s.mu.RUnlock()

	if !exists {
		logger.Log(logger.LevelError, "oauth_authorize_client_not_found", map[string]any{"clientId": clientID})
		RenderAuthorizeError(w, "This client is no longer registered. Please remove this MCP server from your client and re-add it to trigger fresh registration.")
		return
	}

	matched := false
	for _, r := range registeredURIs {
		if RedirectURIMatches(redirectURI, r) {
			matched = true
			break
		}
	}
	if !matched || !IsRegistrableRedirectURI(redirectURI) {
		logger.Log(logger.LevelError, "oauth_authorize_invalid_redirect_uri", map[string]any{
			"clientId":    clientID,
			"redirectUri": redirectURI,
		})
		RenderAuthorizeError(w, "The redirect URI is not registered for this client.")
		return
	}

	if !IsAllowedRedirectTarget(redirectURI) {
		logger.Log(logger.LevelError, "oauth_authorize_redirect_host_not_allowed", map[string]any{
			"clientId": clientID,
			"host":     RedirectTargetLabel(redirectURI),
		})
		RenderAuthorizeError(w, fmt.Sprintf("Authorization codes may not be sent to %s. Add it to MCP_ALLOWED_REDIRECT_HOSTS if this client is yours.", RedirectTargetLabel(redirectURI)))
		return
	}

	if codeChallenge == "" || codeChallengeMethod != "S256" {
		logger.Log(logger.LevelError, "oauth_authorize_invalid_pkce", map[string]any{"clientId": clientID})
		RenderAuthorizeError(w, "PKCE validation failed. The client must use the S256 code challenge method.")
		return
	}

	if boundResource == adminRes && !IsAdminClient(clientID) {
		logger.Log(logger.LevelError, "oauth_admin_client_not_pinned", map[string]any{
			"clientId":     clientID,
			"redirectHost": RedirectTargetLabel(redirectURI),
		})
		RenderAuthorizeError(w, fmt.Sprintf("This client may not use the admin endpoint. If it is your own client, add %s to MCP_ADMIN_CLIENT_IDS and connect again. If you did not start this connection yourself, stop here.", clientID))
		return
	}

	txn := randomBase64URL(24)
	browserSecret := randomBase64URL(32)
	pkceVerifier := randomBase64URL(32)
	scopes := strings.Fields(scope)

	s.mu.Lock()
	now := s.nowMs()
	s.pruneExpiredLocked(now)
	s.admitPendingAuthLocked(clientID, MaxPendingAuth, MaxPendingAuthPerClient)
	s.pendingSeq++
	s.pendingAuth[txn] = &PendingAuth{
		BrowserHash:   SHA256Base64URL(browserSecret),
		Approved:      false,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		State:         state,
		Scopes:        scopes,
		Resource:      boundResource,
		PKCEVerifier:  pkceVerifier,
		ExpiresAt:     now + PendingTTLMs,
		createdSeq:    s.pendingSeq,
	}
	s.mu.Unlock()

	providerOrigin := ""
	if issuerURL, err := url.Parse(cfg.PocketID.Issuer); err == nil && issuerURL.Scheme != "" && issuerURL.Host != "" {
		providerOrigin = services.URLOrigin(issuerURL)
	}

	secureFlag := ""
	if cbURL, err := url.Parse(CallbackURI(cfg, req)); err == nil && strings.EqualFold(cbURL.Scheme, "https") {
		secureFlag = "; Secure"
	}
	w.Header().Set("Set-Cookie", fmt.Sprintf("%s=%s; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age=600%s", consentCookieName(txn), browserSecret, secureFlag))
	w.Header().Set("Cache-Control", "no-store")
	logger.Log(logger.LevelInfo, "oauth_authorize_consent_shown", map[string]any{
		"clientId":     clientID,
		"redirectHost": RedirectTargetLabel(redirectURI),
	})
	RenderAuthorizeConsent(w, txn, ConsentDetails{
		RedirectURI:    redirectURI,
		ClientName:     clientName,
		ProviderOrigin: providerOrigin,
		MetadataHost:   metadataHost,
	})
}

// ApproveAuthorize handles POST /oauth/authorize: requires same-origin Origin
// header and per-transaction browser cookie before 303-redirecting to PocketID.
func (s *Store) ApproveAuthorize(w http.ResponseWriter, req *http.Request, cfg Config) {
	baseParsed, err := url.Parse(BaseURL(cfg, req))
	if req.Method != http.MethodPost || err != nil || !consentOriginAllowed(req, services.URLOrigin(baseParsed)) {
		logger.Log(logger.LevelInfo, "oauth_authorize_bad_origin", map[string]any{
			"origin":       req.Header.Get("Origin"),
			"secFetchSite": req.Header.Get("Sec-Fetch-Site"),
			"expected":     services.URLOrigin(baseParsed),
		})
		RenderAuthorizeError(w, "Invalid consent origin.")
		return
	}

	params, err := ParseFormOrJSON(req)
	if err != nil {
		RenderAuthorizeError(w, "Invalid consent request.")
		return
	}
	txn := params["transaction"]

	s.mu.Lock()
	pending, exists := s.pendingAuth[txn]
	now := s.nowMs()
	if !exists || pending.ExpiresAt <= now || pending.Approved || !browserMatches(req, txn, pending.BrowserHash) || cfg.PocketID == nil {
		s.mu.Unlock()
		RenderAuthorizeError(w, "Invalid or expired consent transaction.")
		return
	}
	pending.Approved = true
	pkceVerifier := pending.PKCEVerifier
	clientID := pending.ClientID
	redirectURI := pending.RedirectURI
	s.mu.Unlock()

	authURL, err := s.pocketID.BuildAuthURL(req.Context(), *cfg.PocketID, CallbackURI(cfg, req), txn, SHA256Base64URL(pkceVerifier))
	if err != nil {
		s.mu.Lock()
		delete(s.pendingAuth, txn)
		s.mu.Unlock()
		logger.Log(logger.LevelError, "oauth_pocketid_discovery_failed", map[string]any{
			"error": err.Error(),
		})
		RenderAuthorizeError(w, "Could not reach the identity provider. Please try again later.")
		return
	}

	logger.Log(logger.LevelInfo, "oauth_authorize_consent_approved", map[string]any{
		"clientId":     clientID,
		"redirectHost": RedirectTargetLabel(redirectURI),
	})
	w.Header().Set("Location", authURL)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

// OAuthCallback handles GET /oauth/callback: validates cookie + approval,
// exchanges PocketID code, enforces MCP_ALLOWED_SUBJECTS, and issues the MCP code.
func (s *Store) OAuthCallback(w http.ResponseWriter, req *http.Request, cfg Config) {
	q := req.URL.Query()
	code := q.Get("code")
	txn := q.Get("state")
	providerError := q.Get("error")

	if providerError != "" {
		logger.Log(logger.LevelError, "oauth_pocketid_returned_error", map[string]any{"error": providerError})
		RenderAuthorizeError(w, "The identity provider denied the sign-in request.")
		return
	}

	s.mu.Lock()
	pending, exists := s.pendingAuth[txn]
	now := s.nowMs()
	if !exists || pending.ExpiresAt < now {
		if exists {
			delete(s.pendingAuth, txn)
		}
		s.mu.Unlock()
		logger.Log(logger.LevelError, "oauth_callback_unknown_transaction", nil)
		RenderAuthorizeError(w, "Your sign-in session expired or is invalid. Please try connecting again.")
		return
	}
	if !pending.Approved || !browserMatches(req, txn, pending.BrowserHash) {
		s.mu.Unlock()
		RenderAuthorizeError(w, "Consent is missing, expired or belongs to a different browser.")
		return
	}
	// Single-use: consume pending transaction immediately.
	pendingCopy := *pending
	delete(s.pendingAuth, txn)
	s.mu.Unlock()

	if code == "" {
		RenderAuthorizeError(w, "Missing authorization code from the identity provider.")
		return
	}
	if cfg.PocketID == nil {
		RenderAuthorizeError(w, "Identity provider is not configured.")
		return
	}

	pidIdentity, errCode := s.pocketID.ExchangeCode(req.Context(), *cfg.PocketID, CallbackURI(cfg, req), code, pendingCopy.PKCEVerifier)
	if errCode != "" {
		logger.Log(logger.LevelError, "oauth_pocketid_exchange_failed", map[string]any{"error": errCode})
		if errCode == "pocketid_id_token_missing" {
			RenderAuthorizeError(w, "The identity provider did not return an id_token, so the sign-in cannot be attributed to anyone. Make sure POCKETID_SCOPES includes openid.")
			return
		}
		RenderAuthorizeError(w, "Sign-in with the identity provider failed. Please try again.")
		return
	}

	identity := Identity{
		Subject:       pidIdentity.Subject,
		Email:         pidIdentity.Email,
		EmailVerified: pidIdentity.EmailVerified,
	}

	if !IsAllowedSubject(identity) {
		logger.Log(logger.LevelError, "oauth_subject_not_allowed", map[string]any{"actor": ActorFor(&identity)})
		RenderAuthorizeError(w, "This account is not allowed to access this server.")
		return
	}

	scopes := pendingCopy.Scopes
	if len(scopes) == 0 {
		scopes = []string{"mcp"}
	}
	mcpCode := randomBase64URL(24)

	s.mu.Lock()
	s.codes[mcpCode] = &AuthorizationCode{
		ClientID:      pendingCopy.ClientID,
		RedirectURI:   pendingCopy.RedirectURI,
		CodeChallenge: pendingCopy.CodeChallenge,
		Scopes:        scopes,
		Resource:      pendingCopy.Resource,
		Identity:      &identity,
		ExpiresAt:     s.nowMs() + CodeTTLMs,
	}
	s.saveLocked()
	s.mu.Unlock()

	redirectURL, err := BuildAuthorizationRedirectURL(pendingCopy.RedirectURI, mcpCode, pendingCopy.State, BaseURL(cfg, req))
	if err != nil {
		RenderAuthorizeError(w, "The redirect target is not allowed.")
		return
	}

	logger.Log(logger.LevelInfo, "oauth_authorization_code_issued", map[string]any{
		"clientId":     pendingCopy.ClientID,
		"actor":        ActorFor(&identity),
		"redirectHost": RedirectTargetLabel(redirectURL),
	})
	RenderAuthorizeSuccess(w, redirectURL)
}

// upsertMetadataClient records a Client ID Metadata Document client in the
// client table, so token exchange, session listing and pruning treat it like
// any registered client. Its redirect URIs and name are refreshed from the
// document on every authorization. It reports false when the table is full.
func (s *Store) upsertMetadataClient(md ClientMetadata) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	issuedAt := s.nowMs() / 1000
	if existing, ok := s.clients[md.ClientID]; ok {
		existing.RedirectURIs = md.RedirectURIs
		existing.ClientName = md.ClientName
		existing.ClientIDIssuedAt = issuedAt
		existing.MetadataDocument = true
		s.saveLocked()
		return true
	}
	if !s.reserveClientSlotLocked(MaxRegisteredClients) {
		return false
	}
	s.clients[md.ClientID] = &RegisteredClient{
		ClientID:         md.ClientID,
		ClientIDIssuedAt: issuedAt,
		RedirectURIs:     md.RedirectURIs,
		ClientName:       md.ClientName,
		MetadataDocument: true,
	}
	s.saveLocked()
	logger.Log(logger.LevelInfo, "oauth_cimd_client_recorded", map[string]any{
		"clientId":         md.ClientID,
		"redirectUriCount": len(md.RedirectURIs),
	})
	return true
}
