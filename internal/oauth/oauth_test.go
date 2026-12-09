package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestRedirectURIValidationAndAllowlist(t *testing.T) {
	valid := []string{
		"http://localhost:8080/cb",
		"http://127.0.0.1:1234/callback",
		"https://claude.ai/api/mcp/auth_callback",
		"cursor://anysphere.cursor-retrieval/oauth",
	}
	for _, u := range valid {
		if !IsRegistrableRedirectURI(u) {
			t.Errorf("expected %q registrable", u)
		}
	}

	invalid := []string{
		"javascript:alert(1)",
		"data:text/html,hi",
		"file:///etc/passwd",
		"https://localhost/cb",         // loopback must be http
		"http://example.com/cb",        // non-loopback must be https
		"https://0.0.0.0/cb",           // 0.0.0.0 disallowed
		"https://*.example.com/cb",     // wildcard disallowed
		"https://user:pass@claude.ai/", // credentials disallowed
		"https://claude.ai/cb#frag",    // fragment disallowed
	}
	for _, u := range invalid {
		if IsRegistrableRedirectURI(u) {
			t.Errorf("expected %q NOT registrable", u)
		}
	}

	// Loopback port-agnostic matching.
	if !RedirectURIMatches("http://127.0.0.1:55555/cb", "http://127.0.0.1:11111/cb") {
		t.Fatal("expected loopback port-agnostic match")
	}
	if RedirectURIMatches("https://claude.ai:8443/cb", "https://claude.ai/cb") {
		t.Fatal("non-loopback must require exact match")
	}

	// Allowlist permits exact host, subdomain, loopback, and native schemes; rejects others.
	allow := []string{"claude.ai"}
	if !IsAllowedRedirectTarget("https://claude.ai/api/mcp/auth_callback", allow) ||
		!IsAllowedRedirectTarget("https://sub.claude.ai/cb", allow) ||
		!IsAllowedRedirectTarget("http://127.0.0.1:9999/cb", allow) ||
		!IsAllowedRedirectTarget("cursor://cb", allow) {
		t.Fatal("expected allowed targets to pass")
	}
	if IsAllowedRedirectTarget("https://evilclaude.ai/cb", allow) {
		t.Fatal("expected suffix-trick host to be rejected")
	}
}

func TestViewsSecurityAndEscaping(t *testing.T) {
	// Success view refuses non-registrable scheme (defense in depth).
	rec := httptest.NewRecorder()
	RenderAuthorizeSuccess(rec, "javascript:alert(1)")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript: redirect, got %d", rec.Code)
	}

	// Success view escapes </script> inside JS string literal.
	rec = httptest.NewRecorder()
	RenderAuthorizeSuccess(rec, "https://claude.ai/cb?x=</script><script>alert(1)</script>")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "</script><script>") {
		t.Fatalf("script breakout not escaped: %s", rec.Body.String())
	}

	// Consent view includes providerOrigin in form-action CSP and escapes clientName.
	rec = httptest.NewRecorder()
	RenderAuthorizeConsent(rec, "txn123", ConsentDetails{
		RedirectURI:    "https://claude.ai/api/mcp/auth_callback",
		ClientName:     `<img src=x onerror=alert(1)>`,
		ProviderOrigin: "https://id.example.com",
	})
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://id.example.com") {
		t.Fatalf("missing providerOrigin in CSP: %q", csp)
	}
	if strings.Contains(rec.Body.String(), "<img") {
		t.Fatal("clientName not HTML-escaped")
	}
}

type fakeOIDC struct {
	server  *httptest.Server
	privKey *rsa.PrivateKey
	kid     string
	claims  map[string]any
}

func newFakeOIDC(t *testing.T, claims map[string]any) *fakeOIDC {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{privKey: priv, kid: "k1", claims: claims}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 f.server.URL,
			"authorization_endpoint": f.server.URL + "/authorize",
			"token_endpoint":         f.server.URL + "/token",
			"jwks_uri":               f.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		jwk := jose.JSONWebKey{Key: &f.privKey.PublicKey, KeyID: f.kid, Algorithm: string(jose.RS256), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.privKey}, (&jose.SignerOptions{}).WithHeader("kid", f.kid))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		payloadMap := map[string]any{
			"iss": f.server.URL,
			"aud": "pocket-client",
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		for k, v := range f.claims {
			payloadMap[k] = v
		}
		raw, _ := json.Marshal(payloadMap)
		jws, _ := signer.Sign(raw)
		compact, _ := jws.CompactSerialize()
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "id_token": compact})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestFullOAuthFlowRotationReuseAndPersistence(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("MCP_ALLOWED_REDIRECT_HOSTS", "claude.ai")
	t.Setenv("MCP_ADMIN_CLIENT_IDS", "")
	t.Setenv("MCP_ALLOWED_SUBJECTS", "")

	stateFile := filepath.Join(t.TempDir(), "oauth-state.json")
	store, err := NewStore(StoreOptions{StatePath: stateFile, NoPruner: true})
	if err != nil {
		t.Fatal(err)
	}

	oidc := newFakeOIDC(t, map[string]any{
		"sub":            "user-sub-1",
		"email":          "owner@example.com",
		"email_verified": true,
	})
	cfg := Config{
		PublicURL: "https://mcp.example.com",
		PocketID: &PocketIDConfig{
			Issuer:       oidc.server.URL,
			ClientID:     "pocket-client",
			ClientSecret: "pocket-secret",
			Scopes:       []string{"openid", "profile", "email"},
		},
	}

	// 1. Dynamic client registration: disallowed host rejected, allowed succeeds.
	badReg := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"redirect_uris":["https://evil.example/cb"]}`))
	rec := httptest.NewRecorder()
	store.RegisterClient(rec, badReg)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed redirect host, got %d", rec.Code)
	}

	goodReg := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`))
	rec = httptest.NewRecorder()
	store.RegisterClient(rec, goodReg)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid registration, got %d: %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regResp)

	// 2. GET /oauth/authorize sets HttpOnly cookie and renders consent.
	verifier := "verifier-secret-value-1234567890"
	challenge := SHA256Base64URL(verifier)
	authQuery := url.Values{
		"client_id":             {regResp.ClientID},
		"redirect_uri":          {ClaudeWebAuthCallback},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"client-state"},
		"resource":              {"https://mcp.example.com/mcp"},
	}
	authReq := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/authorize?"+authQuery.Encode(), nil)
	rec = httptest.NewRecorder()
	store.BeginAuthorize(rec, authReq, cfg)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 consent page, got %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("expected single HttpOnly Secure cookie, got %+v", cookies)
	}
	txnMatch := regexp.MustCompile(`name="transaction" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if len(txnMatch) < 2 {
		t.Fatalf("missing transaction input in consent HTML")
	}
	txn := txnMatch[1]

	// Unapproved callback must be refused.
	cbUnapproved := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/callback?code=pidcode&state="+txn, nil)
	cbUnapproved.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	store.OAuthCallback(rec, cbUnapproved, cfg)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected unapproved callback 400, got %d", rec.Code)
	}

	// Wrong origin POST /oauth/authorize must be refused.
	badApprove := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/oauth/authorize", strings.NewReader("transaction="+txn))
	badApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badApprove.Header.Set("Origin", "https://evil.example")
	badApprove.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	store.ApproveAuthorize(rec, badApprove, cfg)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected bad Origin 400, got %d", rec.Code)
	}

	// 3. Valid POST /oauth/authorize -> 303 to PocketID.
	approveReq := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/oauth/authorize", strings.NewReader("transaction="+txn))
	approveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveReq.Header.Set("Origin", "https://mcp.example.com")
	approveReq.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	store.ApproveAuthorize(rec, approveReq, cfg)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), oidc.server.URL+"/authorize?") {
		t.Fatalf("expected 303 to PocketID, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 4. GET /oauth/callback without cookie is rejected; with cookie succeeds.
	cbNoCookie := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/callback?code=pidcode&state="+txn, nil)
	rec = httptest.NewRecorder()
	store.OAuthCallback(rec, cbNoCookie, cfg)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected callback without cookie to fail, got %d", rec.Code)
	}

	cbReq := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/callback?code=pidcode&state="+txn, nil)
	cbReq.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	store.OAuthCallback(rec, cbReq, cfg)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 success page, got %d: %s", rec.Code, rec.Body.String())
	}
	codeMatch := regexp.MustCompile(`code=([^&"]+)`).FindStringSubmatch(rec.Body.String())
	if len(codeMatch) < 2 {
		t.Fatalf("missing authorization code in success HTML: %s", rec.Body.String())
	}
	mcpCode := codeMatch[1]

	// 5. POST /oauth/token exchanges code for access + refresh tokens.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {mcpCode},
		"redirect_uri":  {ClaudeWebAuthCallback},
		"client_id":     {regResp.ClientID},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	store.ExchangeToken(rec, tokReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected 200 no-store token response, got %d: %s", rec.Code, rec.Body.String())
	}
	var tok1 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tok1)

	// Verify token opens /mcp and carries identity.
	info := store.VerifyAccessToken(tok1.AccessToken, []string{"https://mcp.example.com/mcp"}, "https://mcp.example.com/mcp/read")
	if info == nil || info.Actor != "owner@example.com" {
		t.Fatalf("unexpected AuthInfo: %+v", info)
	}

	// Reload from disk preserves client and tokens.
	store.Reload()
	if store.VerifyAccessToken(tok1.AccessToken, []string{"https://mcp.example.com/mcp"}, "") == nil {
		t.Fatal("expected token to survive disk reload")
	}

	// 6. Refresh token rotation + reuse detection revokes entire family.
	rtForm := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok1.RefreshToken}, "client_id": {regResp.ClientID}}
	rtReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rtForm.Encode()))
	rtReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	store.ExchangeToken(rec, rtReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected refresh 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var tok2 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tok2)

	// Replay of rotated-away tok1.RefreshToken revokes tok2's family!
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(rtForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	store.ExchangeToken(rec, replayReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected replay 400, got %d", rec.Code)
	}
	if store.IsOAuthAccessToken(tok2.AccessToken) {
		t.Fatal("expected refresh replay to revoke successor access token")
	}
}

func TestOIDCRejectsBadIssuerAndInsecureEndpoint(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	cases := []map[string]string{
		{
			"issuer":                 "https://other.example",
			"authorization_endpoint": "https://id.example/authorize",
			"token_endpoint":         "https://id.example/token",
			"jwks_uri":               "https://id.example/jwks",
		},
		{
			"issuer":                 "https://id.example",
			"authorization_endpoint": "https://id.example/authorize",
			"token_endpoint":         "http://other.example/token",
			"jwks_uri":               "https://id.example/jwks",
		},
	}

	for _, payload := range cases {
		rt := roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			b, _ := json.Marshal(payload)
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.Write(b)
			return rec.Result(), nil
		})
		pc := NewPocketIDClient(rt)
		_, err := pc.BuildAuthURL(context.Background(), PocketIDConfig{
			Issuer: "https://id.example", ClientID: "c", ClientSecret: "s", Scopes: []string{"openid"},
		}, "https://mcp.example/oauth/callback", "st", "ch")
		if err == nil {
			t.Fatalf("expected discovery rejection for %+v", payload)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSessionsListAndRevokeAndSubjectAllowlist(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	stateFile := filepath.Join(t.TempDir(), "state.json")

	// Seed a TS-format oauth-state.json with a legacy numeric token and valid identity tokens.
	exp := time.Now().Add(time.Hour).UnixMilli()
	rawState := map[string]any{
		"clients": [][2]any{
			{"c1", map[string]any{"clientId": "c1", "clientIdIssuedAt": time.Now().Unix(), "redirectUris": []string{"http://localhost/cb"}, "clientName": "MyApp"}},
		},
		"accessTokens": [][2]any{
			{SHA256Base64URL("legacy_num"), exp},
			{SHA256Base64URL("tok_unverified"), map[string]any{"clientId": "c1", "scopes": []string{"mcp"}, "identity": map[string]any{"subject": "sub-u", "email": "alice@example.com", "emailVerified": false}, "familyId": "f1", "expiresAt": exp}},
			{SHA256Base64URL("tok_verified"), map[string]any{"clientId": "c1", "scopes": []string{"mcp"}, "identity": map[string]any{"subject": "sub-v", "email": "alice@example.com", "emailVerified": true}, "familyId": "f2", "expiresAt": exp}},
		},
	}
	b, _ := json.Marshal(rawState)
	_ = os.WriteFile(stateFile, b, 0o600)

	store, err := NewStore(StoreOptions{StatePath: stateFile, NoPruner: true})
	if err != nil {
		t.Fatal(err)
	}

	// Legacy numeric token dropped.
	if store.IsOAuthAccessToken("legacy_num") {
		t.Fatal("legacy numeric token must be rejected")
	}

	// Email allowlist honors emailVerified only.
	t.Setenv("MCP_ALLOWED_SUBJECTS", "alice@example.com")
	if store.IsOAuthAccessToken("tok_unverified") {
		t.Fatal("unverified email must not match MCP_ALLOWED_SUBJECTS")
	}
	if !store.IsOAuthAccessToken("tok_verified") {
		t.Fatal("verified email should match MCP_ALLOWED_SUBJECTS")
	}

	// Session listing exposes no tokens, revoking removes them.
	sessions := store.ListSessions()
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}
	revoked := store.RevokeSessions(RevokeFilter{Actor: "sub-v"})
	if revoked != 1 || store.IsOAuthAccessToken("tok_verified") {
		t.Fatalf("expected sub-v revoked, revoked=%d", revoked)
	}
}

func TestParseFormOrJSONIsLenient(t *testing.T) {
	body := "grant_type=authorization_code&code=abc%2Fdef&bad=%zz%4&note=a+b%20c&code=second&x;y=1"
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got, err := ParseFormOrJSON(req)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"grant_type": "authorization_code",
		"code":       "abc/def",
		"bad":        "%zz%4",
		"note":       "a b c",
		"x;y":        "1",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
}

func TestConsentOriginAllowed(t *testing.T) {
	const want = "https://mcp.example.com"
	cases := []struct {
		name, origin, site string
		ok                 bool
	}{
		{"exact origin", want, "", true},
		{"foreign origin", "https://evil.example", "same-origin", false},
		{"null origin same-origin fetch", "null", "same-origin", true},
		{"null origin cross-site fetch", "null", "cross-site", false},
		{"missing origin same-origin fetch", "", "same-origin", true},
		{"missing origin no fetch metadata", "", "", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.site != "" {
			req.Header.Set("Sec-Fetch-Site", tc.site)
		}
		if got := consentOriginAllowed(req, want); got != tc.ok {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.ok)
		}
	}
}
