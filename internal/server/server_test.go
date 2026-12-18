package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/config"
	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
	"github.com/vmhq/vmhq-mcp/internal/services"
)

const testStaticToken = "tttttttttttttttttttttttttttttttttttttttttttttttt"

func newTestConfig(overrides func(*config.AppConfig)) config.AppConfig {
	cfg := config.AppConfig{
		Port:              3010,
		PublicURL:         "https://mcp.example.com",
		IconURL:           "https://mcp.example.com/icon.svg",
		AccessToken:       testStaticToken,
		StaticTokenTier:   endpoints.StaticTierAdmin,
		UpstreamTimeoutMs: 30_000,
		Services: []services.ServiceDefinition{
			{
				ID:                services.ServiceSearXNG,
				Title:             "SearXNG",
				BaseURL:           "http://searxng.invalid",
				Auth:              services.ServiceAuth{Type: services.AuthNone},
				DefaultPathPrefix: "/",
			},
		},
	}
	if overrides != nil {
		overrides(&cfg)
	}
	return cfg
}

func newTestServer(t *testing.T, cfg config.AppConfig, store *oauth.Store) http.Handler {
	t.Helper()
	t.Setenv("MCP_LOG_LEVEL", "silent")
	if store == nil {
		var err error
		store, err = oauth.NewStore(oauth.StoreOptions{
			StatePath: filepath.Join(t.TempDir(), "oauth-state.json"),
			NoPruner:  true,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	lim := ratelimit.New()
	t.Cleanup(lim.Close)

	return NewHandler(cfg, HandlerOptions{
		IconSVG:     "<svg/>",
		OAuthStore:  store,
		RateLimiter: lim,
		ClientIPOpts: func(r *http.Request) ratelimit.ClientIPOptions {
			f := false
			return ratelimit.ClientIPOptions{TrustProxy: &f, SocketIP: r.RemoteAddr}
		},
	})
}

func TestSecurityHeadersHealthIconAndMetadata(t *testing.T) {
	h := newTestServer(t, newTestConfig(nil), nil)

	// /health with HTTPS publicUrl carries HSTS + common security headers.
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	for _, hdr := range []string{"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "X-Permitted-Cross-Domain-Policies"} {
		if rec.Header().Get(hdr) == "" {
			t.Errorf("missing security header %s on /health", hdr)
		}
	}

	// HTTP publicUrl omits HSTS.
	hHTTP := newTestServer(t, newTestConfig(func(c *config.AppConfig) { c.PublicURL = "http://localhost:3010" }), nil)
	rec = httptest.NewRecorder()
	hHTTP.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost:3010/health", nil))
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS should not be set for HTTP publicUrl")
	}

	// /icon.svg
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/icon.svg", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/svg+xml" || rec.Body.String() != "<svg/>" {
		t.Fatalf("unexpected /icon.svg response: %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// RFC 9728 protected-resource metadata per endpoint + 404 on unknown subpath.
	for _, tc := range []struct {
		path   string
		status int
		res    string
	}{
		{"/.well-known/oauth-protected-resource", 200, "https://mcp.example.com/mcp"},
		{"/.well-known/oauth-protected-resource/mcp/read", 200, "https://mcp.example.com/mcp/read"},
		{"/.well-known/oauth-protected-resource/mcp/nope", 404, ""},
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mcp.example.com"+tc.path, nil))
		if rec.Code != tc.status {
			t.Fatalf("path %s: expected %d, got %d", tc.path, tc.status, rec.Code)
		}
		if tc.res != "" && !strings.Contains(rec.Body.String(), tc.res) {
			t.Fatalf("path %s: expected resource %q in %s", tc.path, tc.res, rec.Body.String())
		}
	}
}

func TestCORSAndOpenAPIAndDocs(t *testing.T) {
	h := newTestServer(t, newTestConfig(func(c *config.AppConfig) { c.CORSOrigin = "" }), nil)

	// OAuth preflight keeps wildcard.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "https://mcp.example.com/oauth/token", nil))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("unexpected OAuth OPTIONS: %d origin=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// /mcp preflight emits no wildcard when MCP_CORS_ORIGIN is unset.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "https://mcp.example.com/mcp", nil))
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected /mcp OPTIONS: %d origin=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if allow := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(allow, "Mcp-Method") || !strings.Contains(allow, "Mcp-Name") {
		t.Fatalf("/mcp preflight must allow the MCP request metadata headers, got %q", allow)
	}

	// Read-only static token denied on /openapi.json and /docs.
	hReadStatic := newTestServer(t, newTestConfig(func(c *config.AppConfig) { c.StaticTokenTier = endpoints.StaticTierRead }), nil)
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/openapi.json", nil)
	req.Header.Set("Authorization", "Bearer "+testStaticToken)
	rec = httptest.NewRecorder()
	hReadStatic.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected 401 with security headers on /openapi.json, got %d", rec.Code)
	}

	// Admin static token accesses /openapi.json and /docs with CSP.
	req = httptest.NewRequest(http.MethodGet, "https://mcp.example.com/openapi.json", nil)
	req.Header.Set("Authorization", "Bearer "+testStaticToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"3.0.3"`) || !strings.Contains(rec.Body.String(), `"/searxng/`) {
		t.Fatalf("unexpected /openapi.json: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "https://mcp.example.com/docs", nil)
	req.Header.Set("Authorization", "Bearer "+testStaticToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("unexpected /docs: %d csp=%q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}
}

func TestTierAccessAdminPinningAuthFailureRateLimitAndMCPFlow(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	const (
		pinnedClient = "vmhq_mine"
		otherClient  = "vmhq_other"
		tokPinned    = "vmhq_mcp_pinned_admin"
		tokOther     = "vmhq_mcp_other_admin"
		tokUnbound   = "vmhq_mcp_unbound"
	)
	t.Setenv("MCP_ADMIN_CLIENT_IDS", pinnedClient)

	statePath := filepath.Join(t.TempDir(), "tier-state.json")
	exp := time.Now().Add(time.Hour).UnixMilli()
	rawState := map[string]any{
		"clients": [][2]any{
			{pinnedClient, map[string]any{"clientId": pinnedClient, "clientIdIssuedAt": time.Now().Unix(), "redirectUris": []string{"http://localhost/cb"}}},
			{otherClient, map[string]any{"clientId": otherClient, "clientIdIssuedAt": time.Now().Unix(), "redirectUris": []string{"http://localhost/cb"}}},
		},
		"accessTokens": [][2]any{
			{oauth.SHA256Base64URL(tokPinned), map[string]any{"clientId": pinnedClient, "scopes": []string{"mcp"}, "resource": "https://mcp.example.com/mcp", "identity": map[string]any{"subject": "u1"}, "expiresAt": exp}},
			{oauth.SHA256Base64URL(tokOther), map[string]any{"clientId": otherClient, "scopes": []string{"mcp"}, "resource": "https://mcp.example.com/mcp", "identity": map[string]any{"subject": "u1"}, "expiresAt": exp}},
			{oauth.SHA256Base64URL(tokUnbound), map[string]any{"clientId": pinnedClient, "scopes": []string{"mcp"}, "identity": map[string]any{"subject": "u1"}, "expiresAt": exp}},
		},
	}
	b, _ := json.Marshal(rawState)
	_ = os.WriteFile(statePath, b, 0o600)

	store, err := oauth.NewStore(oauth.StoreOptions{StatePath: statePath, NoPruner: true})
	if err != nil {
		t.Fatal(err)
	}
	h := newTestServer(t, newTestConfig(func(c *config.AppConfig) {
		c.StaticTokenTier = endpoints.StaticTierRead
		c.AllowedHosts = []string{"mcp.example.com"}
	}), store)

	sendMCP := func(path, token, host, body, remoteIP string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com"+path, strings.NewReader(body))
		req.Host = host
		req.RemoteAddr = remoteIP
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`

	// Static token defaults to read only.
	if rec := sendMCP("/mcp/read", testStaticToken, "mcp.example.com", initBody, "10.0.0.1"); rec.Code != 200 {
		t.Fatalf("static token should open /mcp/read, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := sendMCP("/mcp", testStaticToken, "mcp.example.com", initBody, "10.0.0.2"); rec.Code != 401 {
		t.Fatalf("read static token must not open /mcp, got %d", rec.Code)
	}

	// Pinned admin opens both /mcp and /mcp/read.
	if rec := sendMCP("/mcp", tokPinned, "mcp.example.com", initBody, "10.0.0.3"); rec.Code != 200 {
		t.Fatalf("pinned admin should open /mcp, got %d", rec.Code)
	}
	if rec := sendMCP("/mcp/read", tokPinned, "mcp.example.com", initBody, "10.0.0.3"); rec.Code != 200 {
		t.Fatalf("pinned admin should open /mcp/read, got %d", rec.Code)
	}

	// Unpinned client's admin token refused on /mcp, allowed on /mcp/read.
	if rec := sendMCP("/mcp", tokOther, "mcp.example.com", initBody, "10.0.0.4"); rec.Code != 401 {
		t.Fatalf("unpinned client must be refused on /mcp, got %d", rec.Code)
	}
	if rec := sendMCP("/mcp/read", tokOther, "mcp.example.com", initBody, "10.0.0.5"); rec.Code != 200 {
		t.Fatalf("unpinned client should still open /mcp/read, got %d", rec.Code)
	}

	// Unbound token is read-only.
	if rec := sendMCP("/mcp/read", tokUnbound, "mcp.example.com", initBody, "10.0.0.6"); rec.Code != 200 {
		t.Fatalf("unbound token should open /mcp/read, got %d", rec.Code)
	}
	if rec := sendMCP("/mcp", tokUnbound, "mcp.example.com", initBody, "10.0.0.7"); rec.Code != 401 {
		t.Fatalf("unbound token must not open /mcp, got %d", rec.Code)
	}

	// DNS rebinding Host rejection (403).
	if rec := sendMCP("/mcp", tokPinned, "evil.example.com", initBody, "10.0.0.8"); rec.Code != 403 {
		t.Fatalf("expected 403 for disallowed Host header, got %d", rec.Code)
	}

	// Full tools/list and tools/call over HTTP JSON-RPC.
	listRec := sendMCP("/mcp", tokPinned, "mcp.example.com", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "10.0.0.9")
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), `"vmhq_sessions"`) || !strings.Contains(listRec.Body.String(), `"searxng_operation"`) {
		t.Fatalf("unexpected tools/list: %d %s", listRec.Code, listRec.Body.String())
	}
	// Modern (2026-07-28) stateless request through the full router.
	modernReq := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	modernReq.Host = "mcp.example.com"
	modernReq.RemoteAddr = "10.0.0.9"
	modernReq.Header.Set("Authorization", "Bearer "+tokPinned)
	modernReq.Header.Set("Content-Type", "application/json")
	modernReq.Header.Set("Accept", "application/json, text/event-stream")
	modernReq.Header.Set("MCP-Protocol-Version", "2026-07-28")
	modernReq.Header.Set("Mcp-Method", "tools/list")
	modernRec := httptest.NewRecorder()
	h.ServeHTTP(modernRec, modernReq)
	if modernRec.Code != 200 || !strings.Contains(modernRec.Body.String(), `"resultType":"complete"`) || !strings.Contains(modernRec.Body.String(), `"vmhq_sessions"`) {
		t.Fatalf("unexpected modern tools/list: %d %s", modernRec.Code, modernRec.Body.String())
	}
	callRec := sendMCP("/mcp/read", testStaticToken, "mcp.example.com", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vmhq_status","arguments":{}}}`, "10.0.0.9")
	if callRec.Code != 200 || !strings.Contains(callRec.Body.String(), `\"tier\": \"read\"`) {
		t.Fatalf("unexpected tools/call: %d %s", callRec.Code, callRec.Body.String())
	}

	// Repeated bad tokens trigger mcp_auth_failure 429 well before 120.
	saw429 := false
	for i := 0; i < 15; i++ {
		rec := sendMCP("/mcp", "wrong-token", "mcp.example.com", `{}`, "10.0.0.99")
		if rec.Code == http.StatusTooManyRequests {
			saw429 = true
			if rec.Header().Get("Retry-After") == "" {
				t.Fatal("missing Retry-After on 429")
			}
			break
		}
	}
	if !saw429 {
		t.Fatal("expected auth-failure rate limit 429")
	}

	// 413 oversized body.
	bigReq := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", strings.NewReader("{}"))
	bigReq.Header.Set("Content-Length", "99999999")
	bigReq.ContentLength = 99999999
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected 413 with security headers, got %d", rec.Code)
	}
}

func TestOAuthRouteDispatch(t *testing.T) {
	h := newTestServer(t, newTestConfig(nil), nil)
	for _, tc := range []struct {
		method, path string
		code         int
		want         string
	}{
		{"POST", "/oauth/register", 400, "invalid_redirect_uris"},
		{"GET", "/oauth/authorize", 400, "Identity provider is not configured"},
		{"POST", "/oauth/authorize", 400, "Invalid consent origin"},
		{"GET", "/oauth/callback?error=denied", 400, "denied the sign-in"},
		{"POST", "/oauth/token", 400, "unsupported_grant_type"},
		{"POST", "/oauth/revoke", 400, "invalid_request"},
		{"GET", "/oauth/token", 404, "not_found"},
		{"POST", "/oauth/callback", 404, "not_found"},
		{"GET", "/oauth/unknown", 404, "not_found"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s %s: got %d, expected %d containing %q", tc.method, tc.path, rec.Code, tc.code, tc.want)
		}
	}
}
