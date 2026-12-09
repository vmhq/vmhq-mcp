package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testCIMDClientID = "https://app.example.com/oauth/client-metadata.json"

func TestIsClientIDMetadataURL(t *testing.T) {
	valid := []string{
		testCIMDClientID,
		"https://app.example.com:8443/client",
		"https://app.example.com/client?v=1",
	}
	for _, u := range valid {
		if !IsClientIDMetadataURL(u) {
			t.Errorf("expected %q to be a metadata URL", u)
		}
	}
	invalid := []string{
		"vmhq_abc123",
		"http://app.example.com/client.json",
		"https://app.example.com",
		"https://app.example.com/",
		"https://app.example.com/client.json#frag",
		"https://user:pw@app.example.com/client.json",
		"https://app.example.com/a/../client.json",
		"https://app.example.com/./client.json",
	}
	for _, u := range invalid {
		if IsClientIDMetadataURL(u) {
			t.Errorf("expected %q NOT to be a metadata URL", u)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	public := []string{"1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"}
	for _, a := range public {
		if !IsPublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("expected %s public", a)
		}
	}
	private := []string{"127.0.0.1", "10.0.0.1", "192.168.3.10", "172.16.0.1", "169.254.169.254", "100.64.1.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "224.0.0.1"}
	for _, a := range private {
		if IsPublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("expected %s NOT public", a)
		}
	}
}

func TestParseClientMetadataValidation(t *testing.T) {
	good := `{"client_id":"` + testCIMDClientID + `","client_name":"App","redirect_uris":["https://app.example.com/cb","javascript:alert(1)"]}`
	md, err := parseClientMetadata(testCIMDClientID, []byte(good))
	if err != nil || md.ClientName != "App" || len(md.RedirectURIs) != 1 || md.RedirectURIs[0] != "https://app.example.com/cb" {
		t.Fatalf("unexpected parse: %+v %v", md, err)
	}

	bad := map[string]string{
		"client_id mismatch":   `{"client_id":"https://evil.example/c.json","client_name":"A","redirect_uris":["https://a.example/cb"]}`,
		"missing client_name":  `{"client_id":"` + testCIMDClientID + `","redirect_uris":["https://a.example/cb"]}`,
		"no redirect_uris":     `{"client_id":"` + testCIMDClientID + `","client_name":"A"}`,
		"only bad redirects":   `{"client_id":"` + testCIMDClientID + `","client_name":"A","redirect_uris":["http://a.example/cb"]}`,
		"confidential client":  `{"client_id":"` + testCIMDClientID + `","client_name":"A","redirect_uris":["https://a.example/cb"],"token_endpoint_auth_method":"client_secret_basic"}`,
		"not an object":        `["x"]`,
		"wrong redirect types": `{"client_id":"` + testCIMDClientID + `","client_name":"A","redirect_uris":"https://a.example/cb"}`,
	}
	for name, body := range bad {
		if _, err := parseClientMetadata(testCIMDClientID, []byte(body)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCacheTTL(t *testing.T) {
	cases := map[string]time.Duration{
		"":                     CIMDDefaultTTL,
		"max-age=60":           time.Minute,
		"public, max-age=7200": CIMDMaxTTL,
		"no-store":             0,
		"max-age=60, no-cache": 0,
		"max-age=abc":          CIMDDefaultTTL,
	}
	for in, want := range cases {
		if got := cacheTTL(in); got != want {
			t.Errorf("cacheTTL(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCIMDFetcherRejectsRedirectsAndNonJSON(t *testing.T) {
	respond := func(status int, contentType, body string, headers map[string]string) http.RoundTripper {
		return roundTripFunc(func(*http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			for k, v := range headers {
				rec.Header().Set(k, v)
			}
			if contentType != "" {
				rec.Header().Set("Content-Type", contentType)
			}
			rec.WriteHeader(status)
			_, _ = rec.WriteString(body)
			return rec.Result(), nil
		})
	}
	doc := `{"client_id":"` + testCIMDClientID + `","client_name":"App","redirect_uris":["https://app.example.com/cb"]}`

	cases := map[string]http.RoundTripper{
		"redirect": respond(http.StatusFound, "", "", map[string]string{"Location": "https://evil.example/x.json"}),
		"html":     respond(http.StatusOK, "text/html", doc, nil),
		"too big":  respond(http.StatusOK, "application/json", `{"pad":"`+strings.Repeat("x", CIMDMaxBytes)+`"}`, nil),
		"404":      respond(http.StatusNotFound, "application/json", doc, nil),
	}
	for name, rt := range cases {
		if _, err := NewCIMDFetcher(rt).Fetch(t.Context(), testCIMDClientID); err == nil {
			t.Errorf("%s: expected fetch error", name)
		}
	}

	// Successful fetches are cached per Cache-Control.
	var calls atomic.Int32
	counting := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return respond(http.StatusOK, "application/json", doc, map[string]string{"Cache-Control": "max-age=60"}).RoundTrip(r)
	})
	f := NewCIMDFetcher(counting)
	for range 3 {
		if _, err := f.Fetch(t.Context(), testCIMDClientID); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected one fetch thanks to caching, got %d", calls.Load())
	}
}

func TestDefaultCIMDTransportRefusesPrivateHosts(t *testing.T) {
	// The real transport must refuse to dial loopback, even over https.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := NewCIMDFetcher(nil).Fetch(t.Context(), srv.URL+"/client.json"); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("expected non-public address refusal, got %v", err)
	}
}

func TestCIMDAuthorizationFlowAndIssuer(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("MCP_ALLOWED_REDIRECT_HOSTS", "claude.ai")
	t.Setenv("MCP_ADMIN_CLIENT_IDS", testCIMDClientID)
	t.Setenv("MCP_ALLOWED_SUBJECTS", "")

	doc := map[string]any{
		"client_id":                  testCIMDClientID,
		"client_name":                "Example MCP Client",
		"redirect_uris":              []string{ClaudeWebAuthCallback, "http://127.0.0.1:3000/callback"},
		"token_endpoint_auth_method": "none",
	}
	cimdTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.URL.String() != testCIMDClientID {
			rec.WriteHeader(http.StatusNotFound)
			return rec.Result(), nil
		}
		rec.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rec).Encode(doc)
		return rec.Result(), nil
	})

	store, err := NewStore(StoreOptions{StatePath: filepath.Join(t.TempDir(), "state.json"), NoPruner: true, CIMDTransport: cimdTransport})
	if err != nil {
		t.Fatal(err)
	}
	oidc := newFakeOIDC(t, map[string]any{"sub": "user-sub-1", "email": "owner@example.com", "email_verified": true})
	cfg := Config{
		PublicURL: "https://mcp.example.com",
		PocketID:  &PocketIDConfig{Issuer: oidc.server.URL, ClientID: "pocket-client", ClientSecret: "pocket-secret", Scopes: []string{"openid", "email"}},
	}

	// Authorization server metadata advertises CIMD and iss.
	rec := httptest.NewRecorder()
	AuthorizationServerMetadata(rec, cfg, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/.well-known/oauth-authorization-server", nil))
	var meta map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if meta["client_id_metadata_document_supported"] != true || meta["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("unexpected AS metadata: %v", meta)
	}

	verifier := "verifier-secret-value-1234567890"
	authorize := func(redirectURI string) *httptest.ResponseRecorder {
		q := url.Values{
			"client_id":             {testCIMDClientID},
			"redirect_uri":          {redirectURI},
			"code_challenge":        {SHA256Base64URL(verifier)},
			"code_challenge_method": {"S256"},
			"state":                 {"st"},
			"resource":              {"https://mcp.example.com/mcp"},
		}
		rec := httptest.NewRecorder()
		store.BeginAuthorize(rec, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/authorize?"+q.Encode(), nil), cfg)
		return rec
	}

	// A redirect URI not listed in the document is refused.
	if rec := authorize("https://claude.ai/other"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected unlisted redirect refused, got %d", rec.Code)
	}

	// Loopback redirect from a CIMD client gets the extra warning.
	if rec := authorize("http://127.0.0.1:49152/callback"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "localhost") {
		t.Fatalf("expected loopback warning, got %d", rec.Code)
	}

	rec = authorize(ClaudeWebAuthCallback)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Example MCP Client") || !strings.Contains(rec.Body.String(), "app.example.com") {
		t.Fatalf("expected consent naming client and metadata host, got %d: %s", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	txn := regexp.MustCompile(`name="transaction" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())[1]

	approve := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/oauth/authorize", strings.NewReader("transaction="+txn))
	approve.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approve.Header.Set("Origin", "https://mcp.example.com")
	approve.AddCookie(cookie)
	rec = httptest.NewRecorder()
	store.ApproveAuthorize(rec, approve, cfg)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("approve: %d", rec.Code)
	}

	cb := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/oauth/callback?code=pidcode&state="+txn, nil)
	cb.AddCookie(cookie)
	rec = httptest.NewRecorder()
	store.OAuthCallback(rec, cb, cfg)
	if rec.Code != http.StatusOK {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body.String())
	}
	href := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if len(href) < 2 {
		t.Fatalf("missing redirect link: %s", rec.Body.String())
	}
	redirect, err := url.Parse(strings.ReplaceAll(href[1], "&amp;", "&"))
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Query().Get("iss") != "https://mcp.example.com" || redirect.Query().Get("state") != "st" {
		t.Fatalf("authorization response missing iss/state: %s", redirect)
	}

	// The URL client_id exchanges the code like any registered client.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {redirect.Query().Get("code")},
		"redirect_uri":  {ClaudeWebAuthCallback},
		"client_id":     {testCIMDClientID},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	store.ExchangeToken(rec, tokReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("token exchange: %d %s", rec.Code, rec.Body.String())
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tok)
	if info := store.VerifyAccessToken(tok.AccessToken, []string{"https://mcp.example.com/mcp"}, ""); info == nil {
		t.Fatal("expected CIMD token to open /mcp")
	}

	// Disabled CIMD refuses URL client_ids and stops advertising it.
	cfg.DisableCIMD = true
	if rec := authorize(ClaudeWebAuthCallback); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MCP_OAUTH_CIMD") {
		t.Fatalf("expected disabled CIMD refusal, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	AuthorizationServerMetadata(rec, cfg, httptest.NewRequest(http.MethodGet, "https://mcp.example.com/.well-known/oauth-authorization-server", nil))
	meta = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if meta["client_id_metadata_document_supported"] != false {
		t.Fatalf("expected CIMD unadvertised, got %v", meta["client_id_metadata_document_supported"])
	}
}

func TestRegisterClientEchoesApplicationType(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("MCP_ALLOWED_REDIRECT_HOSTS", "")
	store, err := NewStore(StoreOptions{StatePath: filepath.Join(t.TempDir(), "state.json"), NoPruner: true})
	if err != nil {
		t.Fatal(err)
	}
	register := func(body string) map[string]any {
		rec := httptest.NewRecorder()
		store.RegisterClient(rec, httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(body)))
		if rec.Code != http.StatusCreated {
			t.Fatalf("register: %d %s", rec.Code, rec.Body.String())
		}
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp
	}
	if got := register(`{"application_type":"native","redirect_uris":["http://127.0.0.1:3000/cb"]}`)["application_type"]; got != "native" {
		t.Fatalf("expected native echoed, got %v", got)
	}
	if _, has := register(`{"application_type":"bogus","redirect_uris":["http://127.0.0.1:3000/cb"]}`)["application_type"]; has {
		t.Fatal("unknown application_type must not be echoed")
	}
}
