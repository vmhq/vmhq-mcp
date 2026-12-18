package services

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/env"
)

func mapEnv(m map[string]string) env.Reader {
	return func(name string, fallback ...string) string {
		if v, ok := m[name]; ok && v != "" {
			return v
		}
		if len(fallback) > 0 {
			return fallback[0]
		}
		return ""
	}
}

func TestIsPrivateHost(t *testing.T) {
	private := []string{
		"localhost", "127.0.0.1", "10.0.0.5", "192.168.3.10", "172.16.0.1",
		"172.31.255.254", "169.254.1.1", "100.64.0.1", "100.127.255.1",
		"::1", "[::1]", "fd12:3456::1", "fc00::1", "fe80::1",
		"pve.local", "dns.internal",
	}
	for _, h := range private {
		if !IsPrivateHost(h) {
			t.Errorf("expected %q to be private", h)
		}
	}

	public := []string{"example.com", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "2001:db8::1"}
	for _, h := range public {
		if IsPrivateHost(h) {
			t.Errorf("expected %q to be public", h)
		}
	}
}

func TestRegistryLoadingAndInsecureTLS(t *testing.T) {
	var proxmoxEntry RegistryEntry
	for _, e := range Registry {
		if e.ID == ServiceProxmox {
			proxmoxEntry = e
		}
	}

	// Disabled flag skips even when BASE_URL is set.
	svc, err := FromRegistryEntry(proxmoxEntry, mapEnv(map[string]string{
		"PROXMOX_BASE_URL": "https://192.168.3.10:8006",
		"PROXMOX_ENABLED":  "false",
	}))
	if err != nil || svc != nil {
		t.Fatalf("expected disabled service to be nil, got %+v err=%v", svc, err)
	}

	// Insecure TLS rejected on public host.
	_, err = FromRegistryEntry(proxmoxEntry, mapEnv(map[string]string{
		"PROXMOX_BASE_URL":     "https://pve.example.com:8006",
		"PROXMOX_INSECURE_TLS": "true",
	}))
	if err == nil || !strings.Contains(err.Error(), "private-network") {
		t.Fatalf("expected public insecure TLS rejection, got %v", err)
	}

	// Private host with paired admin + read tokens succeeds.
	svc, err = FromRegistryEntry(proxmoxEntry, mapEnv(map[string]string{
		"PROXMOX_BASE_URL":          "https://192.168.3.10:8006",
		"PROXMOX_INSECURE_TLS":      "true",
		"PROXMOX_TOKEN_ID":          "root@pam!admin",
		"PROXMOX_TOKEN_SECRET":      "secret-a",
		"PROXMOX_READ_TOKEN_ID":     "audit@pam!ro",
		"PROXMOX_READ_TOKEN_SECRET": "secret-r",
	}))
	if err != nil || svc == nil || !svc.InsecureTLS || svc.ReadAuth == nil {
		t.Fatalf("unexpected proxmox service: %+v err=%v", svc, err)
	}
	if svc.Auth.Value != "PVEAPIToken=root@pam!admin=secret-a" || svc.ReadAuth.Value != "PVEAPIToken=audit@pam!ro=secret-r" {
		t.Fatalf("unexpected auth headers: auth=%+v readAuth=%+v", svc.Auth, svc.ReadAuth)
	}
}

func TestNextDNSRegistryLoading(t *testing.T) {
	var nextdnsEntry RegistryEntry
	found := false
	for _, e := range Registry {
		if e.ID == ServiceNextDNS {
			nextdnsEntry = e
			found = true
		}
	}
	if !found {
		t.Fatal("ServiceNextDNS not found in Registry")
	}

	// Unconfigured (neither BASE_URL nor API_KEY) stays disabled.
	svc, err := FromRegistryEntry(nextdnsEntry, mapEnv(map[string]string{}))
	if err != nil || svc != nil {
		t.Fatalf("expected unconfigured nextdns to be nil, got %+v err=%v", svc, err)
	}

	// Setting NEXTDNS_API_KEY alone activates default https://api.nextdns.io.
	svc, err = FromRegistryEntry(nextdnsEntry, mapEnv(map[string]string{
		"NEXTDNS_API_KEY": "ndns_secret",
	}))
	if err != nil || svc == nil {
		t.Fatalf("expected nextdns enabled via API key, got %+v err=%v", svc, err)
	}
	if svc.BaseURL != "https://api.nextdns.io" || svc.PingPath != "/profiles" {
		t.Fatalf("unexpected nextdns defaults: %+v", svc)
	}
	if svc.Auth.Type != AuthHeader || svc.Auth.HeaderName != "X-Api-Key" || svc.Auth.TokenEnv != "NEXTDNS_API_KEY" {
		t.Fatalf("unexpected nextdns auth: %+v", svc.Auth)
	}

	// Custom NEXTDNS_BASE_URL overrides default and works even without API key at startup.
	svc, err = FromRegistryEntry(nextdnsEntry, mapEnv(map[string]string{
		"NEXTDNS_BASE_URL": "https://nextdns-proxy.internal",
	}))
	if err != nil || svc == nil || svc.BaseURL != "https://nextdns-proxy.internal" {
		t.Fatalf("expected custom nextdns base URL, got %+v err=%v", svc, err)
	}

	// NEXTDNS_ENABLED=false disables even when both URL and API key are set.
	svc, err = FromRegistryEntry(nextdnsEntry, mapEnv(map[string]string{
		"NEXTDNS_BASE_URL": "https://api.nextdns.io",
		"NEXTDNS_API_KEY":  "ndns_secret",
		"NEXTDNS_ENABLED":  "false",
	}))
	if err != nil || svc != nil {
		t.Fatalf("expected disabled nextdns to be nil, got %+v err=%v", svc, err)
	}

	if cat, ok := CatalogFor(ServiceNextDNS); !ok || len(cat.Endpoints) == 0 {
		t.Fatalf("expected populated NextDNS API catalog, got ok=%v len=%d", ok, len(cat.Endpoints))
	}
}

func TestBuildURLAndInterpolatePath(t *testing.T) {
	p, err := InterpolatePath("/v1/entries/{entryID}", map[string]any{"entryID": 42})
	if err != nil || p != "/v1/entries/42" {
		t.Fatalf("unexpected interpolated path: %q err=%v", p, err)
	}
	if _, err := InterpolatePath("/v1/entries/{entryID}", nil); err == nil {
		t.Fatal("expected error for missing path param")
	}

	svc := ServiceDefinition{ID: ServiceMiniflux, BaseURL: "https://miniflux.example"}
	if _, err := BuildURL(svc, RequestInput{Method: MethodGET, Path: "https://evil.example/steal"}); err == nil {
		t.Fatal("expected absolute URL rejection")
	}
	if _, err := BuildURL(svc, RequestInput{Method: MethodGET, Path: "//evil.example/steal"}); err != nil {
		// leading slashes stripped; make sure it stays on miniflux.example
		t.Fatalf("unexpected err: %v", err)
	} else {
		u, _ := BuildURL(svc, RequestInput{Method: MethodGET, Path: "//evil.example/steal"})
		if u.Host != "miniflux.example" {
			t.Fatalf("URL escaped origin: %s", u.String())
		}
	}
}

func TestCallServiceHeadersRedirectsAndProjection(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("TEST_TOKEN", "server-secret")

	var gotHeaders http.Header
	hops := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/headers":
			gotHeaders = r.Header.Clone()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":1,"title":"ok","secret":"drop"}`))
		case "/v1/redirect-ok":
			w.Header().Set("Location", "/v1/headers")
			w.WriteHeader(http.StatusFound)
		case "/v1/redirect-cross":
			w.Header().Set("Location", "https://attacker.example/steal")
			w.WriteHeader(http.StatusFound)
		case "/v1/redirect-loop":
			hops++
			w.Header().Set("Location", "/v1/redirect-loop")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer ts.Close()

	svc := ServiceDefinition{
		ID:      ServiceMiniflux,
		Title:   "Miniflux",
		BaseURL: ts.URL,
		Auth:    ServiceAuth{Type: AuthHeader, TokenEnv: "TEST_TOKEN", HeaderName: "X-Auth-Token"},
	}

	// Blocked headers stripped, auth injected, fields filtered.
	res := CallService(context.Background(), svc, RequestInput{
		Method: MethodGET,
		Path:   "/v1/headers",
		Headers: map[string]string{
			"Authorization":   "Bearer spoof",
			"X-Auth-Token":    "spoof",
			"X-Forwarded-For": "1.2.3.4",
			"X-Custom":        "kept",
		},
		Fields: []string{"id", "title"},
	}, CallOptions{})

	if !res.IsResponse() || !res.Response.OK {
		t.Fatalf("expected ok response, got %+v", res)
	}
	if gotHeaders.Get("X-Auth-Token") != "server-secret" {
		t.Fatalf("expected server auth token, got %q", gotHeaders.Get("X-Auth-Token"))
	}
	if gotHeaders.Get("Authorization") != "" || gotHeaders.Get("X-Forwarded-For") != "" {
		t.Fatalf("blocked headers leaked: %+v", gotHeaders)
	}
	if gotHeaders.Get("X-Custom") != "kept" {
		t.Fatalf("expected custom header on admin tier")
	}
	bodyMap, ok := res.Response.Body.(map[string]any)
	if !ok || bodyMap["secret"] != nil || bodyMap["title"] != "ok" {
		t.Fatalf("unexpected projected body: %#v", res.Response.Body)
	}

	// Same-origin redirect succeeds.
	res = CallService(context.Background(), svc, RequestInput{Method: MethodGET, Path: "/v1/redirect-ok"}, CallOptions{})
	if !res.IsResponse() || !res.Response.OK {
		t.Fatalf("expected same-origin redirect to succeed, got %+v", res)
	}

	// Cross-origin redirect blocked.
	res = CallService(context.Background(), svc, RequestInput{Method: MethodGET, Path: "/v1/redirect-cross"}, CallOptions{})
	if res.IsResponse() || res.Error == nil || res.Error.Type != ErrUpstreamRedirectBlocked {
		t.Fatalf("expected upstream_redirect_blocked, got %+v", res)
	}

	// Redirect loop capped at 3 hops.
	res = CallService(context.Background(), svc, RequestInput{Method: MethodGET, Path: "/v1/redirect-loop"}, CallOptions{})
	if res.IsResponse() || res.Error == nil || res.Error.Type != ErrUpstreamTooManyRedirects {
		t.Fatalf("expected upstream_too_many_redirects, got %+v", res)
	}

	// AllowURL blocks redirect before fetching target.
	res = CallService(context.Background(), svc, RequestInput{Method: MethodGET, Path: "/v1/redirect-ok"}, CallOptions{
		AllowURL: func(u *url.URL) bool { return u.Path == "/v1/redirect-ok" },
	})
	if res.IsResponse() || res.Error == nil || !strings.Contains(res.Error.Message, "not_available_on_read_tier") {
		t.Fatalf("expected read-tier redirect block, got %+v", res)
	}
}

func TestCallServiceKeepsUpstreamStatusText(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	transport := statusRT(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 418,
			Status:     "418 Custom Reason",
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader("x")),
			Request:    r,
		}, nil
	})
	svc := ServiceDefinition{ID: ServiceSearXNG, Title: "SearXNG", BaseURL: "http://searxng.local", Auth: ServiceAuth{Type: AuthNone}}
	res := CallService(context.Background(), svc, RequestInput{Method: MethodGET, Path: "/"}, CallOptions{Transport: transport})
	if res.Response == nil || res.Response.StatusText != "Custom Reason" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

type statusRT func(*http.Request) (*http.Response, error)

func (f statusRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCallServiceRequestBodyAndRedirects(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	svc := ServiceDefinition{ID: ServiceMiniflux, BaseURL: "https://service.example"}
	for _, tc := range []struct {
		body              any
		contentType, want string
	}{
		{map[string]any{"name": "test"}, "application/json", `{"name":"test"}`},
		{"test", "text/plain", "test"},
	} {
		calls := 0
		transport := statusRT(func(req *http.Request) (*http.Response, error) {
			calls++
			body, err := io.ReadAll(req.Body)
			if err != nil || string(body) != tc.want || req.Header.Get("Content-Type") != tc.contentType {
				t.Errorf("unexpected payload %q, headers %v, err %v", body, req.Header, err)
			}
			rec := httptest.NewRecorder()
			rec.Header().Set("Location", "/target")
			rec.WriteHeader(http.StatusTemporaryRedirect)
			return rec.Result(), nil
		})
		input := RequestInput{Method: MethodPOST, Path: "/submit", Body: tc.body}
		if tc.contentType == "text/plain" {
			input.Headers = map[string]string{"Content-Type": tc.contentType}
		}
		got := CallService(t.Context(), svc, input, CallOptions{Transport: transport})
		if calls != 1 || !got.IsResponse() || got.Response.Status != 307 || got.Error == nil || got.Error.Retryable {
			t.Fatalf("unexpected redirect handling: %+v", got)
		}
	}
}

func TestCallServiceFailures(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	svc := ServiceDefinition{ID: ServiceMiniflux, BaseURL: "https://service.example"}
	for _, tc := range []struct {
		body  any
		err   error
		want  NormalizedErrorType
		retry bool
	}{
		{make(chan int), nil, ErrInvalidRequest, false},
		{nil, context.DeadlineExceeded, ErrUpstreamTimeout, true},
		{nil, io.ErrUnexpectedEOF, ErrUpstreamNetworkError, true},
	} {
		transport := statusRT(func(*http.Request) (*http.Response, error) {
			if tc.err == nil {
				t.Fatal("invalid body reached transport")
			}
			return nil, tc.err
		})
		got := CallService(t.Context(), svc, RequestInput{Method: MethodPOST, Path: "/submit", Body: tc.body}, CallOptions{Transport: transport})
		if got.IsResponse() || got.Error == nil || got.Error.Type != tc.want || got.Error.Retryable != tc.retry {
			t.Errorf("expected %s, got %+v", tc.want, got.Error)
		}
	}
}
