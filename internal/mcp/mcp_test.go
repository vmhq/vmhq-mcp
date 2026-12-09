package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type stubSessions struct {
	items   []any
	revoked int
}

func (s *stubSessions) List() []any { return s.items }
func (s *stubSessions) Revoke(filter SessionRevokeFilter) int {
	s.revoked++
	return 2
}

func TestTierToolRegistration(t *testing.T) {
	sshCfg := &ssh.Config{Host: "192.168.3.10", Port: 22, User: "root", ContainerShell: "/bin/sh", JobDir: "/var/log/vmhq-mcp"}
	svcs := []services.ServiceDefinition{
		{ID: services.ServiceMiniflux, Title: "Miniflux", BaseURL: "https://miniflux.example", Auth: services.ServiceAuth{Type: services.AuthNone}, DefaultPathPrefix: "/v1"},
	}

	adminSrv := NewServer(ServerOptions{Services: svcs, ProxmoxSSH: sshCfg, Tier: endpoints.TierAdmin, Sessions: &stubSessions{}})
	readSrv := NewServer(ServerOptions{Services: svcs, ProxmoxSSH: sshCfg, Tier: endpoints.TierRead, Sessions: &stubSessions{}})

	hasTool := func(srv *Server, name string) bool {
		for _, td := range srv.Tools() {
			if td.Name == name {
				return true
			}
		}
		return false
	}

	for _, adminOnly := range []string{"proxmox_lxc_exec", "proxmox_node_exec", "vmhq_sessions"} {
		if !hasTool(adminSrv, adminOnly) {
			t.Errorf("expected admin tier to have %s", adminOnly)
		}
		if hasTool(readSrv, adminOnly) {
			t.Errorf("expected read tier NOT to register %s", adminOnly)
		}
	}
	for _, both := range []string{"vmhq_status", "vmhq_find_operation", "proxmox_lxc_list", "proxmox_job_status", "miniflux_api_reference", "miniflux_operation", "miniflux_request"} {
		if !hasTool(adminSrv, both) || !hasTool(readSrv, both) {
			t.Errorf("expected both tiers to have %s", both)
		}
	}
}

func TestReadPolicyMinifluxMutationRegressions(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	svc := services.ServiceDefinition{
		ID: services.ServiceMiniflux, Title: "Miniflux", BaseURL: "https://miniflux.example",
		Auth: services.ServiceAuth{Type: services.AuthNone}, DefaultPathPrefix: "/v1",
	}

	var requested []string
	transport := rtFunc(func(r *http.Request) (*http.Response, error) {
		requested = append(requested, r.URL.String())
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"content":"ok"}`)
		return rec.Result(), nil
	})

	for _, tier := range []endpoints.ToolTier{endpoints.TierRead, endpoints.TierAdmin} {
		srv := NewServer(ServerOptions{Services: []services.ServiceDefinition{svc}, Tier: tier, HTTPTransport: transport})

		variants := []struct {
			tool string
			args map[string]any
		}{
			{"miniflux_operation", map[string]any{"operationId": "fetch_entry_content", "pathParams": map[string]any{"entryID": 1}, "query": map[string]any{"update_content": true}}},
			{"miniflux_request", map[string]any{"method": "GET", "path": "/v1/entries/1/fetch-content?update_content=true"}},
			{"miniflux_request", map[string]any{"method": "GET", "path": "/v1/entries/1/fetch-content?update_content=false&update_content=true"}},
			{"miniflux_request", map[string]any{"method": "GET", "path": "/v1/entries/1/%66etch-content?update_content=true"}},
			{"miniflux_request", map[string]any{"method": "GET", "path": "/v1/entries/2/../1/fetch-content?update_content=true"}},
		}

		before := len(requested)
		for _, v := range variants {
			res, ok := srv.CallTool(context.Background(), RequestContext{}, v.tool, v.args)
			if !ok {
				t.Fatalf("tool %s not found", v.tool)
			}
			raw, _ := json.Marshal(res)
			blocked := strings.Contains(string(raw), "not_available_on_read_tier")
			if blocked != (tier == endpoints.TierRead) {
				t.Fatalf("tier=%s variant=%+v blocked=%v raw=%s", tier, v, blocked, string(raw))
			}
		}
		expectedHits := len(variants)
		if tier == endpoints.TierRead {
			expectedHits = 0
		}
		if len(requested)-before != expectedHits {
			t.Fatalf("tier=%s expected %d upstream requests, got %d", tier, expectedHits, len(requested)-before)
		}

		// Explicit update_content=false succeeds on both tiers.
		res, _ := srv.CallTool(context.Background(), RequestContext{}, "miniflux_operation", map[string]any{
			"operationId": "fetch_entry_content",
			"pathParams":  map[string]any{"entryID": 1},
			"query":       map[string]any{"update_content": false},
		})
		if res.IsError || !strings.HasSuffix(requested[len(requested)-1], "update_content=false") {
			t.Fatalf("expected update_content=false to succeed, got %+v", res)
		}
	}

	// Unknown GET route refused by IsReadOnlyURL.
	u, _ := url.Parse("https://miniflux.example/unknown")
	if IsReadOnlyURL(svc, u) {
		t.Fatal("expected unknown route rejected by IsReadOnlyURL")
	}
}

func TestReadTierCredentialsAndHeaderAllowlist(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("TELLTALEDNS_TOKEN", "tt_admin")
	t.Setenv("TELLTALEDNS_READ_TOKEN", "tt_read")

	type seenReq struct {
		url    string
		auth   string
		custom string
	}
	var seen []seenReq
	transport := rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, seenReq{
			url:    r.URL.String(),
			auth:   r.Header.Get("Authorization"),
			custom: r.Header.Get("X-Custom"),
		})
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"ok":true}`)
		return rec.Result(), nil
	})

	telltale := services.ServiceDefinition{
		ID: services.ServiceTelltaleDNS, Title: "TelltaleDNS", BaseURL: "https://dns.example",
		DefaultPathPrefix: "/api/v1",
		Auth:              services.ServiceAuth{Type: services.AuthBearer, TokenEnv: "TELLTALEDNS_TOKEN"},
		ReadAuth:          &services.ServiceAuth{Type: services.AuthBearer, TokenEnv: "TELLTALEDNS_READ_TOKEN"},
	}

	readSrv := NewServer(ServerOptions{Services: []services.ServiceDefinition{telltale}, Tier: endpoints.TierRead, HTTPTransport: transport})
	res, _ := readSrv.CallTool(context.Background(), RequestContext{}, "telltaledns_operation", map[string]any{
		"operationId": "system_info",
		"headers":     map[string]any{"X-Custom": "should-drop"},
	})
	if res.IsError {
		t.Fatalf("expected system_info to succeed on read tier: %+v", res)
	}

	// Destructive GET and uncatalogued SSE stream must be blocked on read tier.
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"telltaledns_operation", map[string]any{"operationId": "backup_download"}},
		{"telltaledns_operation", map[string]any{"operationId": "blocking_pause", "body": map[string]any{"minutes": 5}}},
		{"telltaledns_request", map[string]any{"method": "GET", "path": "/api/v1/backup"}},
		{"telltaledns_request", map[string]any{"method": "GET", "path": "/api/v1/queries/stream"}},
	} {
		r, _ := readSrv.CallTool(context.Background(), RequestContext{}, call.tool, call.args)
		raw, _ := json.Marshal(r)
		if !strings.Contains(string(raw), "not_available_on_read_tier") {
			t.Fatalf("expected %+v blocked on read tier, got %s", call, string(raw))
		}
	}

	if len(seen) != 1 || seen[0].auth != "Bearer tt_read" || seen[0].custom != "" {
		t.Fatalf("unexpected upstream call: %+v", seen)
	}
}

func TestNextDNSAuthAndReadTierPolicy(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	t.Setenv("NEXTDNS_API_KEY", "ndns_real_key")

	type seenReq struct {
		method string
		path   string
		apiKey string
	}
	var seen []seenReq
	transport := rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, seenReq{
			method: r.Method,
			path:   r.URL.Path,
			apiKey: r.Header.Get("X-Api-Key"),
		})
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"data":[]}`)
		return rec.Result(), nil
	})

	nextdns := services.ServiceDefinition{
		ID:                services.ServiceNextDNS,
		Title:             "NextDNS",
		BaseURL:           "https://api.nextdns.io",
		DefaultPathPrefix: "/",
		PingPath:          "/profiles",
		Auth:              services.ServiceAuth{Type: services.AuthHeader, TokenEnv: "NEXTDNS_API_KEY", HeaderName: "X-Api-Key"},
	}

	readSrv := NewServer(ServerOptions{Services: []services.ServiceDefinition{nextdns}, Tier: endpoints.TierRead, HTTPTransport: transport})

	// Allowed read operations succeed and send X-Api-Key from env (spoofed header dropped).
	for _, call := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"nextdns_operation", map[string]any{"operationId": "list_profiles", "headers": map[string]any{"X-Api-Key": "spoofed"}}, "/profiles"},
		{"nextdns_operation", map[string]any{"operationId": "analytics_status_series", "pathParams": map[string]any{"profile": "abc123"}}, "/profiles/abc123/analytics/status;series"},
		{"nextdns_operation", map[string]any{"operationId": "list_logs", "pathParams": map[string]any{"profile": "abc123"}}, "/profiles/abc123/logs"},
	} {
		res, ok := readSrv.CallTool(context.Background(), RequestContext{}, call.tool, call.args)
		if !ok || res.IsError {
			t.Fatalf("expected %+v to succeed on read tier, got ok=%v res=%+v", call, ok, res)
		}
		last := seen[len(seen)-1]
		if last.path != call.want || last.apiKey != "ndns_real_key" {
			t.Fatalf("unexpected upstream request: %+v (want path=%s)", last, call.want)
		}
	}

	// Mutating operations and uncatalogued SSE stream are blocked on read tier.
	beforeBlocked := len(seen)
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"nextdns_operation", map[string]any{"operationId": "add_denylist", "pathParams": map[string]any{"profile": "abc123"}, "body": map[string]any{"id": "ads.example", "active": true}}},
		{"nextdns_operation", map[string]any{"operationId": "clear_logs", "pathParams": map[string]any{"profile": "abc123"}}},
		{"nextdns_request", map[string]any{"method": "GET", "path": "/profiles/abc123/logs/stream"}},
		{"nextdns_request", map[string]any{"method": "POST", "path": "/profiles/abc123/denylist", "body": map[string]any{"id": "ads.example"}}},
	} {
		res, _ := readSrv.CallTool(context.Background(), RequestContext{}, call.tool, call.args)
		raw, _ := json.Marshal(res)
		if !strings.Contains(string(raw), "not_available_on_read_tier") {
			t.Fatalf("expected %+v blocked on read tier, got %s", call, string(raw))
		}
	}
	if len(seen) != beforeBlocked {
		t.Fatalf("blocked read-tier calls reached upstream: %+v", seen[beforeBlocked:])
	}

	// Missing NEXTDNS_API_KEY returns missing_upstream_credentials lazily without hitting upstream.
	t.Setenv("NEXTDNS_API_KEY", "")
	res, _ := readSrv.CallTool(context.Background(), RequestContext{}, "nextdns_operation", map[string]any{"operationId": "list_profiles"})
	raw, _ := json.Marshal(res)
	if !strings.Contains(string(raw), "missing_upstream_credentials") || len(seen) != beforeBlocked {
		t.Fatalf("expected missing_upstream_credentials without upstream call, got seen=%d raw=%s", len(seen), string(raw))
	}
}

func TestStatusPingAndProxmoxTools(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	svc := services.ServiceDefinition{
		ID: services.ServiceSearXNG, Title: "SearXNG", BaseURL: "http://searxng.local",
		Auth: services.ServiceAuth{Type: services.AuthNone}, DefaultPathPrefix: "/", PingPath: "/",
	}
	transport := rtFunc(func(_ *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		return rec.Result(), nil
	})
	sshCfg := &ssh.Config{Host: "192.168.3.10", Port: 22, User: "root", ContainerShell: "/bin/sh", JobDir: "/var/log/vmhq-mcp", AllowedVMIDs: []int{101}}
	zero := 0
	mockSSH := func(_ context.Context, cfg ssh.Config, command string, opts ssh.ExecOptions) ssh.ExecResult {
		stdout := ""
		if strings.Contains(command, "pct list") {
			stdout = "VMID       Status     Lock         Name\n101        running                 app\n102        running                 blocked\n"
		}
		return ssh.ExecResult{Success: &ssh.ExecSuccess{OK: true, Host: cfg.Host, User: cfg.User, Target: opts.Target, Command: command, ExitCode: &zero, Stdout: stdout}}
	}

	srv := NewServer(ServerOptions{
		Services:      []services.ServiceDefinition{svc},
		ProxmoxSSH:    sshCfg,
		Tier:          endpoints.TierAdmin,
		HTTPTransport: transport,
		SSHRunner:     mockSSH,
	})

	// vmhq_status with ping=true
	stRes, _ := srv.CallTool(context.Background(), RequestContext{}, "vmhq_status", map[string]any{"ping": true})
	if stRes.IsError || !strings.Contains(stRes.Content[0].Text, `"proxmox_ssh"`) || !strings.Contains(stRes.Content[0].Text, `"searxng"`) {
		t.Fatalf("unexpected vmhq_status result: %+v", stRes)
	}

	// proxmox_lxc_list filters by allowedVmids
	listRes, _ := srv.CallTool(context.Background(), RequestContext{}, "proxmox_lxc_list", nil)
	if listRes.IsError || !strings.Contains(listRes.Content[0].Text, `"app"`) || strings.Contains(listRes.Content[0].Text, `"blocked"`) {
		t.Fatalf("unexpected proxmox_lxc_list result: %+v", listRes)
	}

	// proxmox_lxc_exec rejects unsafe shell and disallowed vmid
	badShell, _ := srv.CallTool(context.Background(), RequestContext{}, "proxmox_lxc_exec", map[string]any{"vmid": 101, "command": "id", "shell": "/bin/sh;whoami"})
	if !badShell.IsError {
		t.Fatal("expected unsafe shell error")
	}
	badVMID, _ := srv.CallTool(context.Background(), RequestContext{}, "proxmox_lxc_exec", map[string]any{"vmid": 102, "command": "id"})
	if !badVMID.IsError {
		t.Fatal("expected disallowed vmid error")
	}

	// proxmox_job_status rejects path-traversal jobId
	badJob, _ := srv.CallTool(context.Background(), RequestContext{}, "proxmox_job_status", map[string]any{"jobId": "../etc/passwd"})
	if !badJob.IsError {
		t.Fatal("expected invalid jobId rejection")
	}
}

func TestFormatResponseTextDoesNotEscapeHTML(t *testing.T) {
	payload := map[string]any{"content": "<p>Tom & Jerry</p>"}
	for _, maxLength := range []int{0, 30} {
		out := formatResponseText(payload, maxLength)
		if strings.Contains(out, "\\"+"u003c") || strings.Contains(out, "\\"+"u0026") || !strings.Contains(out, "<p>") {
			t.Fatalf("maxLength=%d: HTML was escaped: %s", maxLength, out)
		}
	}
	if got := formatResponseText(payload, 0); got != "{\n  \"content\": \"<p>Tom & Jerry</p>\"\n}" {
		t.Fatalf("unexpected pretty output: %q", got)
	}
}

func TestRequestArgumentValidation(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	calls := 0
	transport := rtFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		_, _ = rec.WriteString(`{"ok":true}`)
		return rec.Result(), nil
	})
	svc := services.ServiceDefinition{
		ID: services.ServiceSearXNG, Title: "SearXNG", BaseURL: "http://searxng.local",
		Auth: services.ServiceAuth{Type: services.AuthNone}, DefaultPathPrefix: "/",
	}
	srv := NewServer(ServerOptions{Services: []services.ServiceDefinition{svc}, Tier: endpoints.TierAdmin, HTTPTransport: transport})

	bad := []map[string]any{
		{"path": "/search", "query": map[string]any{"q": nil}},
		{"path": "/search", "query": map[string]any{"q": map[string]any{"a": 1}}},
		{"path": "/search", "query": map[string]any{"q": []any{"a", map[string]any{}}}},
		{"path": "/search", "query": "q=1"},
		{"path": "/search", "headers": map[string]any{"X-Num": 1}},
		{"path": "/search", "fields": []any{"a", 2}},
		{"path": "/search", "maxLength": "100"},
	}
	for _, args := range bad {
		res, _ := srv.CallTool(context.Background(), RequestContext{}, "searxng_request", args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "invalid_request") {
			t.Fatalf("expected invalid_request for %+v, got %+v", args, res)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid arguments reached upstream %d times", calls)
	}

	ok, _ := srv.CallTool(context.Background(), RequestContext{}, "searxng_request", map[string]any{
		"path": "/search", "query": map[string]any{"q": "go", "page": float64(2), "safe": true, "cat": []any{"it", float64(1)}},
	})
	if ok.IsError || calls != 1 {
		t.Fatalf("expected valid request to succeed: %+v", ok)
	}
}

func TestExecRejectsEmptyCommand(t *testing.T) {
	t.Setenv("MCP_LOG_LEVEL", "silent")
	sshCfg := &ssh.Config{Host: "192.168.3.10", Port: 22, User: "root", ContainerShell: "/bin/sh", JobDir: "/var/log/vmhq-mcp", AllowedVMIDs: []int{101}}
	ran := 0
	mockSSH := func(_ context.Context, cfg ssh.Config, command string, opts ssh.ExecOptions) ssh.ExecResult {
		ran++
		zero := 0
		return ssh.ExecResult{Success: &ssh.ExecSuccess{OK: true, ExitCode: &zero}}
	}
	srv := NewServer(ServerOptions{ProxmoxSSH: sshCfg, Tier: endpoints.TierAdmin, SSHRunner: mockSSH})
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"proxmox_node_exec", map[string]any{"command": "  "}},
		{"proxmox_node_exec", map[string]any{}},
		{"proxmox_lxc_exec", map[string]any{"vmid": 101, "command": ""}},
	} {
		res, _ := srv.CallTool(context.Background(), RequestContext{}, call.tool, call.args)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "command is required") {
			t.Fatalf("expected empty command rejection for %+v, got %+v", call, res)
		}
	}
	if ran != 0 {
		t.Fatalf("empty command reached SSH %d times", ran)
	}
}
