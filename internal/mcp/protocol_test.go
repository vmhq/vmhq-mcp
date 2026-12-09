package mcp

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
)

func newProtocolTestServer() *Server {
	return NewServer(ServerOptions{Tier: endpoints.TierRead, IconURL: "https://mcp.example.com/icon.svg"})
}

func modernBody(id any, method string, extraParams map[string]any) string {
	params := map[string]any{
		"_meta": map[string]any{
			metaProtocolVersion:                          latestProtocolVersion,
			"io.modelcontextprotocol/clientInfo":         map[string]any{"name": "test", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		},
	}
	for k, v := range extraParams {
		params[k] = v
	}
	msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	if id != nil {
		msg["id"] = id
	}
	b, _ := json.Marshal(msg)
	return string(b)
}

func postMCP(t *testing.T, srv *Server, body string, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp/read", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req, RequestContext{})
	var decoded map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
	}
	return rec, decoded
}

func modernHeaders(method, name string) map[string]string {
	h := map[string]string{headerProtocolVersion: latestProtocolVersion, headerMethod: method}
	if name != "" {
		h[headerName] = name
	}
	return h
}

func errorCode(t *testing.T, resp map[string]any) int {
	t.Helper()
	e, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("expected JSON-RPC error, got %v", resp)
	}
	return int(e["code"].(float64))
}

func TestModernToolsListAndDiscover(t *testing.T) {
	srv := newProtocolTestServer()

	rec, resp := postMCP(t, srv, modernBody(1, "tools/list", nil), modernHeaders("tools/list", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list: %d %s", rec.Code, rec.Body.String())
	}
	result := resp["result"].(map[string]any)
	if result["resultType"] != "complete" || result["cacheScope"] != "private" || result["ttlMs"].(float64) <= 0 {
		t.Fatalf("missing modern result fields: %v", result)
	}
	if len(result["tools"].([]any)) == 0 {
		t.Fatal("expected tools")
	}
	info := result["_meta"].(map[string]any)[metaServerInfo].(map[string]any)
	if info["name"] != "vmhq-mcp" || info["version"] == "" {
		t.Fatalf("unexpected serverInfo: %v", info)
	}

	// Deterministic order across calls.
	_, resp2 := postMCP(t, srv, modernBody(2, "tools/list", nil), modernHeaders("tools/list", ""))
	a, _ := json.Marshal(result["tools"])
	b, _ := json.Marshal(resp2["result"].(map[string]any)["tools"])
	if string(a) != string(b) {
		t.Fatal("tools/list order is not deterministic")
	}

	rec, resp = postMCP(t, srv, modernBody("d1", "server/discover", nil), modernHeaders("server/discover", ""))
	if rec.Code != http.StatusOK || resp["id"] != "d1" {
		t.Fatalf("server/discover: %d %s", rec.Code, rec.Body.String())
	}
	result = resp["result"].(map[string]any)
	var versions []string
	for _, v := range result["supportedVersions"].([]any) {
		versions = append(versions, v.(string))
	}
	if !slices.Contains(versions, "2026-07-28") || !slices.Contains(versions, "2025-11-25") {
		t.Fatalf("unexpected supportedVersions: %v", versions)
	}
	if _, ok := result["capabilities"].(map[string]any)["tools"]; !ok || result["resultType"] != "complete" || result["cacheScope"] != "private" {
		t.Fatalf("unexpected discover result: %v", result)
	}
}

func TestModernToolsCallAndNameHeader(t *testing.T) {
	srv := newProtocolTestServer()
	body := modernBody(3, "tools/call", map[string]any{"name": "vmhq_status", "arguments": map[string]any{}})

	rec, resp := postMCP(t, srv, body, modernHeaders("tools/call", "vmhq_status"))
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call: %d %s", rec.Code, rec.Body.String())
	}
	result := resp["result"].(map[string]any)
	if result["resultType"] != "complete" || len(result["content"].([]any)) == 0 {
		t.Fatalf("unexpected tools/call result: %v", result)
	}

	// Base64 sentinel form of Mcp-Name is decoded before comparison.
	encoded := base64HeaderPre + base64.StdEncoding.EncodeToString([]byte("vmhq_status")) + base64HeaderSuf
	if rec, _ := postMCP(t, srv, body, modernHeaders("tools/call", encoded)); rec.Code != http.StatusOK {
		t.Fatalf("base64 Mcp-Name rejected: %d %s", rec.Code, rec.Body.String())
	}

	// Unknown tool stays a JSON-RPC error with HTTP 200.
	unknown := modernBody(4, "tools/call", map[string]any{"name": "nope"})
	if rec, resp := postMCP(t, srv, unknown, modernHeaders("tools/call", "nope")); rec.Code != http.StatusOK || errorCode(t, resp) != -32602 {
		t.Fatalf("unknown tool: %d %s", rec.Code, rec.Body.String())
	}
}

func TestModernHeaderValidation(t *testing.T) {
	srv := newProtocolTestServer()
	call := modernBody(5, "tools/call", map[string]any{"name": "vmhq_status"})

	cases := []struct {
		name    string
		body    string
		headers map[string]string
	}{
		{"missing version header", call, map[string]string{headerMethod: "tools/call", headerName: "vmhq_status"}},
		{"version header mismatch", call, map[string]string{headerProtocolVersion: "2025-11-25", headerMethod: "tools/call", headerName: "vmhq_status"}},
		{"missing method header", call, map[string]string{headerProtocolVersion: latestProtocolVersion, headerName: "vmhq_status"}},
		{"method header mismatch", call, modernHeaders("tools/list", "vmhq_status")},
		{"missing name header", call, modernHeaders("tools/call", "")},
		{"name header mismatch", call, modernHeaders("tools/call", "proxmox_lxc_list")},
		{"malformed base64 name", call, modernHeaders("tools/call", "=?base64?***?=")},
		{"name header but no body name", modernBody(6, "tools/call", nil), modernHeaders("tools/call", "vmhq_status")},
	}
	for _, tc := range cases {
		rec, resp := postMCP(t, srv, tc.body, tc.headers)
		if rec.Code != http.StatusBadRequest || errorCode(t, resp) != codeHeaderMismatch {
			t.Errorf("%s: expected 400 HeaderMismatch, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestModernVersionAndMethodErrors(t *testing.T) {
	srv := newProtocolTestServer()

	// Unsupported version in _meta, with a matching header.
	body := strings.Replace(modernBody(7, "tools/list", nil), latestProtocolVersion, "1900-01-01", 1)
	rec, resp := postMCP(t, srv, body, map[string]string{headerProtocolVersion: "1900-01-01", headerMethod: "tools/list"})
	if rec.Code != http.StatusBadRequest || errorCode(t, resp) != codeUnsupportedProtocolVersion || resp["id"].(float64) != 7 {
		t.Fatalf("unsupported version: %d %s", rec.Code, rec.Body.String())
	}
	data := resp["error"].(map[string]any)["data"].(map[string]any)
	if data["requested"] != "1900-01-01" || len(data["supported"].([]any)) == 0 {
		t.Fatalf("unexpected error data: %v", data)
	}

	// Methods removed in 2026-07-28 are unknown: 404 + -32601.
	for _, method := range []string{"ping", "initialize", "logging/setLevel", "resources/list"} {
		rec, resp := postMCP(t, srv, modernBody(8, method, nil), modernHeaders(method, ""))
		if rec.Code != http.StatusNotFound || errorCode(t, resp) != -32601 {
			t.Errorf("%s: expected 404 method not found, got %d %s", method, rec.Code, rec.Body.String())
		}
	}

	// Notifications are accepted without a body.
	if rec, _ := postMCP(t, srv, modernBody(nil, "notifications/cancelled", nil), modernHeaders("notifications/cancelled", "")); rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Fatalf("notification: %d %s", rec.Code, rec.Body.String())
	}

	// Batches are not part of the modern revision.
	batch := "[" + modernBody(9, "tools/list", nil) + "]"
	if rec, resp := postMCP(t, srv, batch, modernHeaders("tools/list", "")); rec.Code != http.StatusBadRequest || errorCode(t, resp) != -32600 {
		t.Fatalf("modern batch: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLegacyClientsKeepWorking(t *testing.T) {
	srv := newProtocolTestServer()

	initialize := func(version string) map[string]any {
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`
		rec, resp := postMCP(t, srv, body, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("initialize %s: %d %s", version, rec.Code, rec.Body.String())
		}
		return resp["result"].(map[string]any)
	}
	if got := initialize("2025-06-18")["protocolVersion"]; got != "2025-06-18" {
		t.Fatalf("expected echoed legacy version, got %v", got)
	}
	// Unknown and modern versions fall back to the newest legacy revision.
	for _, v := range []string{"1900-01-01", latestProtocolVersion} {
		if got := initialize(v)["protocolVersion"]; got != latestLegacyProtocolVersion {
			t.Fatalf("initialize %s: expected %s, got %v", v, latestLegacyProtocolVersion, got)
		}
	}

	// Legacy results keep their shape: no resultType or cache hints.
	rec, resp := postMCP(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, map[string]string{headerProtocolVersion: "2025-11-25"})
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy tools/list: %d %s", rec.Code, rec.Body.String())
	}
	result := resp["result"].(map[string]any)
	if _, has := result["resultType"]; has {
		t.Fatal("legacy result must not carry resultType")
	}
	if _, has := result["ttlMs"]; has {
		t.Fatal("legacy result must not carry ttlMs")
	}

	// ping still works for legacy clients.
	if rec, resp := postMCP(t, srv, `{"jsonrpc":"2.0","id":3,"method":"ping"}`, nil); rec.Code != http.StatusOK || resp["result"] == nil {
		t.Fatalf("legacy ping: %d %s", rec.Code, rec.Body.String())
	}

	// A legacy version named in _meta is served as legacy.
	legacyMeta := strings.Replace(modernBody(4, "tools/list", nil), latestProtocolVersion, "2025-11-25", 1)
	if rec, resp := postMCP(t, srv, legacyMeta, map[string]string{headerProtocolVersion: "2025-11-25"}); rec.Code != http.StatusOK {
		t.Fatalf("legacy _meta: %d %s", rec.Code, rec.Body.String())
	} else if _, has := resp["result"].(map[string]any)["resultType"]; has {
		t.Fatal("legacy _meta request must get a legacy result")
	}

	// Unknown legacy header: UnsupportedProtocolVersion with the list.
	rec, resp = postMCP(t, srv, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`, map[string]string{headerProtocolVersion: "1900-01-01"})
	if rec.Code != http.StatusBadRequest || errorCode(t, resp) != codeUnsupportedProtocolVersion {
		t.Fatalf("unknown header version: %d %s", rec.Code, rec.Body.String())
	}

	// A modern header without the _meta version is a header mismatch.
	rec, resp = postMCP(t, srv, `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`, map[string]string{headerProtocolVersion: latestProtocolVersion})
	if rec.Code != http.StatusBadRequest || errorCode(t, resp) != codeHeaderMismatch {
		t.Fatalf("modern header without meta: %d %s", rec.Code, rec.Body.String())
	}

	// GET is not supported (no standalone SSE stream).
	req := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/mcp/read", nil)
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, req, RequestContext{})
	if getRec.Code != http.StatusMethodNotAllowed || getRec.Header().Get("Allow") != "POST" {
		t.Fatalf("GET: %d allow=%q", getRec.Code, getRec.Header().Get("Allow"))
	}
}

func TestDecodeHeaderValue(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"us-west1", "us-west1", true},
		{"=?base64?SGVsbG8sIOS4lueVjA==?=", "Hello, 世界", true},
		{"=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=", "=?base64?literal?=", true},
		{"=?base64?not base64?=", "", false},
		{"bad\x01value", "", false},
		{"caf\xc3\xa9", "", false},
	}
	for _, tc := range cases {
		got, ok := decodeHeaderValue(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("decodeHeaderValue(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
