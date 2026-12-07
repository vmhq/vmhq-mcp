package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }

func TestClientIPExtraction(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("X-Real-IP", "5.6.7.8")
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 10.0.0.1")
	req.RemoteAddr = "127.0.0.1:4321"

	// Pinned header ignores spoofed sibling headers.
	if got := ClientIP(req, ClientIPOptions{TrustProxy: boolPtr(true), TrustedHeader: "x-real-ip"}); got != "5.6.7.8" {
		t.Fatalf("expected 5.6.7.8, got %q", got)
	}
	// X-Forwarded-For uses first hop.
	if got := ClientIP(req, ClientIPOptions{TrustProxy: boolPtr(true), TrustedHeader: "x-forwarded-for"}); got != "9.9.9.9" {
		t.Fatalf("expected 9.9.9.9, got %q", got)
	}
	// Unpinned falls back through legacy order (CF-Connecting-IP first).
	t.Setenv("MCP_TRUSTED_IP_HEADER", "")
	if got := ClientIP(req, ClientIPOptions{TrustProxy: boolPtr(true)}); got != "1.2.3.4" {
		t.Fatalf("expected 1.2.3.4, got %q", got)
	}
	// TrustProxy=false ignores all headers and uses socket IP.
	if got := ClientIP(req, ClientIPOptions{TrustProxy: boolPtr(false), SocketIP: "10.20.30.40"}); got != "10.20.30.40" {
		t.Fatalf("expected 10.20.30.40, got %q", got)
	}
	// Fallback to RemoteAddr when SocketIP not passed.
	if got := ClientIP(req, ClientIPOptions{TrustProxy: boolPtr(false)}); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1, got %q", got)
	}
}

func TestLimiterBucketsAndReset(t *testing.T) {
	lim := New()
	defer lim.Close()

	now := time.Now()
	lim.now = func() time.Time { return now }

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	opts := ClientIPOptions{TrustProxy: boolPtr(false), SocketIP: "198.51.100.1"}

	for i := 0; i < 10; i++ {
		if !lim.Check(req, "mcp_auth_failure", opts) {
			t.Fatalf("expected request %d to pass", i+1)
		}
	}
	if lim.Check(req, "mcp_auth_failure", opts) {
		t.Fatal("expected 11th auth failure to be rate limited")
	}
	if retry := lim.RetryAfterSec(req, "mcp_auth_failure", opts); retry < 1 || retry > 60 {
		t.Fatalf("unexpected Retry-After: %d", retry)
	}

	// Different IP is unaffected.
	if !lim.Check(req, "mcp_auth_failure", ClientIPOptions{TrustProxy: boolPtr(false), SocketIP: "198.51.100.2"}) {
		t.Fatal("expected different IP not to be limited")
	}

	// Advancing past the window resets the bucket.
	now = now.Add(61 * time.Second)
	if !lim.Check(req, "mcp_auth_failure", opts) {
		t.Fatal("expected window reset to allow request again")
	}
}
