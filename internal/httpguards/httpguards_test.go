package httpguards

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestBodyTooLarge(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	req.Header.Set("Content-Length", "1048577")
	req.ContentLength = 1048577
	if !RequestBodyTooLarge(req, MaxRequestBodyBytes) {
		t.Fatal("expected body > 1 MiB to be flagged too large")
	}

	okReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	okReq.ContentLength = MaxRequestBodyBytes
	if RequestBodyTooLarge(okReq, MaxRequestBodyBytes) {
		t.Fatal("expected body == 1 MiB to be accepted")
	}
}

func TestReadBodyTextCapped(t *testing.T) {
	exact := strings.Repeat("a", 64)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(exact))
	got, err := ReadBodyTextCapped(req, 64)
	if err != nil {
		t.Fatalf("unexpected error at exact limit: %v", err)
	}
	if got != exact {
		t.Fatalf("expected %q, got %q", exact, got)
	}

	over := strings.Repeat("a", 65)
	req2 := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(over))
	req2.ContentLength = -1 // simulate chunked transfer without Content-Length
	_, err = ReadBodyTextCapped(req2, 64)
	if !errors.Is(err, ErrRequestBodyTooLarge) {
		t.Fatalf("expected ErrRequestBodyTooLarge, got %v", err)
	}

	nilReq := httptest.NewRequest(http.MethodGet, "/", nil)
	nilReq.Body = nil
	got, err = ReadBodyTextCapped(nilReq, 64)
	if err != nil || got != "" {
		t.Fatalf("expected empty string for nil body, got %q err=%v", got, err)
	}
}
