package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}

func shortRequestID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (h *handler) allow(w http.ResponseWriter, req *http.Request, bucket string, ipOpts ratelimit.ClientIPOptions) bool {
	if h.limiter.Check(req, bucket, ipOpts) {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(h.limiter.RetryAfterSec(req, bucket, ipOpts)))
	writeJSONResponse(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
	return false
}

func (h *handler) prepareRequest(w http.ResponseWriter, req *http.Request) bool {
	path := req.URL.Path
	if req.Method == http.MethodOptions && (strings.HasPrefix(path, "/.well-known/") || strings.HasPrefix(path, "/oauth/")) {
		oauth.ApplyCORSHeaders(w.Header())
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return false
	}

	applySecurityHeaders(w, strings.HasPrefix(h.cfg.PublicURL, "https://"))

	if req.Method == http.MethodPost && httpguards.RequestBodyTooLarge(req, httpguards.MaxRequestBodyBytes) {
		writeJSONResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
		return false
	}

	return true
}

func applySecurityHeaders(w http.ResponseWriter, isHTTPSPublic bool) {
	h := w.Header()
	if isHTTPSPublic && h.Get("Strict-Transport-Security") == "" {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("X-Permitted-Cross-Domain-Policies", "none")
}

func (h *handler) preflight(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	if h.cfg.CORSOrigin != "" {
		w.Header().Set("Access-Control-Allow-Origin", h.cfg.CORSOrigin)
	}
	w.WriteHeader(http.StatusNoContent)
}
