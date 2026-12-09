// Package server implements the pure HTTP router and security middleware for
// vmhq-mcp, kept decoupled from cmd/vmhq-mcp so every route, header, CORS
// preflight, rate limit, and auth tier is testable in-process.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/config"
	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/mcp"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/openapi"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
)

const prmPrefix = "/.well-known/oauth-protected-resource"

var authenticatedPaths = map[string]struct{}{
	endpoints.AdminMCPPath: {},
	endpoints.ReadMCPPath:  {},
	"/openapi.json":        {},
	"/docs":                {},
}

// HandlerOptions configures optional dependencies for NewHandler.
type HandlerOptions struct {
	IconSVG       string
	OAuthStore    *oauth.Store
	RateLimiter   *ratelimit.Limiter
	HTTPTransport http.RoundTripper
	SSHRunner     mcp.SSHRunner
	// ClientIPOpts optionally overrides IP extraction (used in tests).
	ClientIPOpts func(*http.Request) ratelimit.ClientIPOptions
}

type sessionStoreAdapter struct {
	store *oauth.Store
}

func (a sessionStoreAdapter) List() []any {
	summaries := a.store.ListSessions()
	out := make([]any, len(summaries))
	for i, s := range summaries {
		out[i] = s
	}
	return out
}

func (a sessionStoreAdapter) Revoke(filter mcp.SessionRevokeFilter) int {
	return a.store.RevokeSessions(oauth.RevokeFilter{
		Actor:    filter.Actor,
		ClientID: filter.ClientID,
		All:      filter.All,
	})
}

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

func bearerToken(req *http.Request) string {
	auth := req.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	fields := strings.Fields(auth)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "bearer") {
		return ""
	}
	return fields[1]
}

func actorFrom(info *oauth.AuthInfo) string {
	if info == nil {
		return "static-token"
	}
	if info.Actor != "" {
		return info.Actor
	}
	return "legacy"
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// NewHandler constructs the complete HTTP handler for vmhq-mcp.
func NewHandler(cfg config.AppConfig, opts HandlerOptions) http.Handler {
	oauthCfg := oauth.Config{
		PublicURL:   cfg.PublicURL,
		IconURL:     cfg.IconURL,
		PocketID:    cfg.PocketID,
		DisableCIMD: cfg.OAuthCIMDDisabled,
	}

	store := opts.OAuthStore
	if store == nil {
		var err error
		store, err = oauth.NewStore(oauth.StoreOptions{NoPruner: true})
		if err != nil {
			panic(err)
		}
	}
	limiter := opts.RateLimiter
	if limiter == nil {
		limiter = ratelimit.New()
	}

	specBytes, _ := json.Marshal(openapi.GenerateSpec(cfg.Services, cfg.PublicURL))

	var unboundTokenResource string
	var allowedOrigins []string
	if cfg.PublicURL != "" {
		unboundTokenResource = cfg.PublicURL + endpoints.ReadMCPPath
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
			allowedOrigins = []string{u.Scheme + "://" + u.Host}
		}
	}

	sessions := sessionStoreAdapter{store: store}
	adminMCP := mcp.NewServer(mcp.ServerOptions{
		Services:          cfg.Services,
		IconURL:           cfg.IconURL,
		UpstreamTimeoutMs: cfg.UpstreamTimeoutMs,
		ProxmoxSSH:        cfg.ProxmoxSSH,
		Tier:              endpoints.TierAdmin,
		Sessions:          sessions,
		AllowedHosts:      cfg.AllowedHosts,
		AllowedOrigins:    allowedOrigins,
		HTTPTransport:     opts.HTTPTransport,
		SSHRunner:         opts.SSHRunner,
	})
	readMCP := mcp.NewServer(mcp.ServerOptions{
		Services:          cfg.Services,
		IconURL:           cfg.IconURL,
		UpstreamTimeoutMs: cfg.UpstreamTimeoutMs,
		ProxmoxSSH:        cfg.ProxmoxSSH,
		Tier:              endpoints.TierRead,
		AllowedHosts:      cfg.AllowedHosts,
		AllowedOrigins:    allowedOrigins,
		HTTPTransport:     opts.HTTPTransport,
		SSHRunner:         opts.SSHRunner,
	})

	isHTTPSPublic := strings.HasPrefix(cfg.PublicURL, "https")

	applySecurityHeaders := func(w http.ResponseWriter) {
		h := w.Header()
		if isHTTPSPublic && h.Get("Strict-Transport-Security") == "" {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
	}

	expectedResources := func(path string) []string {
		if cfg.PublicURL == "" {
			return nil
		}
		admin := make([]string, 0, 1)
		for p, tier := range endpoints.MCPEndpoints {
			if tier == endpoints.TierAdmin {
				admin = append(admin, cfg.PublicURL+p)
			}
		}
		if tier, ok := endpoints.MCPEndpoints[path]; ok && tier == endpoints.TierAdmin {
			return admin
		}
		return append(admin, cfg.PublicURL+path)
	}

	writeRateLimited := func(w http.ResponseWriter, req *http.Request, bucket string, ipOpts ratelimit.ClientIPOptions) {
		w.Header().Set("Retry-After", strconv.Itoa(limiter.RetryAfterSec(req, bucket, ipOpts)))
		writeJSONResponse(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		startedAt := time.Now()
		requestID := shortRequestID()
		path := req.URL.Path

		var ipOpts ratelimit.ClientIPOptions
		if opts.ClientIPOpts != nil {
			ipOpts = opts.ClientIPOpts(req)
		}

		logger.Log(logger.LevelDebug, "http_request_started", map[string]any{
			"method":    req.Method,
			"path":      path,
			"requestId": requestID,
		})

		// CORS preflight for OAuth and discovery endpoints (no security headers wrapper in TS, but safe either way).
		if req.Method == http.MethodOptions && (strings.HasPrefix(path, "/.well-known/") || strings.HasPrefix(path, "/oauth/")) {
			oauth.ApplyCORSHeaders(w.Header())
			w.Header().Set("Access-Control-Max-Age", "86400")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		applySecurityHeaders(w)

		if req.Method == http.MethodPost && httpguards.RequestBodyTooLarge(req, httpguards.MaxRequestBodyBytes) {
			writeJSONResponse(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"})
			return
		}

		if path == "/icon.svg" {
			w.Header().Set("Content-Type", "image/svg+xml")
			w.Header().Set("Cache-Control", "public, max-age=86400")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(opts.IconSVG))
			return
		}

		if path == "/health" {
			payload := map[string]any{
				"status":  "ok",
				"name":    "vmhq-mcp",
				"iconUrl": cfg.IconURL,
			}
			if cfg.PublicURL != "" {
				payload["mcpUrl"] = cfg.PublicURL + endpoints.AdminMCPPath
				payload["mcpReadUrl"] = cfg.PublicURL + endpoints.ReadMCPPath
			}
			writeJSONResponse(w, http.StatusOK, payload)
			return
		}

		if path == prmPrefix || strings.HasPrefix(path, prmPrefix+"/") {
			resourcePath := strings.TrimPrefix(path, prmPrefix)
			if resourcePath == "" {
				resourcePath = endpoints.AdminMCPPath
			}
			if _, ok := endpoints.MCPEndpoints[resourcePath]; !ok {
				writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "not_found"})
				return
			}
			oauth.ProtectedResourceMetadata(w, oauthCfg, req, resourcePath)
			return
		}

		if path == "/.well-known/oauth-authorization-server" || path == "/.well-known/openid-configuration" {
			oauth.AuthorizationServerMetadata(w, oauthCfg, req)
			return
		}

		if path == "/oauth/register" && req.Method == http.MethodPost {
			if !limiter.Check(req, "oauth_register", ipOpts) {
				writeRateLimited(w, req, "oauth_register", ipOpts)
				return
			}
			store.RegisterClient(w, req)
			return
		}

		if path == "/oauth/authorize" && (req.Method == http.MethodGet || req.Method == http.MethodPost) {
			if !limiter.Check(req, "oauth_authorize", ipOpts) {
				writeRateLimited(w, req, "oauth_authorize", ipOpts)
				return
			}
			if req.Method == http.MethodPost {
				store.ApproveAuthorize(w, req, oauthCfg)
			} else {
				store.BeginAuthorize(w, req, oauthCfg)
			}
			return
		}

		if path == "/oauth/callback" && req.Method == http.MethodGet {
			if !limiter.Check(req, "oauth_authorize", ipOpts) {
				writeRateLimited(w, req, "oauth_authorize", ipOpts)
				return
			}
			store.OAuthCallback(w, req, oauthCfg)
			return
		}

		if path == "/oauth/token" && req.Method == http.MethodPost {
			if !limiter.Check(req, "oauth_token", ipOpts) {
				writeRateLimited(w, req, "oauth_token", ipOpts)
				return
			}
			store.ExchangeToken(w, req)
			return
		}

		if path == "/oauth/revoke" && req.Method == http.MethodPost {
			if !limiter.Check(req, "oauth_revoke", ipOpts) {
				writeRateLimited(w, req, "oauth_revoke", ipOpts)
				return
			}
			store.RevokeToken(w, req)
			return
		}

		if _, ok := authenticatedPaths[path]; !ok {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}

		if req.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			if cfg.CORSOrigin != "" {
				w.Header().Set("Access-Control-Allow-Origin", cfg.CORSOrigin)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if !limiter.Check(req, "mcp", ipOpts) {
			writeRateLimited(w, req, "mcp", ipOpts)
			return
		}

		token := bearerToken(req)
		resourcePath := endpoints.AdminMCPPath
		if _, ok := endpoints.MCPEndpoints[path]; ok {
			resourcePath = path
		}
		routeTier, ok := endpoints.MCPEndpoints[resourcePath]
		if !ok {
			routeTier = endpoints.TierAdmin
		}

		isStaticToken := cfg.StaticTokenTier != endpoints.StaticTierOff &&
			token != "" &&
			oauth.ConstantTimeEqual(token, cfg.AccessToken) &&
			endpoints.StaticTokenOpens(cfg.StaticTokenTier, routeTier)

		var oauthInfo *oauth.AuthInfo
		if !isStaticToken {
			oauthInfo = store.VerifyAccessToken(token, expectedResources(resourcePath), unboundTokenResource)
		}

		if oauthInfo != nil && routeTier == endpoints.TierAdmin && !oauth.IsAdminClient(oauthInfo.ClientID) {
			logger.Log(logger.LevelError, "oauth_admin_client_not_pinned", map[string]any{
				"clientId":  oauthInfo.ClientID,
				"path":      path,
				"requestId": requestID,
			})
			oauthInfo = nil
		}

		if !isStaticToken && oauthInfo == nil {
			if !limiter.Check(req, "mcp_auth_failure", ipOpts) {
				writeRateLimited(w, req, "mcp_auth_failure", ipOpts)
				return
			}
			oauth.Unauthorized(w, oauthCfg, req, resourcePath)
			return
		}

		if path == "/openapi.json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(specBytes)
			return
		}

		if path == "/docs" {
			openAPIURL := oauth.RequestOrigin(req) + "/openapi.json"
			if cfg.PublicURL != "" {
				openAPIURL = cfg.PublicURL + "/openapi.json"
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", openapi.SwaggerUICSP)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(openapi.RenderSwaggerUI(openAPIURL)))
			return
		}

		rec := &statusRecorder{ResponseWriter: w}
		reqCtx := mcp.RequestContext{
			RequestID: requestID,
			Actor:     actorFrom(oauthInfo),
		}
		if routeTier == endpoints.TierRead {
			readMCP.ServeHTTP(rec, req, reqCtx)
		} else {
			adminMCP.ServeHTTP(rec, req, reqCtx)
		}

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		logger.Log(logger.LevelInfo, "mcp_request_finished", map[string]any{
			"method":     req.Method,
			"path":       path,
			"status":     status,
			"durationMs": time.Since(startedAt).Milliseconds(),
			"requestId":  requestID,
			"actor":      reqCtx.Actor,
		})
	})
}
