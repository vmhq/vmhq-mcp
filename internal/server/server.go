// Package server implements the pure HTTP router and security middleware for
// vmhq-mcp, kept decoupled from cmd/vmhq-mcp so every route, header, CORS
// preflight, rate limit, and auth tier is testable in-process.
package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/config"
	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/mcp"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/openapi"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
)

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

type handler struct {
	cfg                  config.AppConfig
	oauthCfg             oauth.Config
	store                *oauth.Store
	limiter              *ratelimit.Limiter
	clientIPOpts         func(*http.Request) ratelimit.ClientIPOptions
	iconSVG              string
	spec                 []byte
	admin, read          *mcp.Server
	unboundTokenResource string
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

	common := mcp.ServerOptions{
		Services:          cfg.Services,
		IconURL:           cfg.IconURL,
		UpstreamTimeoutMs: cfg.UpstreamTimeoutMs,
		ProxmoxSSH:        cfg.ProxmoxSSH,
		AllowedHosts:      cfg.AllowedHosts,
		AllowedOrigins:    allowedOrigins,
		HTTPTransport:     opts.HTTPTransport,
		SSHRunner:         opts.SSHRunner,
	}
	admin, read := common, common
	admin.Tier = endpoints.TierAdmin
	admin.Sessions = sessionStoreAdapter{store: store}
	read.Tier = endpoints.TierRead
	return &handler{
		cfg:                  cfg,
		oauthCfg:             oauthCfg,
		store:                store,
		limiter:              limiter,
		clientIPOpts:         opts.ClientIPOpts,
		iconSVG:              opts.IconSVG,
		spec:                 specBytes,
		admin:                mcp.NewServer(admin),
		read:                 mcp.NewServer(read),
		unboundTokenResource: unboundTokenResource,
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	startedAt := time.Now()
	requestID := shortRequestID()
	path := req.URL.Path

	var ipOpts ratelimit.ClientIPOptions
	if h.clientIPOpts != nil {
		ipOpts = h.clientIPOpts(req)
	}

	logger.Log(logger.LevelDebug, "http_request_started", map[string]any{
		"method":    req.Method,
		"path":      path,
		"requestId": requestID,
	})

	if !h.prepareRequest(w, req) {
		return
	}
	if h.servePublic(w, req) || h.serveOAuth(w, req, ipOpts) {
		return
	}

	isDocs := path == "/docs" || path == "/openapi.json"
	resourcePath := path
	if isDocs {
		resourcePath = endpoints.AdminMCPPath
	}
	tier, ok := endpoints.MCPEndpoints[resourcePath]
	if !ok {
		writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	if req.Method == http.MethodOptions {
		h.preflight(w)
		return
	}
	if !h.allow(w, req, "mcp", ipOpts) {
		return
	}

	actor, ok := h.authenticate(req, resourcePath, tier, requestID)
	if !ok {
		if h.allow(w, req, "mcp_auth_failure", ipOpts) {
			oauth.Unauthorized(w, h.oauthCfg, req, resourcePath)
		}
		return
	}
	if isDocs {
		h.serveDocs(w, req)
		return
	}
	h.serveMCP(w, req, tier, mcp.RequestContext{RequestID: requestID, Actor: actor}, startedAt)
}
