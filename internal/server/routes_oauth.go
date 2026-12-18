package server

import (
	"net/http"

	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
)

// Unknown paths and unsupported methods fall through to the router's 404.
func (h *handler) serveOAuth(w http.ResponseWriter, req *http.Request, ipOpts ratelimit.ClientIPOptions) bool {
	path, method := req.URL.Path, req.Method
	var bucket string
	var serve http.HandlerFunc
	switch {
	case path == "/oauth/register" && method == http.MethodPost:
		bucket, serve = "oauth_register", h.store.RegisterClient
	case path == "/oauth/authorize" && (method == http.MethodGet || method == http.MethodPost):
		bucket = "oauth_authorize"
		serve = func(w http.ResponseWriter, req *http.Request) {
			if req.Method == http.MethodPost {
				h.store.ApproveAuthorize(w, req, h.oauthCfg)
			} else {
				h.store.BeginAuthorize(w, req, h.oauthCfg)
			}
		}
	case path == "/oauth/callback" && method == http.MethodGet:
		bucket = "oauth_authorize"
		serve = func(w http.ResponseWriter, req *http.Request) { h.store.OAuthCallback(w, req, h.oauthCfg) }
	case path == "/oauth/token" && method == http.MethodPost:
		bucket, serve = "oauth_token", h.store.ExchangeToken
	case path == "/oauth/revoke" && method == http.MethodPost:
		bucket, serve = "oauth_revoke", h.store.RevokeToken
	default:
		return false
	}
	if h.allow(w, req, bucket, ipOpts) {
		serve(w, req)
	}
	return true
}
