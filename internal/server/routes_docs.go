package server

import (
	"net/http"

	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/openapi"
)

// Both documentation routes require the admin tier.
func (h *handler) serveDocs(w http.ResponseWriter, req *http.Request) {
	path := req.URL.Path
	if path == "/openapi.json" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(h.spec)
		return
	}

	if path == "/docs" {
		openAPIURL := oauth.RequestOrigin(req) + "/openapi.json"
		if h.cfg.PublicURL != "" {
			openAPIURL = h.cfg.PublicURL + "/openapi.json"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", openapi.SwaggerUICSP)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(openapi.RenderSwaggerUI(openAPIURL)))
		return
	}
}
