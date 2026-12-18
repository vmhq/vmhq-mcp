package server

import (
	"net/http"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
)

const prmPrefix = "/.well-known/oauth-protected-resource"

func (h *handler) servePublic(w http.ResponseWriter, req *http.Request) bool {
	path := req.URL.Path
	cfg := h.cfg
	if path == "/icon.svg" {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(h.iconSVG))
		return true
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
		return true
	}

	if path == prmPrefix || strings.HasPrefix(path, prmPrefix+"/") {
		resourcePath := strings.TrimPrefix(path, prmPrefix)
		if resourcePath == "" {
			resourcePath = endpoints.AdminMCPPath
		}
		if _, ok := endpoints.MCPEndpoints[resourcePath]; !ok {
			writeJSONResponse(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return true
		}
		oauth.ProtectedResourceMetadata(w, h.oauthCfg, req, resourcePath)
		return true
	}

	if path == "/.well-known/oauth-authorization-server" || path == "/.well-known/openid-configuration" {
		oauth.AuthorizationServerMetadata(w, h.oauthCfg, req)
		return true
	}

	return false
}
