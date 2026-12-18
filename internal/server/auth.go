package server

import (
	"net/http"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
)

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

func (h *handler) expectedResources(path string) []string {
	if h.cfg.PublicURL == "" {
		return nil
	}
	admin := make([]string, 0, 1)
	for p, tier := range endpoints.MCPEndpoints {
		if tier == endpoints.TierAdmin {
			admin = append(admin, h.cfg.PublicURL+p)
		}
	}
	if tier, ok := endpoints.MCPEndpoints[path]; ok && tier == endpoints.TierAdmin {
		return admin
	}
	return append(admin, h.cfg.PublicURL+path)
}

func (h *handler) authenticate(req *http.Request, resourcePath string, routeTier endpoints.ToolTier, requestID string) (string, bool) {
	token := bearerToken(req)
	cfg := h.cfg
	isStaticToken := cfg.StaticTokenTier != endpoints.StaticTierOff &&
		token != "" &&
		oauth.ConstantTimeEqual(token, cfg.AccessToken) &&
		endpoints.StaticTokenOpens(cfg.StaticTokenTier, routeTier)

	if isStaticToken {
		return actorFrom(nil), true
	}
	oauthInfo := h.store.VerifyAccessToken(token, h.expectedResources(resourcePath), h.unboundTokenResource)
	if oauthInfo == nil {
		return "", false
	}
	if routeTier == endpoints.TierAdmin && !oauth.IsAdminClient(oauthInfo.ClientID) {
		logger.Log(logger.LevelError, "oauth_admin_client_not_pinned", map[string]any{
			"clientId":  oauthInfo.ClientID,
			"path":      req.URL.Path,
			"requestId": requestID,
		})
		return "", false
	}
	return actorFrom(oauthInfo), true
}
