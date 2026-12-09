package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

// Unauthorized writes a 401 JSON response with the RFC 9728 WWW-Authenticate header.
func Unauthorized(w http.ResponseWriter, cfg Config, req *http.Request, resourcePath string) {
	if resourcePath == "" {
		resourcePath = endpoints.AdminMCPPath
	}
	root := BaseURL(cfg, req)
	suffix := ""
	if resourcePath != endpoints.AdminMCPPath {
		suffix = resourcePath
	}
	metadataURL := root + "/.well-known/oauth-protected-resource" + suffix
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"}, map[string]string{
		"WWW-Authenticate": fmt.Sprintf(`Bearer realm="%s", resource_metadata="%s"`, root, metadataURL),
	})
}

// ProtectedResourceMetadata serves RFC 9728 /.well-known/oauth-protected-resource[/path].
func ProtectedResourceMetadata(w http.ResponseWriter, cfg Config, req *http.Request, resourcePath string) {
	if resourcePath == "" {
		resourcePath = endpoints.AdminMCPPath
	}
	root := BaseURL(cfg, req)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 root + resourcePath,
		"authorization_servers":    []string{root},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"mcp"},
	}, nil)
}

// AuthorizationServerMetadata serves RFC 8414 /.well-known/oauth-authorization-server.
func AuthorizationServerMetadata(w http.ResponseWriter, cfg Config, req *http.Request) {
	root := BaseURL(cfg, req)
	payload := map[string]any{
		"issuer":                                root,
		"authorization_endpoint":                root + "/oauth/authorize",
		"token_endpoint":                        root + "/oauth/token",
		"registration_endpoint":                 root + "/oauth/register",
		"revocation_endpoint":                   root + "/oauth/revoke",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{"mcp"},
		// RFC 9207: authorization responses carry iss.
		"authorization_response_iss_parameter_supported": true,
		"client_id_metadata_document_supported":          !cfg.DisableCIMD,
	}
	if cfg.IconURL != "" {
		payload["logo_uri"] = cfg.IconURL
	}
	writeJSON(w, http.StatusOK, payload, nil)
}

// RegisterClient implements RFC 7591 public dynamic client registration with
// redirect-URI validation, host allowlist enforcement, and bounded client table.
// MCP 2026-07-28 deprecates it in favor of Client ID Metadata Documents; it
// stays for clients that do not support those yet.
func (s *Store) RegisterClient(w http.ResponseWriter, req *http.Request) {
	text, err := httpguards.ReadBodyTextCapped(req, httpguards.MaxRequestBodyBytes)
	if err != nil {
		if errors.Is(err, httpguards.ErrRequestBodyTooLarge) {
			writeOAuthError(w, "invalid_request", http.StatusRequestEntityTooLarge)
			return
		}
		writeOAuthError(w, "invalid_request", http.StatusBadRequest)
		return
	}

	var body map[string]any
	if text != "" {
		_ = json.Unmarshal([]byte(text), &body)
	}
	if body == nil {
		body = map[string]any{}
	}

	var requested []string
	if rawURIs, ok := body["redirect_uris"].([]any); ok {
		for _, item := range rawURIs {
			if u, ok := item.(string); ok && IsRegistrableRedirectURI(u) {
				requested = append(requested, u)
			}
		}
	}

	var rejectedHosts []string
	for _, uri := range requested {
		if !IsAllowedRedirectTarget(uri) {
			rejectedHosts = append(rejectedHosts, RedirectTargetLabel(uri))
		}
	}
	if len(rejectedHosts) > 0 {
		logger.Log(logger.LevelError, "oauth_register_redirect_host_not_allowed", map[string]any{
			"hosts": rejectedHosts,
		})
		writeOAuthError(w, "invalid_redirect_uris", http.StatusBadRequest)
		return
	}

	redirectURIs := ExpandRedirectURIs(requested)
	if len(redirectURIs) == 0 {
		writeOAuthError(w, "invalid_redirect_uris", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if !s.reserveClientSlotLocked(MaxRegisteredClients) {
		count := len(s.clients)
		s.mu.Unlock()
		logger.Log(logger.LevelError, "oauth_register_client_table_full", map[string]any{
			"clients": count,
		})
		writeOAuthError(w, "temporarily_unavailable", http.StatusServiceUnavailable)
		return
	}

	clientID := "vmhq_" + randomBase64URL(18)
	issuedAt := s.nowMs() / 1000
	clientName, _ := body["client_name"].(string)
	if len(clientName) > 256 {
		clientName = clientName[:256]
	}
	// OIDC Dynamic Client Registration application_type; MCP clients must send
	// it. Only the two defined values are echoed back.
	applicationType, _ := body["application_type"].(string)
	if applicationType != "native" && applicationType != "web" {
		applicationType = ""
	}

	client := &RegisteredClient{
		ClientID:         clientID,
		ClientIDIssuedAt: issuedAt,
		RedirectURIs:     redirectURIs,
		ClientName:       clientName,
	}
	s.clients[clientID] = client
	s.saveLocked()
	s.mu.Unlock()

	logger.Log(logger.LevelInfo, "oauth_client_registered", map[string]any{
		"clientId":         clientID,
		"redirectUriCount": len(redirectURIs),
	})

	resp := map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        issuedAt,
		"redirect_uris":              redirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"scope":                      "mcp",
	}
	if client.ClientName != "" {
		resp["client_name"] = client.ClientName
	}
	if applicationType != "" {
		resp["application_type"] = applicationType
	}
	writeJSON(w, http.StatusCreated, resp, nil)
}
