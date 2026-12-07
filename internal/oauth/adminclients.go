// Package oauth implements the OAuth 2.1 bridge with PocketID OIDC delegation,
// RFC 9728/8414 discovery, RFC 7591 dynamic client registration, browser-bound
// authorization, PKCE S256, rotating refresh tokens, and session revocation.
package oauth

import (
	"slices"

	"github.com/vmhq/vmhq-mcp/internal/env"
)

// AdminClientIDs returns the comma-separated client IDs pinned in MCP_ADMIN_CLIENT_IDS.
func AdminClientIDs() []string {
	return env.ReadCSV("MCP_ADMIN_CLIENT_IDS", false)
}

// IsAdminClient reports whether clientID is allowed to use the admin tier.
// When pinned is empty, every registered client is allowed.
func IsAdminClient(clientID string, pinnedOverride ...[]string) bool {
	var pinned []string
	if len(pinnedOverride) > 0 {
		pinned = pinnedOverride[0]
	} else {
		pinned = AdminClientIDs()
	}
	return len(pinned) == 0 || slices.Contains(pinned, clientID)
}
