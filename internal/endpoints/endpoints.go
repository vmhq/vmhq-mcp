// Package endpoints defines the MCP endpoints this server exposes and the tool
// tier each one hands out.
package endpoints

// ToolTier determines which tools and operations are exposed on an MCP endpoint.
type ToolTier string

const (
	TierRead  ToolTier = "read"
	TierAdmin ToolTier = "admin"
)

const (
	AdminMCPPath = "/mcp"
	ReadMCPPath  = "/mcp/read"
)

// MCPEndpoints maps each MCP HTTP path to its tool tier.
var MCPEndpoints = map[string]ToolTier{
	AdminMCPPath: TierAdmin,
	ReadMCPPath:  TierRead,
}

// StaticTokenTier controls which endpoints MCP_ACCESS_TOKEN opens.
type StaticTokenTier string

const (
	StaticTierAdmin StaticTokenTier = "admin"
	StaticTierRead  StaticTokenTier = "read"
	StaticTierOff   StaticTokenTier = "off"
)

// StaticTokenTiers lists all valid MCP_STATIC_TOKEN_TIER values.
var StaticTokenTiers = []StaticTokenTier{StaticTierAdmin, StaticTierRead, StaticTierOff}

// StaticTokenOpens reports whether the static token may open a route of routeTier.
func StaticTokenOpens(tokenTier StaticTokenTier, routeTier ToolTier) bool {
	if tokenTier == StaticTierOff {
		return false
	}
	return tokenTier == StaticTierAdmin || routeTier == TierRead
}
