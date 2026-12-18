package mcp

import (
	"context"
	"net/http"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

// ToolAnnotations holds optional MCP tool hints.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// ToolDefinition describes a tool exposed via MCP tools/list.
type ToolDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// ToolHandler executes a single MCP tool call.
type ToolHandler func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult

// SSHRunner executes an SSH command (defaults to ssh.RunCommand; injectable in tests).
type SSHRunner func(ctx context.Context, cfg ssh.Config, command string, opts ssh.ExecOptions) ssh.ExecResult

// ServerOptions configures an MCP Server instance for a specific tier.
type ServerOptions struct {
	Services          []services.ServiceDefinition
	IconURL           string
	UpstreamTimeoutMs int
	ProxmoxSSH        *ssh.Config
	Tier              endpoints.ToolTier // defaults to TierAdmin if empty
	Sessions          SessionStore
	AllowedHosts      []string
	AllowedOrigins    []string
	// Test hooks
	HTTPTransport http.RoundTripper
	SSHRunner     SSHRunner
}

func boolPtr(b bool) *bool { return &b }

func (s *Server) registerAllTools() {
	s.registerStatusTools()
	if s.tier == endpoints.TierAdmin && s.sessions != nil {
		s.registerSessionTools()
	}
	if s.proxmoxSSH != nil {
		s.registerProxmoxSSHTools()
	}
	for _, svc := range s.services {
		s.registerServiceTools(svc)
	}
}

func (s *Server) addTool(def ToolDefinition, handler ToolHandler) {
	s.toolDefs = append(s.toolDefs, def)
	s.toolByName[def.Name] = handler
}

func invalidRequest(service services.ServiceID, message string) ToolResult {
	return ErrorResult(map[string]any{"error": map[string]any{
		"type":      "invalid_request",
		"service":   service,
		"message":   message,
		"retryable": false,
	}}, 0)
}
