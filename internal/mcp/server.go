package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

const (
	defaultProtocolVersion = "2025-06-18"
	maxBatchSize           = 100
)

var supportedProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

var iconMimeByExt = map[string]string{
	"svg":  "image/svg+xml",
	"png":  "image/png",
	"jpg":  "image/jpeg",
	"jpeg": "image/jpeg",
	"webp": "image/webp",
}

func iconMetadata(iconURL string) map[string]any {
	meta := map[string]any{"src": iconURL}
	u, err := url.Parse(iconURL)
	if err == nil {
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(u.Path)), ".")
		if mt, ok := iconMimeByExt[ext]; ok {
			meta["mimeType"] = mt
			if mt == "image/svg+xml" {
				meta["sizes"] = []string{"any"}
			}
		}
	}
	return meta
}

// Server serves stateless MCP Streamable HTTP requests for a fixed ToolTier.
type Server struct {
	services          []services.ServiceDefinition
	iconURL           string
	upstreamTimeoutMs int
	proxmoxSSH        *ssh.Config
	tier              endpoints.ToolTier
	sessions          SessionStore
	allowedHosts      []string
	allowedOrigins    []string
	httpTransport     http.RoundTripper
	sshRunner         SSHRunner

	tools      []registeredTool
	toolDefs   []ToolDefinition
	toolByName map[string]registeredTool
}

// NewServer constructs an MCP Server with all tools pre-registered for the tier.
func NewServer(opts ServerOptions) *Server {
	tier := opts.Tier
	if tier == "" {
		tier = endpoints.TierAdmin
	}
	timeoutMs := opts.UpstreamTimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 30_000
	}
	runner := opts.SSHRunner
	if runner == nil {
		runner = ssh.RunCommand
	}

	s := &Server{
		services:          opts.Services,
		iconURL:           opts.IconURL,
		upstreamTimeoutMs: timeoutMs,
		proxmoxSSH:        opts.ProxmoxSSH,
		tier:              tier,
		sessions:          opts.Sessions,
		allowedHosts:      opts.AllowedHosts,
		allowedOrigins:    opts.AllowedOrigins,
		httpTransport:     opts.HTTPTransport,
		sshRunner:         runner,
		toolByName:        make(map[string]registeredTool),
	}
	s.registerAllTools()
	s.toolDefs = make([]ToolDefinition, len(s.tools))
	for i, t := range s.tools {
		s.toolDefs[i] = t.def
	}
	return s
}

// Tools returns the registered ToolDefinitions for this server (useful in tests).
func (s *Server) Tools() []ToolDefinition {
	out := make([]ToolDefinition, len(s.toolDefs))
	copy(out, s.toolDefs)
	return out
}

// CallTool invokes a registered tool directly by name (useful in unit tests).
func (s *Server) CallTool(ctx context.Context, reqCtx RequestContext, name string, args map[string]any) (ToolResult, bool) {
	t, ok := s.toolByName[name]
	if !ok {
		return ToolResult{}, false
	}
	if args == nil {
		args = map[string]any{}
	}
	return t.handler(ctx, reqCtx, args), true
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

func writeRPCError(w http.ResponseWriter, status, code int, msg string, extraHeaders map[string]string) {
	for k, v := range extraHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      json.RawMessage("null"),
		Error:   &jsonRPCError{Code: code, Message: msg},
	})
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func (s *Server) validateDNSRebinding(req *http.Request) (int, string) {
	if len(s.allowedHosts) == 0 {
		return 0, ""
	}
	hostHeader := req.Host
	if hostHeader == "" || !slices.Contains(s.allowedHosts, hostHeader) {
		return http.StatusForbidden, fmt.Sprintf("Invalid Host header: %s", hostHeader)
	}
	if len(s.allowedOrigins) > 0 {
		if origin := req.Header.Get("Origin"); origin != "" && !slices.Contains(s.allowedOrigins, origin) {
			return http.StatusForbidden, fmt.Sprintf("Invalid Origin header: %s", origin)
		}
	}
	return 0, ""
}

// ServeHTTP handles a single MCP Streamable HTTP request.
func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request, reqCtx RequestContext) {
	if status, msg := s.validateDNSRebinding(req); status != 0 {
		writeRPCError(w, status, -32000, msg, nil)
		return
	}

	switch req.Method {
	case http.MethodPost:
		s.handlePost(w, req, reqCtx)
	case http.MethodGet, http.MethodDelete:
		writeRPCError(w, http.StatusMethodNotAllowed, -32000, "Method not allowed.", map[string]string{
			"Allow": "POST",
		})
	default:
		writeRPCError(w, http.StatusMethodNotAllowed, -32000, "Method not allowed.", map[string]string{
			"Allow": "GET, POST, DELETE",
		})
	}
}

func (s *Server) handlePost(w http.ResponseWriter, req *http.Request, reqCtx RequestContext) {
	accept := strings.ToLower(req.Header.Get("Accept"))
	if accept != "" && !strings.Contains(accept, "application/json") && !strings.Contains(accept, "*/*") {
		writeRPCError(w, http.StatusNotAcceptable, -32000, "Not Acceptable: Client must accept application/json", nil)
		return
	}

	if !isJSONContentType(req.Header.Get("Content-Type")) {
		writeRPCError(w, http.StatusUnsupportedMediaType, -32000, "Unsupported Media Type: Content-Type must be application/json", nil)
		return
	}

	bodyText, err := httpguards.ReadBodyTextCapped(req, httpguards.MaxRequestBodyBytes)
	if err != nil {
		if errors.Is(err, httpguards.ErrRequestBodyTooLarge) {
			writeRPCError(w, http.StatusRequestEntityTooLarge, -32000, "Request body too large", nil)
			return
		}
		writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON", nil)
		return
	}

	trimmed := bytes.TrimSpace([]byte(bodyText))
	if len(trimmed) == 0 {
		writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON", nil)
		return
	}

	isBatch := trimmed[0] == '['
	var messages []jsonRPCRequest
	if isBatch {
		if err := json.Unmarshal(trimmed, &messages); err != nil {
			writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON", nil)
			return
		}
		if len(messages) == 0 {
			writeRPCError(w, http.StatusBadRequest, -32600, "Invalid Request: Empty batch", nil)
			return
		}
		if len(messages) > maxBatchSize {
			writeRPCError(w, http.StatusBadRequest, -32600, fmt.Sprintf("Invalid Request: Batch must not exceed %d messages", maxBatchSize), nil)
			return
		}
	} else {
		var single jsonRPCRequest
		if err := json.Unmarshal(trimmed, &single); err != nil {
			writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON", nil)
			return
		}
		messages = []jsonRPCRequest{single}
	}

	hasInit := false
	for _, m := range messages {
		if m.JSONRPC != "2.0" || m.Method == "" {
			writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON-RPC message", nil)
			return
		}
		if m.Method == "initialize" {
			hasInit = true
		}
	}
	if hasInit && len(messages) > 1 {
		writeRPCError(w, http.StatusBadRequest, -32600, "Invalid Request: Only one initialization request is allowed", nil)
		return
	}

	if !hasInit {
		if pv := req.Header.Get("MCP-Protocol-Version"); pv != "" && !slices.Contains(supportedProtocolVersions, pv) {
			writeRPCError(w, http.StatusBadRequest, -32000, fmt.Sprintf("Unsupported protocol version: %s (supported versions: %s)", pv, strings.Join(supportedProtocolVersions, ", ")), nil)
			return
		}
	}

	responses := make([]jsonRPCResponse, 0, len(messages))
	for _, msg := range messages {
		// Notifications carry no id and expect no JSON-RPC response.
		if len(msg.ID) == 0 || bytes.Equal(bytes.TrimSpace(msg.ID), []byte("null")) && strings.HasPrefix(msg.Method, "notifications/") {
			continue
		}
		responses = append(responses, s.dispatch(req.Context(), reqCtx, msg))
	}

	if len(responses) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if isBatch {
		_ = json.NewEncoder(w).Encode(responses)
	} else {
		_ = json.NewEncoder(w).Encode(responses[0])
	}
}

func (s *Server) dispatch(ctx context.Context, reqCtx RequestContext, msg jsonRPCRequest) jsonRPCResponse {
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(msg.Params) > 0 {
			_ = json.Unmarshal(msg.Params, &params)
		}
		version := defaultProtocolVersion
		if slices.Contains(supportedProtocolVersions, params.ProtocolVersion) {
			version = params.ProtocolVersion
		}
		serverInfo := map[string]any{
			"name":    "vmhq-mcp",
			"version": "0.1.0",
		}
		if s.iconURL != "" {
			serverInfo["icons"] = []map[string]any{iconMetadata(s.iconURL)}
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result: map[string]any{
				"protocolVersion": version,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      serverInfo,
			},
		}

	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result: map[string]any{
				"tools": s.toolDefs,
			},
		}

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      msg.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "Invalid params: tool name is required"},
			}
		}
		res, ok := s.CallTool(ctx, reqCtx, params.Name, params.Arguments)
		if !ok {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      msg.ID,
				Error:   &jsonRPCError{Code: -32602, Message: fmt.Sprintf("Tool %s not found", params.Name)},
			}
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Result:  res,
		}

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", msg.Method)},
		}
	}
}
