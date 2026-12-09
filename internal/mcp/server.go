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

const maxBatchSize = 100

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
	writeRPCErrorResponse(w, status, json.RawMessage("null"), &jsonRPCError{Code: code, Message: msg}, extraHeaders)
}

func writeRPCErrorResponse(w http.ResponseWriter, status int, id json.RawMessage, rpcErr *jsonRPCError, extraHeaders map[string]string) {
	for k, v := range extraHeaders {
		w.Header().Set(k, v)
	}
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   rpcErr,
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
			"Allow": "POST",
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

	if !isBatch {
		if info := inspectMessage(messages[0]); info.modern() {
			s.handleModern(w, req, reqCtx, messages[0], info)
			return
		}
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
		if isBatch && inspectMessage(m).modern() {
			writeRPCError(w, http.StatusBadRequest, -32600, fmt.Sprintf("Invalid Request: JSON-RPC batches are not supported in protocol version %s", latestProtocolVersion), nil)
			return
		}
	}
	if hasInit && len(messages) > 1 {
		writeRPCError(w, http.StatusBadRequest, -32600, "Invalid Request: Only one initialization request is allowed", nil)
		return
	}

	if !hasInit {
		if pv := req.Header.Get(headerProtocolVersion); pv != "" {
			if isModernVersion(pv) {
				// A modern header promises a modern body; without the _meta version
				// the two disagree.
				writeRPCError(w, http.StatusBadRequest, codeHeaderMismatch, fmt.Sprintf("Header mismatch: %s header value '%s' requires %s in params._meta", headerProtocolVersion, pv, metaProtocolVersion), nil)
				return
			}
			if !isLegacyVersion(pv) {
				id := json.RawMessage("null")
				if !isBatch {
					id = messages[0].ID
				}
				writeRPCErrorResponse(w, http.StatusBadRequest, id, unsupportedVersionError(pv), nil)
				return
			}
		}
	}

	responses := make([]jsonRPCResponse, 0, len(messages))
	for _, msg := range messages {
		if isNotification(msg) {
			continue
		}
		responses = append(responses, s.dispatchLegacy(req.Context(), reqCtx, msg))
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

// handleModern serves one request under the stateless 2026-07-28 semantics:
// the protocol version travels in _meta and the HTTP headers mirror the body.
func (s *Server) handleModern(w http.ResponseWriter, req *http.Request, reqCtx RequestContext, msg jsonRPCRequest, info messageInfo) {
	if msg.JSONRPC != "2.0" || msg.Method == "" {
		writeRPCError(w, http.StatusBadRequest, -32700, "Parse error: Invalid JSON-RPC message", nil)
		return
	}
	id := msg.ID
	if mismatch := validateModernHeaders(
		req.Header.Get(headerProtocolVersion),
		req.Header.Get(headerMethod),
		req.Header.Values(headerName),
		msg, info,
	); mismatch != "" {
		writeRPCErrorResponse(w, http.StatusBadRequest, id, &jsonRPCError{Code: codeHeaderMismatch, Message: mismatch}, nil)
		return
	}
	if !isModernVersion(info.metaVersion) {
		writeRPCErrorResponse(w, http.StatusBadRequest, id, unsupportedVersionError(info.metaVersion), nil)
		return
	}
	if isNotification(msg) {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	resp := s.dispatchModern(req.Context(), reqCtx, msg)
	status := http.StatusOK
	if resp.Error != nil && resp.Error.Code == -32601 {
		// Modern servers answer unknown methods with 404 so clients can tell
		// them apart from a legacy HTTP+SSE server's bare 404.
		status = http.StatusNotFound
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) serverInfo() map[string]any {
	info := map[string]any{
		"name":    "vmhq-mcp",
		"version": "0.1.0",
	}
	if s.iconURL != "" {
		info["icons"] = []map[string]any{iconMetadata(s.iconURL)}
	}
	return info
}

func serverCapabilities() map[string]any {
	return map[string]any{"tools": map[string]any{}}
}

func resultResponse(id json.RawMessage, result any) jsonRPCResponse {
	return jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errorResponse(id json.RawMessage, code int, msg string) jsonRPCResponse {
	return jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &jsonRPCError{Code: code, Message: msg}}
}

func methodNotFound(id json.RawMessage, method string) jsonRPCResponse {
	return errorResponse(id, -32601, fmt.Sprintf("Method not found: %s", method))
}

// callTool decodes tools/call params and runs the tool. It returns either a
// result or a JSON-RPC error response.
func (s *Server) callTool(ctx context.Context, reqCtx RequestContext, msg jsonRPCRequest) (ToolResult, *jsonRPCResponse) {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil || params.Name == "" {
		resp := errorResponse(msg.ID, -32602, "Invalid params: tool name is required")
		return ToolResult{}, &resp
	}
	res, ok := s.CallTool(ctx, reqCtx, params.Name, params.Arguments)
	if !ok {
		resp := errorResponse(msg.ID, -32602, fmt.Sprintf("Tool %s not found", params.Name))
		return ToolResult{}, &resp
	}
	return res, nil
}

// dispatchModern handles a 2026-07-28 request. Every result carries
// resultType and the server identity; list results carry cache hints.
func (s *Server) dispatchModern(ctx context.Context, reqCtx RequestContext, msg jsonRPCRequest) jsonRPCResponse {
	var result map[string]any
	switch msg.Method {
	case "server/discover":
		result = s.discoverResult()
	case "tools/list":
		result = map[string]any{
			"tools":      s.toolDefs,
			"ttlMs":      listCacheTTLMs,
			"cacheScope": listCacheScope,
		}
	case "tools/call":
		res, errResp := s.callTool(ctx, reqCtx, msg)
		if errResp != nil {
			return *errResp
		}
		result = map[string]any{"content": res.Content}
		if res.IsError {
			result["isError"] = true
		}
	default:
		// initialize, ping and logging/setLevel no longer exist in this revision.
		return methodNotFound(msg.ID, msg.Method)
	}
	result["resultType"] = "complete"
	result["_meta"] = map[string]any{metaServerInfo: s.serverInfo()}
	return resultResponse(msg.ID, result)
}

func (s *Server) discoverResult() map[string]any {
	return map[string]any{
		"supportedVersions": supportedProtocolVersions,
		"capabilities":      serverCapabilities(),
		"ttlMs":             listCacheTTLMs,
		"cacheScope":        listCacheScope,
	}
}

// dispatchLegacy handles a request from a handshake-based (2025-11-25 and
// earlier) client. Results keep their legacy shape.
func (s *Server) dispatchLegacy(ctx context.Context, reqCtx RequestContext, msg jsonRPCRequest) jsonRPCResponse {
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(msg.Params) > 0 {
			_ = json.Unmarshal(msg.Params, &params)
		}
		// Echo a supported legacy version; otherwise offer the newest legacy
		// one. Modern versions are never negotiated through initialize.
		version := latestLegacyProtocolVersion
		if isLegacyVersion(params.ProtocolVersion) {
			version = params.ProtocolVersion
		}
		return resultResponse(msg.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    serverCapabilities(),
			"serverInfo":      s.serverInfo(),
		})

	case "server/discover":
		// Answered for clients probing without per-request _meta.
		result := s.discoverResult()
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServerInfo: s.serverInfo()}
		return resultResponse(msg.ID, result)

	case "ping":
		return resultResponse(msg.ID, map[string]any{})

	case "tools/list":
		return resultResponse(msg.ID, map[string]any{"tools": s.toolDefs})

	case "tools/call":
		res, errResp := s.callTool(ctx, reqCtx, msg)
		if errResp != nil {
			return *errResp
		}
		return resultResponse(msg.ID, res)

	default:
		return methodNotFound(msg.ID, msg.Method)
	}
}
