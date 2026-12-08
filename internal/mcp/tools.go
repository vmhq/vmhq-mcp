package mcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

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

type registeredTool struct {
	def     ToolDefinition
	handler ToolHandler
}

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

func stringArg(args map[string]any, key string) (string, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func boolArg(args map[string]any, key string) (bool, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

func intArg(args map[string]any, key string) (int, bool, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false, true
	}
	switch n := v.(type) {
	case float64:
		if math.Trunc(n) != n {
			return 0, true, false
		}
		return int(n), true, true
	case int:
		return n, true, true
	case int64:
		return int(n), true, true
	default:
		return 0, true, false
	}
}

func numberArg(args map[string]any, key string) (int, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}

func mapArg(args map[string]any, key string) map[string]any {
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	m, _ := v.(map[string]any)
	return m
}

func stringMapArg(args map[string]any, key string) map[string]string {
	m := mapArg(args, key)
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

func stringSliceArg(args map[string]any, key string) []string {
	v, ok := args[key]
	if !ok || v == nil {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func isScalarQueryValue(v any) bool {
	switch v.(type) {
	case string, bool, float64, int, int64:
		return true
	}
	return false
}

// validateRequestArgs enforces the argument shapes the JSON schemas advertise
// (and the TypeScript zod schemas used to reject), so malformed values are
// refused instead of being stringified as "<nil>" or "map[...]" or silently
// dropped.
func validateRequestArgs(args map[string]any, withPathParams bool) error {
	if v, ok := args["query"]; ok && v != nil {
		m, isMap := v.(map[string]any)
		if !isMap {
			return errors.New("query must be an object.")
		}
		for name, val := range m {
			if isScalarQueryValue(val) {
				continue
			}
			arr, isArr := val.([]any)
			if !isArr {
				return fmt.Errorf("query.%s must be a string, number, boolean or an array of them.", name)
			}
			for _, item := range arr {
				if !isScalarQueryValue(item) {
					return fmt.Errorf("query.%s must be a string, number, boolean or an array of them.", name)
				}
			}
		}
	}
	if v, ok := args["headers"]; ok && v != nil {
		m, isMap := v.(map[string]any)
		if !isMap {
			return errors.New("headers must be an object.")
		}
		for name, val := range m {
			if _, isStr := val.(string); !isStr {
				return fmt.Errorf("headers.%s must be a string.", name)
			}
		}
	}
	if v, ok := args["fields"]; ok && v != nil {
		arr, isArr := v.([]any)
		if !isArr {
			return errors.New("fields must be an array of strings.")
		}
		for _, item := range arr {
			if _, isStr := item.(string); !isStr {
				return errors.New("fields must be an array of strings.")
			}
		}
	}
	if v, ok := args["maxLength"]; ok && v != nil {
		if _, isNum := numberArg(args, "maxLength"); !isNum {
			return errors.New("maxLength must be a number.")
		}
	}
	if withPathParams {
		if v, ok := args["pathParams"]; ok && v != nil {
			m, isMap := v.(map[string]any)
			if !isMap {
				return errors.New("pathParams must be an object.")
			}
			for name, val := range m {
				switch val.(type) {
				case string, float64, int, int64:
				default:
					return fmt.Errorf("pathParams.%s must be a string or number.", name)
				}
			}
		}
	}
	return nil
}

func objectSchema(props map[string]any, required ...string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func commonRequestProps() map[string]any {
	return map[string]any{
		"query": map[string]any{
			"type":        "object",
			"description": "Optional query string parameters.",
		},
		"body": map[string]any{
			"description": "Optional JSON request body for non-GET methods.",
		},
		"headers": map[string]any{
			"type":                 "object",
			"additionalProperties": map[string]any{"type": "string"},
			"description":          "Optional extra headers. Auth headers are ignored.",
		},
		"fields": map[string]any{
			"type":        "array",
			"items":       map[string]any{"type": "string"},
			"description": "Optional list of field names to keep from JSON response objects. Useful for large responses to reduce token usage.",
		},
		"maxLength": map[string]any{
			"type":        "number",
			"description": "Optional maximum response length in characters. Responses exceeding this will be truncated.",
		},
	}
}

func sshExecProps() map[string]any {
	return map[string]any{
		"stdin": map[string]any{
			"type":        "string",
			"description": `Optional text piped to the command's stdin. Useful for writing files, e.g. command "tee /etc/motd" with the file contents as stdin.`,
		},
		"timeoutMs": map[string]any{
			"type":        "number",
			"description": "Optional override for this command's timeout in milliseconds. For anything that may run for minutes prefer background: true: the MCP client gives up long before a raised timeout does, and a foreground command that hits its timeout may keep running on the target — the server asks it to stop but cannot guarantee it, whereas a background job's lifecycle is tracked by proxmox_job_status.",
		},
		"background": map[string]any{
			"type":        "boolean",
			"description": "Run the command detached and return immediately with a jobId. Use it for long maintenance runs (apt upgrade, rsync, builds): the command keeps running on the target even after this call returns, writing stdout and stderr to a log file, and proxmox_job_status reports its progress and final exit code.",
		},
		"maxLength": map[string]any{
			"type":        "number",
			"description": "Optional maximum length in characters for stdout and stderr. Longer output is truncated and the dropped character count is reported.",
		},
	}
}

func mergeProps(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func methodEnum() []string {
	out := make([]string, len(services.ServiceMethods))
	for i, m := range services.ServiceMethods {
		out[i] = string(m)
	}
	return out
}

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
	s.tools = append(s.tools, registeredTool{def: def, handler: handler})
	s.toolByName[def.Name] = registeredTool{def: def, handler: handler}
}

func (s *Server) registerStatusTools() {
	pingDesc := "If true, attempt a lightweight GET to each enabled service to verify it is reachable. Uses a 3 s timeout regardless of the service timeout setting."
	if s.proxmoxSSH != nil {
		pingDesc = "If true, attempt a lightweight GET to each enabled service (and an SSH login when Proxmox SSH is configured) to verify it is reachable. Uses a 3 s timeout regardless of the service timeout setting."
	}

	s.addTool(
		ToolDefinition{
			Name:        "vmhq_status",
			Description: "Return VMHQ MCP status and enabled services. This tool is always available even when no service APIs are configured.",
			InputSchema: objectSchema(map[string]any{
				"ping": map[string]any{"type": "boolean", "description": pingDesc},
			}),
			Annotations: &ToolAnnotations{Title: "VMHQ Status"},
		},
		func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
			const pingTimeoutMs = 3_000
			ping, _ := boolArg(args, "ping")
			enabled := make([]services.ServiceID, len(s.services))
			for i, svc := range s.services {
				enabled[i] = svc.ID
			}

			var pingResults map[string]any
			if ping {
				pingResults = make(map[string]any, len(s.services)+1)
				var mu sync.Mutex
				var wg sync.WaitGroup

				for _, svc := range s.services {
					wg.Add(1)
					go func(svc services.ServiceDefinition) {
						defer wg.Done()
						if svc.PingPath == "" {
							mu.Lock()
							pingResults[string(svc.ID)] = map[string]any{"status": "skipped", "reason": "no_ping_path"}
							mu.Unlock()
							return
						}
						start := time.Now()
						res := services.CallService(ctx, svc, services.RequestInput{
							Method: services.MethodGET,
							Path:   svc.PingPath,
						}, services.CallOptions{
							TimeoutMs:   pingTimeoutMs,
							OperationID: "ping",
							ReadOnly:    s.tier == endpoints.TierRead,
							RequestID:   reqCtx.RequestID,
							Actor:       reqCtx.Actor,
							Transport:   s.httpTransport,
						})
						dur := time.Since(start).Milliseconds()
						var entry map[string]any
						if !res.IsResponse() {
							st := "error"
							if res.Error != nil && res.Error.Type == services.ErrUpstreamTimeout {
								st = "timeout"
							}
							entry = map[string]any{"status": st, "durationMs": dur}
						} else {
							st := "error"
							if res.Response.OK {
								st = "ok"
							}
							entry = map[string]any{"status": st, "httpStatus": res.Response.Status, "durationMs": dur}
						}
						mu.Lock()
						pingResults[string(svc.ID)] = entry
						mu.Unlock()
					}(svc)
				}

				if s.proxmoxSSH != nil {
					wg.Add(1)
					go func(sshCfg ssh.Config) {
						defer wg.Done()
						start := time.Now()
						res := s.sshRunner(ctx, sshCfg, "true", ssh.ExecOptions{
							TimeoutMs: pingTimeoutMs,
							Target:    "node",
							RequestID: reqCtx.RequestID,
							Actor:     reqCtx.Actor,
						})
						dur := time.Since(start).Milliseconds()
						var entry map[string]any
						if res.IsFailure() {
							st := "error"
							if res.Failure.Error.Type == ssh.ErrTimeout {
								st = "timeout"
							}
							entry = map[string]any{"status": st, "reason": res.Failure.Error.Type, "durationMs": dur}
						} else {
							st := "error"
							if res.Success.OK {
								st = "ok"
							}
							entry = map[string]any{"status": st, "durationMs": dur}
						}
						mu.Lock()
						pingResults["proxmox_ssh"] = entry
						mu.Unlock()
					}(*s.proxmoxSSH)
				}

				wg.Wait()
			}

			payload := map[string]any{
				"status":          "ok",
				"tier":            s.tier,
				"enabledServices": enabled,
				"iconUrl":         s.iconURL,
			}
			if s.tier == endpoints.TierRead {
				if s.proxmoxSSH != nil {
					payload["tierNote"] = "Read tier: only GET operations that the catalog does not mark destructive are available, and the Proxmox shell tools are not registered. Use the admin endpoint for anything that writes."
				} else {
					payload["tierNote"] = "Read tier: only GET operations that the catalog does not mark destructive are available. Use the admin endpoint for anything that writes."
				}
			}
			if s.proxmoxSSH != nil {
				sshTools := []string{"proxmox_lxc_list", "proxmox_job_status"}
				if s.tier == endpoints.TierAdmin {
					sshTools = []string{"proxmox_lxc_list", "proxmox_lxc_exec", "proxmox_node_exec", "proxmox_job_status"}
				}
				sshInfo := map[string]any{
					"host":  s.proxmoxSSH.Host,
					"user":  s.proxmoxSSH.User,
					"tools": sshTools,
				}
				if len(s.proxmoxSSH.AllowedVMIDs) > 0 {
					sshInfo["allowedVmids"] = s.proxmoxSSH.AllowedVMIDs
				}
				payload["proxmoxSsh"] = sshInfo
			}
			if pingResults != nil {
				payload["ping"] = pingResults
			}
			return TextResult(payload, 0)
		},
	)

	s.addTool(
		ToolDefinition{
			Name:        "vmhq_find_operation",
			Description: "Search for API operations across all enabled VMHQ services by keyword. Searches operationId, HTTP method, path, and summary in a single call. Use this instead of calling each service's *_api_reference separately when you don't know which service owns an operation.",
			InputSchema: objectSchema(map[string]any{
				"query": map[string]any{
					"type":        "string",
					"minLength":   1,
					"description": "Case-insensitive keyword to search across operationId, method, path, and summary.",
				},
				"method": map[string]any{
					"type":        "string",
					"enum":        methodEnum(),
					"description": "Optional HTTP method filter (GET, POST, PUT, PATCH, DELETE).",
				},
			}, "query"),
			Annotations: &ToolAnnotations{Title: "VMHQ Find Operation"},
		},
		func(_ context.Context, _ RequestContext, args map[string]any) ToolResult {
			query, _ := stringArg(args, "query")
			if query == "" {
				return ErrorResult(map[string]any{"error": "query is required"}, 0)
			}
			methodFilter, _ := stringArg(args, "method")
			normalizedQuery := strings.ToLower(query)

			results := make([]map[string]any, 0)
			for _, svc := range s.services {
				cat, ok := services.CatalogFor(svc.ID)
				if !ok {
					continue
				}
				for _, ep := range cat.Endpoints {
					if s.tier == endpoints.TierRead && !IsReadOnlyEndpoint(ep) {
						continue
					}
					if methodFilter != "" && string(ep.Method) != methodFilter {
						continue
					}
					haystack := strings.ToLower(fmt.Sprintf("%s %s %s %s", ep.OperationID, ep.Method, ep.Path, ep.Summary))
					if !strings.Contains(haystack, normalizedQuery) {
						continue
					}
					item := map[string]any{
						"service":       svc.ID,
						"serviceTitle":  cat.Title,
						"operationTool": fmt.Sprintf("%s_operation", svc.ID),
						"operationId":   ep.OperationID,
						"method":        ep.Method,
						"path":          ep.Path,
						"summary":       ep.Summary,
						"group":         ep.Group,
					}
					if ep.Destructive {
						item["destructive"] = true
					}
					results = append(results, item)
				}
			}
			return TextResult(map[string]any{"query": query, "total": len(results), "results": results}, 0)
		},
	)
}

func (s *Server) registerSessionTools() {
	s.addTool(
		ToolDefinition{
			Name:        "vmhq_sessions",
			Description: "List or revoke the OAuth sessions this MCP server has issued. Use action 'list' to see who currently holds a token, and 'revoke' to cut access for a person, a client, or everyone. Revoking removes the access token and its refresh token together, so the session cannot renew itself.",
			InputSchema: objectSchema(map[string]any{
				"action": map[string]any{
					"type":        "string",
					"enum":        []string{"list", "revoke"},
					"description": "'list' shows active sessions; 'revoke' cuts them.",
				},
				"actor": map[string]any{
					"type":        "string",
					"description": "For revoke: the person to cut off, by email or OIDC subject, as shown by list.",
				},
				"clientId": map[string]any{
					"type":        "string",
					"description": "For revoke: cut every session belonging to this registered client.",
				},
				"all": map[string]any{
					"type":        "boolean",
					"description": "For revoke: cut every session on the server. Requires no other filter.",
				},
			}, "action"),
			Annotations: &ToolAnnotations{Title: "VMHQ Sessions", DestructiveHint: boolPtr(true)},
		},
		func(_ context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
			action, _ := stringArg(args, "action")
			if action == "list" {
				active := s.sessions.List()
				if active == nil {
					active = []any{}
				}
				return TextResult(map[string]any{"total": len(active), "sessions": active}, 0)
			}
			if action != "revoke" {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   "vmhq",
						"message":   "action must be 'list' or 'revoke'.",
						"retryable": false,
					},
				}, 0)
			}
			actor, _ := stringArg(args, "actor")
			clientID, _ := stringArg(args, "clientId")
			all, _ := boolArg(args, "all")
			if actor == "" && clientID == "" && !all {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   "vmhq",
						"message":   "Revoking needs a filter: pass actor, clientId, or all: true.",
						"retryable": false,
					},
				}, 0)
			}

			revoked := s.sessions.Revoke(SessionRevokeFilter{Actor: actor, ClientID: clientID, All: all})
			filterMap := map[string]any{}
			if all {
				filterMap["all"] = true
			} else {
				if actor != "" {
					filterMap["actor"] = actor
				}
				if clientID != "" {
					filterMap["clientId"] = clientID
				}
			}
			resp := map[string]any{"revoked": revoked, "filter": filterMap}
			if reqCtx.Actor != "" {
				resp["by"] = reqCtx.Actor
			}
			return TextResult(resp, 0)
		},
	)
}

func compactCatalog(serviceID services.ServiceID, tier endpoints.ToolTier, group, search string) map[string]any {
	cat, _ := services.CatalogFor(serviceID)
	tierEndpoints := make([]services.APIEndpoint, 0, len(cat.Endpoints))
	groupSet := make(map[string]struct{})
	for _, ep := range cat.Endpoints {
		if tier == endpoints.TierRead && !IsReadOnlyEndpoint(ep) {
			continue
		}
		tierEndpoints = append(tierEndpoints, ep)
		groupSet[ep.Group] = struct{}{}
	}

	normGroup := strings.ToLower(group)
	normSearch := strings.ToLower(search)
	filtered := make([]services.APIEndpoint, 0, len(tierEndpoints))
	for _, ep := range tierEndpoints {
		if normGroup != "" && strings.ToLower(ep.Group) != normGroup {
			continue
		}
		if normSearch != "" {
			haystack := strings.ToLower(fmt.Sprintf("%s %s %s %s", ep.OperationID, ep.Method, ep.Path, ep.Summary))
			if !strings.Contains(haystack, normSearch) {
				continue
			}
		}
		filtered = append(filtered, ep)
	}

	groups := make([]string, 0, len(groupSet))
	for g := range groupSet {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	out := map[string]any{
		"service":   cat.Service,
		"title":     cat.Title,
		"docsUrl":   cat.DocsURL,
		"checkedAt": cat.CheckedAt,
		"auth":      cat.Auth,
		"notes":     cat.Notes,
		"groups":    groups,
		"endpoints": filtered,
	}
	if cat.Pagination != "" {
		out["pagination"] = cat.Pagination
	}
	return out
}

func (s *Server) registerServiceTools(svc services.ServiceDefinition) {
	readNote := ""
	if s.tier == endpoints.TierRead {
		readNote = " This endpoint runs on the read tier: only GET operations not marked destructive are available."
	}

	effectiveTimeout := svc.TimeoutMs
	if effectiveTimeout <= 0 {
		effectiveTimeout = s.upstreamTimeoutMs
	}

	makeCallOpts := func(reqCtx RequestContext, operationID string) services.CallOptions {
		opts := services.CallOptions{
			TimeoutMs:   effectiveTimeout,
			OperationID: operationID,
			RequestID:   reqCtx.RequestID,
			Actor:       reqCtx.Actor,
			Transport:   s.httpTransport,
		}
		if s.tier == endpoints.TierRead {
			opts.ReadOnly = true
			opts.AllowURL = func(u *url.URL) bool { return IsReadOnlyURL(svc, u) }
		}
		return opts
	}

	// 1. <service>_api_reference
	s.addTool(
		ToolDefinition{
			Name:        fmt.Sprintf("%s_api_reference", svc.ID),
			Description: fmt.Sprintf("Return the documented %s API operations known by this MCP server, including operation IDs, methods, paths, parameters and notes.%s", svc.Title, readNote),
			InputSchema: objectSchema(map[string]any{
				"group":  map[string]any{"type": "string", "description": "Optional endpoint group, for example entries, qemu or bookmarks."},
				"search": map[string]any{"type": "string", "description": "Optional case-insensitive text search across operationId, path and summary."},
			}),
			Annotations: &ToolAnnotations{Title: fmt.Sprintf("%s API Reference", svc.Title)},
		},
		func(_ context.Context, _ RequestContext, args map[string]any) ToolResult {
			group, _ := stringArg(args, "group")
			search, _ := stringArg(args, "search")
			return TextResult(compactCatalog(svc.ID, s.tier, group, search), 0)
		},
	)

	// 2. <service>_operation
	opAnnot := &ToolAnnotations{Title: fmt.Sprintf("%s Operation", svc.Title)}
	if s.tier == endpoints.TierRead {
		opAnnot.ReadOnlyHint = boolPtr(true)
	}
	s.addTool(
		ToolDefinition{
			Name:        fmt.Sprintf("%s_operation", svc.ID),
			Description: fmt.Sprintf("Call a documented %s operation by operationId. Use %s_api_reference first to discover valid operations and required path parameters.%s", svc.Title, svc.ID, readNote),
			InputSchema: objectSchema(mergeProps(map[string]any{
				"operationId": map[string]any{"type": "string", "minLength": 1, "description": "Operation ID from the matching *_api_reference tool."},
				"pathParams":  map[string]any{"type": "object", "description": "Values for path placeholders such as {node}, {vmid}, {entryID}."},
			}, commonRequestProps()), "operationId"),
			Annotations: opAnnot,
		},
		func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
			opID, _ := stringArg(args, "operationId")
			ep, found := services.EndpointFor(svc.ID, opID)
			if !found {
				return ErrorResult(map[string]any{
					"error":       "unknown_operation",
					"operationId": opID,
					"hint":        fmt.Sprintf("Call %s_api_reference to list supported operation IDs.", svc.ID),
				}, 0)
			}

			if s.tier == endpoints.TierRead && !IsReadOnlyEndpoint(ep) {
				return ReadTierRefusal(fmt.Sprintf("%s %s", ep.Method, ep.OperationID))
			}

			if err := validateRequestArgs(args, true); err != nil {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   svc.ID,
						"message":   err.Error(),
						"retryable": false,
					},
				}, 0)
			}

			path, err := services.InterpolatePath(ep.Path, mapArg(args, "pathParams"))
			if err != nil {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   svc.ID,
						"message":   err.Error(),
						"retryable": false,
					},
				}, 0)
			}

			maxLength, _ := numberArg(args, "maxLength")
			res := services.CallService(ctx, svc, services.RequestInput{
				Method:    ep.Method,
				Path:      path,
				Query:     mapArg(args, "query"),
				Body:      args["body"],
				Headers:   stringMapArg(args, "headers"),
				Fields:    stringSliceArg(args, "fields"),
				MaxLength: maxLength,
			}, makeCallOpts(reqCtx, ep.OperationID))

			return TextResult(map[string]any{"operation": ep, "result": res}, maxLength)
		},
	)

	// 3. <service>_request
	reqDesc := fmt.Sprintf("Call %s API endpoints through the configured base URL. Use relative paths only. Common API prefix: %s", svc.Title, svc.DefaultPathPrefix)
	if s.tier == endpoints.TierRead {
		reqDesc += " Only catalogued read-only GET routes and safe parameters are accepted, including redirects."
		if svc.ID == services.ServiceMiniflux {
			reqDesc += " Miniflux update_content must be absent or false."
		}
	}
	reqAnnot := &ToolAnnotations{Title: fmt.Sprintf("%s Request", svc.Title)}
	if s.tier == endpoints.TierRead {
		reqAnnot.ReadOnlyHint = boolPtr(true)
	}
	s.addTool(
		ToolDefinition{
			Name:        fmt.Sprintf("%s_request", svc.ID),
			Description: reqDesc,
			InputSchema: objectSchema(mergeProps(map[string]any{
				"method": map[string]any{"type": "string", "enum": methodEnum(), "default": "GET"},
				"path":   map[string]any{"type": "string", "minLength": 1, "description": "Relative API path inside the service, for example /api/v1/entries."},
			}, commonRequestProps()), "path"),
			Annotations: reqAnnot,
		},
		func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
			methodStr, ok := stringArg(args, "method")
			if !ok || methodStr == "" {
				methodStr = string(services.MethodGET)
			}
			method := services.ServiceMethod(methodStr)
			if !services.IsValidMethod(method) {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   svc.ID,
						"message":   fmt.Sprintf("Invalid HTTP method: %s", methodStr),
						"retryable": false,
					},
				}, 0)
			}
			path, _ := stringArg(args, "path")
			if path == "" {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   svc.ID,
						"message":   "path is required.",
						"retryable": false,
					},
				}, 0)
			}
			if err := validateRequestArgs(args, false); err != nil {
				return ErrorResult(map[string]any{
					"error": map[string]any{
						"type":      "invalid_request",
						"service":   svc.ID,
						"message":   err.Error(),
						"retryable": false,
					},
				}, 0)
			}
			if s.tier == endpoints.TierRead && method != services.MethodGET {
				return ReadTierRefusal(fmt.Sprintf("%s %s", method, path))
			}

			maxLength, _ := numberArg(args, "maxLength")
			res := services.CallService(ctx, svc, services.RequestInput{
				Method:    method,
				Path:      path,
				Query:     mapArg(args, "query"),
				Body:      args["body"],
				Headers:   stringMapArg(args, "headers"),
				Fields:    stringSliceArg(args, "fields"),
				MaxLength: maxLength,
			}, makeCallOpts(reqCtx, ""))

			return TextResult(res, maxLength)
		},
	)
}

func (s *Server) registerProxmoxSSHTools() {
	sshCfg := *s.proxmoxSSH
	allowlistNote := ""
	if len(sshCfg.AllowedVMIDs) > 0 {
		parts := make([]string, len(sshCfg.AllowedVMIDs))
		for i, id := range sshCfg.AllowedVMIDs {
			parts[i] = fmt.Sprintf("%d", id)
		}
		allowlistNote = fmt.Sprintf(" Only these container IDs are reachable: %s.", strings.Join(parts, ", "))
	}
	backgroundNote := " For anything that can run for minutes (apt upgrade, rsync, a build) pass background: true instead of raising timeoutMs: the command is detached, this call returns a jobId immediately, and proxmox_job_status reports progress and the final exit code."

	launchBackgroundJob := func(
		ctx context.Context,
		reqCtx RequestContext,
		vmid *int,
		command, shell string,
		hasStdin bool,
		timeoutMs, maxLength int,
	) ToolResult {
		if hasStdin {
			return ErrorResult(map[string]any{
				"error": map[string]any{
					"type":      "invalid_request",
					"service":   "proxmox_ssh",
					"message":   "stdin is not supported for background jobs. Write the input to a file first (a foreground exec with stdin), then run the background command against that file.",
					"retryable": false,
				},
			}, 0)
		}

		jobID := ssh.NewJobID()
		target := "node"
		bgShell := ""
		if vmid != nil {
			target = fmt.Sprintf("lxc:%d", *vmid)
			bgShell = shell
			if bgShell == "" {
				bgShell = sshCfg.ContainerShell
			}
		}

		script, err := ssh.BackgroundScript(sshCfg, command, jobID, bgShell)
		if err != nil {
			return ErrorResult(map[string]any{
				"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": err.Error(), "retryable": false},
			}, 0)
		}
		var wrapped string
		if vmid == nil {
			wrapped = ssh.NodeCommand(sshCfg, script)
		} else {
			wrapped, err = ssh.LXCCommand(sshCfg, *vmid, script, shell)
			if err != nil {
				return ErrorResult(map[string]any{
					"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": err.Error(), "retryable": false},
				}, 0)
			}
		}

		res := s.sshRunner(ctx, sshCfg, wrapped, ssh.ExecOptions{
			TimeoutMs: timeoutMs,
			Target:    target,
			RequestID: reqCtx.RequestID,
			Actor:     reqCtx.Actor,
		})
		if res.IsFailure() || !res.Success.OK {
			return ErrorResult(res.Payload(), maxLength)
		}

		paths := ssh.GetJobPaths(sshCfg, jobID)
		hintSuffix := ""
		if vmid != nil {
			hintSuffix = fmt.Sprintf(" vmid %d", *vmid)
		}
		return TextResult(map[string]any{
			"mode":       "background",
			"jobId":      jobID,
			"host":       sshCfg.Host,
			"target":     target,
			"command":    command,
			"logPath":    paths.LogPath,
			"statusPath": paths.StatusPath,
			"hint":       fmt.Sprintf("The job is running detached on %s. Check it with proxmox_job_status jobId %s%s.", target, jobID, hintSuffix),
		}, maxLength)
	}

	// 1. proxmox_lxc_list (both tiers)
	s.addTool(
		ToolDefinition{
			Name:        "proxmox_lxc_list",
			Description: fmt.Sprintf("List the LXC containers on the Proxmox node %s with their VMID, status and name, by running pct list over SSH. Call this first to discover container IDs for proxmox_lxc_exec.%s", sshCfg.Host, allowlistNote),
			InputSchema: objectSchema(map[string]any{}),
			Annotations: &ToolAnnotations{Title: "Proxmox LXC List", ReadOnlyHint: boolPtr(true)},
		},
		func(ctx context.Context, reqCtx RequestContext, _ map[string]any) ToolResult {
			res := s.sshRunner(ctx, sshCfg, ssh.NodeCommand(sshCfg, "pct list"), ssh.ExecOptions{
				Target:    "node",
				RequestID: reqCtx.RequestID,
				Actor:     reqCtx.Actor,
			})
			if res.IsFailure() || !res.Success.OK {
				return ErrorResult(res.Payload(), 0)
			}

			all := ssh.ParsePctList(res.Success.Stdout)
			containers := make([]ssh.LXCListEntry, 0, len(all))
			for _, entry := range all {
				if len(sshCfg.AllowedVMIDs) == 0 || slices.Contains(sshCfg.AllowedVMIDs, entry.VMID) {
					containers = append(containers, entry)
				}
			}

			payload := map[string]any{
				"host":       sshCfg.Host,
				"total":      len(containers),
				"containers": containers,
			}
			if len(containers) == 0 {
				payload["raw"] = res.Success.Stdout
			}
			return TextResult(payload, 0)
		},
	)

	// 2 & 3. proxmox_lxc_exec and proxmox_node_exec (admin tier ONLY)
	if s.tier == endpoints.TierAdmin {
		s.addTool(
			ToolDefinition{
				Name:        "proxmox_lxc_exec",
				Description: fmt.Sprintf("Run a shell command inside an LXC container on %s, via pct exec over SSH. The command string is interpreted by %s inside the container, so pipes, redirects, && and heredocs all work. The container must be running. Use proxmox_lxc_list to find VMIDs. This is a real root shell inside the container: it can install packages, edit configuration and restart services. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive).%s%s", sshCfg.Host, sshCfg.ContainerShell, backgroundNote, allowlistNote),
				InputSchema: objectSchema(mergeProps(map[string]any{
					"vmid":    map[string]any{"type": "integer", "minimum": 1, "description": "Container ID (VMID), for example 101."},
					"command": map[string]any{"type": "string", "minLength": 1, "description": "Shell command to run inside the container, for example: systemctl restart nginx"},
					"shell":   map[string]any{"type": "string", "description": fmt.Sprintf("Shell used inside the container. Defaults to %s; use /bin/bash when the command needs bash syntax.", sshCfg.ContainerShell)},
				}, sshExecProps()), "vmid", "command"),
				Annotations: &ToolAnnotations{Title: "Proxmox LXC Exec", DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)},
			},
			func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
				vmid, hasVMID, validInt := intArg(args, "vmid")
				if !hasVMID || !validInt {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": "vmid must be a positive integer.", "retryable": false},
					}, 0)
				}
				command, _ := stringArg(args, "command")
				shell, _ := stringArg(args, "shell")
				if strings.TrimSpace(command) == "" {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": "command is required.", "retryable": false},
					}, 0)
				}
				stdin, hasStdin := stringArg(args, "stdin")
				timeoutMs, _ := numberArg(args, "timeoutMs")
				maxLength, _ := numberArg(args, "maxLength")
				background, _ := boolArg(args, "background")

				if rejection := ssh.AssertVMIDAllowed(sshCfg, vmid); rejection != "" {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": rejection, "retryable": false},
					}, 0)
				}
				if rejection := ssh.AssertShellAllowed(shell); rejection != "" {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": rejection, "retryable": false},
					}, 0)
				}

				if background {
					return launchBackgroundJob(ctx, reqCtx, &vmid, command, shell, hasStdin, timeoutMs, maxLength)
				}

				cmd, err := ssh.LXCCommand(sshCfg, vmid, command, shell)
				if err != nil {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": err.Error(), "retryable": false},
					}, 0)
				}
				res := s.sshRunner(ctx, sshCfg, cmd, ssh.ExecOptions{
					Stdin:          stdin,
					TimeoutMs:      timeoutMs,
					MaxOutputChars: maxLength,
					Target:         fmt.Sprintf("lxc:%d", vmid),
					RequestID:      reqCtx.RequestID,
					Actor:          reqCtx.Actor,
				})
				if res.IsFailure() {
					return ErrorResult(res.Payload(), maxLength)
				}
				return TextResult(res.Payload(), maxLength)
			},
		)

		s.addTool(
			ToolDefinition{
				Name:        "proxmox_node_exec",
				Description: fmt.Sprintf("Run a shell command on the Proxmox node %s itself, over SSH. The command string is interpreted by the node shell, so pipes, redirects, && and heredocs all work. Use this to maintain the hypervisor: pct/qm lifecycle commands, pveversion, journalctl, systemctl, apt, zfs/lvm, /etc/pve configuration. There is no TTY, so commands must be non-interactive (apt-get -y, DEBIAN_FRONTEND=noninteractive). To run something inside a container, prefer proxmox_lxc_exec.%s", sshCfg.Host, backgroundNote),
				InputSchema: objectSchema(mergeProps(map[string]any{
					"command": map[string]any{"type": "string", "minLength": 1, "description": "Shell command to run on the node, for example: pveversion -v"},
				}, sshExecProps()), "command"),
				Annotations: &ToolAnnotations{Title: "Proxmox Node Exec", DestructiveHint: boolPtr(true), OpenWorldHint: boolPtr(true)},
			},
			func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
				command, _ := stringArg(args, "command")
				stdin, hasStdin := stringArg(args, "stdin")
				if strings.TrimSpace(command) == "" {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": "command is required.", "retryable": false},
					}, 0)
				}
				timeoutMs, _ := numberArg(args, "timeoutMs")
				maxLength, _ := numberArg(args, "maxLength")
				background, _ := boolArg(args, "background")

				if background {
					return launchBackgroundJob(ctx, reqCtx, nil, command, "", hasStdin, timeoutMs, maxLength)
				}

				res := s.sshRunner(ctx, sshCfg, ssh.NodeCommand(sshCfg, command), ssh.ExecOptions{
					Stdin:          stdin,
					TimeoutMs:      timeoutMs,
					MaxOutputChars: maxLength,
					Target:         "node",
					RequestID:      reqCtx.RequestID,
					Actor:          reqCtx.Actor,
				})
				if res.IsFailure() {
					return ErrorResult(res.Payload(), maxLength)
				}
				return TextResult(res.Payload(), maxLength)
			},
		)
	}

	// 4. proxmox_job_status (both tiers)
	s.addTool(
		ToolDefinition{
			Name:        "proxmox_job_status",
			Description: fmt.Sprintf("Report the state of a background job started with background: true, together with the tail of its log. States: starting, running, finished (with its exit code), orphaned (the process is gone but never recorded an exit code, e.g. the node rebooted or the OOM killer stepped in) and not_found. Jobs keep their log in %s on the target, so a finished job can still be inspected later.", sshCfg.JobDir),
			InputSchema: objectSchema(map[string]any{
				"jobId":     map[string]any{"type": "string", "minLength": 1, "description": "Job ID returned by proxmox_node_exec or proxmox_lxc_exec when called with background: true."},
				"vmid":      map[string]any{"type": "integer", "minimum": 1, "description": "Container the job was started in. Omit for jobs started with proxmox_node_exec."},
				"tailLines": map[string]any{"type": "integer", "minimum": 1, "description": "How many trailing log lines to return. Defaults to 200."},
				"maxLength": map[string]any{"type": "number", "description": "Optional maximum length in characters for the response."},
			}, "jobId"),
			Annotations: &ToolAnnotations{Title: "Proxmox Job Status", ReadOnlyHint: boolPtr(true)},
		},
		func(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
			jobID, _ := stringArg(args, "jobId")
			if !ssh.JobIDPattern.MatchString(jobID) {
				return ErrorResult(map[string]any{
					"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": "jobId must be a 12-character job ID returned by a background exec.", "retryable": false},
				}, 0)
			}

			vmid, hasVMID, validInt := intArg(args, "vmid")
			if hasVMID && !validInt {
				return ErrorResult(map[string]any{
					"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": "vmid must be a positive integer.", "retryable": false},
				}, 0)
			}
			if hasVMID {
				if rejection := ssh.AssertVMIDAllowed(sshCfg, vmid); rejection != "" {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": rejection, "retryable": false},
					}, 0)
				}
			}

			tailLines, hasTail, _ := intArg(args, "tailLines")
			if !hasTail || tailLines <= 0 {
				tailLines = 200
			}
			maxLength, _ := numberArg(args, "maxLength")

			script := ssh.JobStatusScript(sshCfg, jobID, tailLines)
			target := "node"
			var wrapped string
			if !hasVMID {
				wrapped = ssh.NodeCommand(sshCfg, script)
			} else {
				target = fmt.Sprintf("lxc:%d", vmid)
				var err error
				wrapped, err = ssh.LXCCommand(sshCfg, vmid, script, "")
				if err != nil {
					return ErrorResult(map[string]any{
						"error": map[string]any{"type": "invalid_request", "service": "proxmox_ssh", "message": err.Error(), "retryable": false},
					}, 0)
				}
			}

			res := s.sshRunner(ctx, sshCfg, wrapped, ssh.ExecOptions{
				MaxOutputChars: maxLength,
				Target:         target,
				RequestID:      reqCtx.RequestID,
				Actor:          reqCtx.Actor,
			})
			if res.IsFailure() {
				return ErrorResult(res.Payload(), maxLength)
			}

			status := ssh.ParseJobStatus(jobID, res.Success.Stdout)
			paths := ssh.GetJobPaths(sshCfg, jobID)
			payload := map[string]any{
				"host":       sshCfg.Host,
				"target":     target,
				"jobId":      status.JobID,
				"state":      status.State,
				"log":        status.Log,
				"dir":        paths.Dir,
				"logPath":    paths.LogPath,
				"statusPath": paths.StatusPath,
				"pidPath":    paths.PIDPath,
			}
			if status.ExitCode != nil {
				payload["exitCode"] = *status.ExitCode
			}
			if status.PID != nil {
				payload["pid"] = *status.PID
			}
			if status.LogBytes != nil {
				payload["logBytes"] = *status.LogBytes
			}
			return TextResult(payload, maxLength)
		},
	)
}
