package mcp

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/services"
)

func compactCatalog(serviceID services.ServiceID, tier endpoints.ToolTier, group, search string) map[string]any {
	cat, _ := services.CatalogFor(serviceID)
	normGroup := strings.ToLower(group)
	normSearch := strings.ToLower(search)
	filtered := make([]services.APIEndpoint, 0, len(cat.Endpoints))
	groupSet := make(map[string]struct{})
	for _, ep := range cat.Endpoints {
		if tier == endpoints.TierRead && !IsReadOnlyEndpoint(ep) {
			continue
		}
		groupSet[ep.Group] = struct{}{}
		if normGroup != "" && strings.ToLower(ep.Group) != normGroup {
			continue
		}
		if !matchesOperation(ep, normSearch) {
			continue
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
			return s.callOperation(ctx, reqCtx, svc, args)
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
			return s.callRequest(ctx, reqCtx, svc, args)
		},
	)
}

// The same URL policy applies to tools and health checks, including redirects.
func (s *Server) callOptions(svc services.ServiceDefinition, reqCtx RequestContext, operationID string) services.CallOptions {
	effectiveTimeout := svc.TimeoutMs
	if effectiveTimeout <= 0 {
		effectiveTimeout = s.upstreamTimeoutMs
	}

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

func requestInput(args map[string]any, method services.ServiceMethod, path string) services.RequestInput {
	maxLength, _ := numberArg(args, "maxLength")
	return services.RequestInput{
		Method:    method,
		Path:      path,
		Query:     mapArg(args, "query"),
		Body:      args["body"],
		Headers:   stringMapArg(args, "headers"),
		Fields:    stringSliceArg(args, "fields"),
		MaxLength: maxLength,
	}
}

func matchesOperation(ep services.APIEndpoint, query string) bool {
	if query == "" {
		return true
	}
	text := fmt.Sprintf("%s %s %s %s", ep.OperationID, ep.Method, ep.Path, ep.Summary)
	return strings.Contains(strings.ToLower(text), query)
}

func (s *Server) callOperation(ctx context.Context, reqCtx RequestContext, svc services.ServiceDefinition, args map[string]any) ToolResult {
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
		return invalidRequest(svc.ID, err.Error())
	}

	path, err := services.InterpolatePath(ep.Path, mapArg(args, "pathParams"))
	if err != nil {
		return invalidRequest(svc.ID, err.Error())
	}

	input := requestInput(args, ep.Method, path)
	res := services.CallService(ctx, svc, input, s.callOptions(svc, reqCtx, ep.OperationID))

	return TextResult(map[string]any{"operation": ep, "result": res}, input.MaxLength)
}

func (s *Server) callRequest(ctx context.Context, reqCtx RequestContext, svc services.ServiceDefinition, args map[string]any) ToolResult {
	methodStr, ok := stringArg(args, "method")
	if !ok || methodStr == "" {
		methodStr = string(services.MethodGET)
	}
	method := services.ServiceMethod(methodStr)
	if !services.IsValidMethod(method) {
		return invalidRequest(svc.ID, fmt.Sprintf("Invalid HTTP method: %s", methodStr))
	}
	path, _ := stringArg(args, "path")
	if path == "" {
		return invalidRequest(svc.ID, "path is required.")
	}
	if err := validateRequestArgs(args, false); err != nil {
		return invalidRequest(svc.ID, err.Error())
	}
	if s.tier == endpoints.TierRead && method != services.MethodGET {
		return ReadTierRefusal(fmt.Sprintf("%s %s", method, path))
	}

	input := requestInput(args, method, path)
	res := services.CallService(ctx, svc, input, s.callOptions(svc, reqCtx, ""))

	return TextResult(res, input.MaxLength)
}
