package mcp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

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
		s.status,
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
		s.findOperation,
	)
}

const pingTimeoutMs = 3_000

func (s *Server) pingServices(ctx context.Context, reqCtx RequestContext) map[string]any {
	results := make(map[string]any, len(s.services)+1)
	var mu sync.Mutex
	var wg sync.WaitGroup
	record := func(name string, entry map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		results[name] = entry
	}
	for _, svc := range s.services {
		wg.Go(func() { record(string(svc.ID), s.pingService(ctx, reqCtx, svc)) })
	}
	if s.proxmoxSSH != nil {
		wg.Go(func() { record("proxmox_ssh", s.pingSSH(ctx, reqCtx)) })
	}
	wg.Wait()
	return results
}

func (s *Server) pingService(ctx context.Context, reqCtx RequestContext, svc services.ServiceDefinition) map[string]any {
	if svc.PingPath == "" {
		return map[string]any{"status": "skipped", "reason": "no_ping_path"}
	}
	start := time.Now()
	opts := s.callOptions(svc, reqCtx, "ping")
	opts.TimeoutMs = pingTimeoutMs
	res := services.CallService(ctx, svc, services.RequestInput{
		Method: services.MethodGET, Path: svc.PingPath,
	}, opts)

	entry := map[string]any{"status": "error", "durationMs": time.Since(start).Milliseconds()}
	if res.IsResponse() {
		entry["httpStatus"] = res.Response.Status
		if res.Response.OK {
			entry["status"] = "ok"
		}
	} else if res.Error != nil && res.Error.Type == services.ErrUpstreamTimeout {
		entry["status"] = "timeout"
	}
	return entry
}

func (s *Server) pingSSH(ctx context.Context, reqCtx RequestContext) map[string]any {
	start := time.Now()
	res := s.sshRunner(ctx, *s.proxmoxSSH, "true", ssh.ExecOptions{
		TimeoutMs: pingTimeoutMs,
		Target:    "node",
		RequestID: reqCtx.RequestID,
		Actor:     reqCtx.Actor,
	})

	entry := map[string]any{"status": "error", "durationMs": time.Since(start).Milliseconds()}
	if res.IsFailure() {
		entry["reason"] = res.Failure.Error.Type
		if res.Failure.Error.Type == ssh.ErrTimeout {
			entry["status"] = "timeout"
		}
	} else if res.Success.OK {
		entry["status"] = "ok"
	}
	return entry
}

func (s *Server) status(ctx context.Context, reqCtx RequestContext, args map[string]any) ToolResult {
	ping, _ := boolArg(args, "ping")
	enabled := make([]services.ServiceID, len(s.services))
	for i, svc := range s.services {
		enabled[i] = svc.ID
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
	if ping {
		payload["ping"] = s.pingServices(ctx, reqCtx)
	}
	return TextResult(payload, 0)
}

func (s *Server) findOperation(_ context.Context, _ RequestContext, args map[string]any) ToolResult {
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
			if !matchesOperation(ep, normalizedQuery) {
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
}
