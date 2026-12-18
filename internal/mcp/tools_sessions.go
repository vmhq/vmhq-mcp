package mcp

import (
	"context"
)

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
				return invalidRequest("vmhq", "action must be 'list' or 'revoke'.")
			}
			actor, _ := stringArg(args, "actor")
			clientID, _ := stringArg(args, "clientId")
			all, _ := boolArg(args, "all")
			if actor == "" && clientID == "" && !all {
				return invalidRequest("vmhq", "Revoking needs a filter: pass actor, clientId, or all: true.")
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
