package mcp

import (
	"github.com/vmhq/vmhq-mcp/internal/services"
)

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
