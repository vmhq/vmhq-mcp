package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// SessionRevokeFilter specifies which OAuth sessions vmhq_sessions should revoke.
type SessionRevokeFilter struct {
	Actor    string
	ClientID string
	All      bool
}

// SessionStore abstracts OAuth session listing and revocation so internal/mcp
// never imports internal/oauth directly.
type SessionStore interface {
	List() []any
	Revoke(filter SessionRevokeFilter) int
}

// RequestContext threads request ID and authenticated actor into every tool execution.
type RequestContext struct {
	RequestID string
	Actor     string
}

// ContentItem is one entry in an MCP CallToolResult content array.
type ContentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ToolResult is the MCP CallToolResult payload.
type ToolResult struct {
	Content []ContentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func formatResponseText(payload any, maxLength int) string {
	threshold := 8000
	if maxLength > 0 {
		threshold = maxLength
	}

	prettyBytes, err := marshalNoEscape(payload, "  ")
	if err == nil && utf8.RuneCount(prettyBytes) <= threshold {
		return string(prettyBytes)
	}

	compactBytes, err := marshalNoEscape(payload, "")
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	compact := string(compactBytes)
	if maxLength > 0 {
		runes := []rune(compact)
		if len(runes) > maxLength {
			return fmt.Sprintf("%s\n... [truncated: %d more characters]", string(runes[:maxLength]), len(runes)-maxLength)
		}
	}
	return compact
}

// marshalNoEscape encodes payload like JSON.stringify: without escaping <, >
// and & (json.Marshal turns them into \u003c etc., inflating HTML-heavy
// upstream content) and without the trailing newline json.Encoder appends.
func marshalNoEscape(payload any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent != "" {
		enc.SetIndent("", indent)
	}
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// TextResult formats payload as a normal MCP text ToolResult.
func TextResult(payload any, maxLength int) ToolResult {
	return ToolResult{
		Content: []ContentItem{{Type: "text", Text: formatResponseText(payload, maxLength)}},
	}
}

// ErrorResult formats payload as an MCP isError ToolResult.
func ErrorResult(payload any, maxLength int) ToolResult {
	return ToolResult{
		Content: []ContentItem{{Type: "text", Text: formatResponseText(payload, maxLength)}},
		IsError: true,
	}
}

// ReadTierRefusal returns the standardized error when a mutating tool/operation
// is attempted on the read tier.
func ReadTierRefusal(what string) ToolResult {
	return ErrorResult(map[string]any{
		"error": map[string]any{
			"type":      "not_available_on_read_tier",
			"service":   "vmhq",
			"message":   fmt.Sprintf("%s is not available on the read tier. Use the admin endpoint (/mcp) for anything that writes.", what),
			"retryable": false,
		},
	}, 0)
}
