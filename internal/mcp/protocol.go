package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// Protocol revisions. Modern revisions (2026-07-28 and later) are stateless and
// carry the protocol version in every request's _meta; legacy revisions
// negotiate it once with an initialize handshake. This server is dual-era.
const (
	latestProtocolVersion       = "2026-07-28"
	latestLegacyProtocolVersion = "2025-11-25"

	metaProtocolVersion = "io.modelcontextprotocol/protocolVersion"
	metaServerInfo      = "io.modelcontextprotocol/serverInfo"

	headerProtocolVersion = "MCP-Protocol-Version"
	headerMethod          = "Mcp-Method"
	headerName            = "Mcp-Name"

	// Error codes reserved by the MCP specification (-32020 to -32099).
	codeHeaderMismatch             = -32020
	codeUnsupportedProtocolVersion = -32022

	// Cache hints for CacheableResult (server/discover, tools/list). The tool
	// list only changes when the server restarts, but deployments should be
	// picked up reasonably fast. Results sit behind authentication, so they
	// must not be shared across authorization contexts.
	listCacheTTLMs  = 10 * 60 * 1000
	listCacheScope  = "private"
	base64HeaderPre = "=?base64?"
	base64HeaderSuf = "?="
)

var modernProtocolVersions = []string{latestProtocolVersion}

var legacyProtocolVersions = []string{
	latestLegacyProtocolVersion,
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// supportedProtocolVersions lists every revision this server speaks, newest first.
var supportedProtocolVersions = slices.Concat(modernProtocolVersions, legacyProtocolVersions)

func isModernVersion(v string) bool { return slices.Contains(modernProtocolVersions, v) }
func isLegacyVersion(v string) bool { return slices.Contains(legacyProtocolVersions, v) }

// namedMethodParam maps the methods whose name is mirrored into the Mcp-Name
// header to the params field that carries it.
var namedMethodParam = map[string]string{
	"tools/call":     "name",
	"prompts/get":    "name",
	"resources/read": "uri",
}

// messageInfo holds the protocol-relevant fields of one JSON-RPC message.
type messageInfo struct {
	// metaVersion is the value of _meta["io.modelcontextprotocol/protocolVersion"].
	metaVersion    string
	hasMetaVersion bool
	// nameValue is params.name or params.uri, depending on the method.
	nameValue string
	hasName   bool
}

// modern reports whether the message must be served under modern semantics.
// A request that names a legacy revision in _meta is served as legacy.
func (m messageInfo) modern() bool {
	return m.hasMetaVersion && !isLegacyVersion(m.metaVersion)
}

func inspectMessage(msg jsonRPCRequest) messageInfo {
	var info messageInfo
	if len(msg.Params) == 0 {
		return info
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return info
	}
	if rawMeta, ok := params["_meta"]; ok {
		var meta map[string]json.RawMessage
		if err := json.Unmarshal(rawMeta, &meta); err == nil {
			if rawVersion, ok := meta[metaProtocolVersion]; ok {
				info.hasMetaVersion = true
				// A non-string version is reported as unsupported (empty string).
				_ = json.Unmarshal(rawVersion, &info.metaVersion)
			}
		}
	}
	if field, ok := namedMethodParam[msg.Method]; ok {
		if rawName, ok := params[field]; ok {
			var name string
			if err := json.Unmarshal(rawName, &name); err == nil {
				info.nameValue = name
				info.hasName = true
			}
		}
	}
	return info
}

// decodeHeaderValue decodes an Mcp-Name style header value, including the
// "=?base64?...?=" sentinel form. It reports false for malformed values.
func decodeHeaderValue(v string) (string, bool) {
	if strings.HasPrefix(v, base64HeaderPre) && strings.HasSuffix(v, base64HeaderSuf) && len(v) >= len(base64HeaderPre)+len(base64HeaderSuf) {
		raw := v[len(base64HeaderPre) : len(v)-len(base64HeaderSuf)]
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || !utf8.Valid(b) {
			return "", false
		}
		return string(b), true
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < 0x20 && c != '\t') || c > 0x7e {
			return "", false
		}
	}
	return v, true
}

// validateModernHeaders enforces the Streamable HTTP request metadata headers
// for a modern request. It returns an empty string when they are valid, or the
// HeaderMismatch error message otherwise.
func validateModernHeaders(headerVersion, headerMethodValue string, headerNameValues []string, msg jsonRPCRequest, info messageInfo) string {
	if headerVersion == "" {
		return "Header mismatch: missing " + headerProtocolVersion + " header"
	}
	if headerVersion != info.metaVersion {
		return "Header mismatch: " + headerProtocolVersion + " header value '" + headerVersion + "' does not match body value '" + info.metaVersion + "'"
	}
	if isNotification(msg) {
		// This revision defines no header requirements for notification POSTs.
		return ""
	}
	if headerMethodValue == "" {
		return "Header mismatch: missing " + headerMethod + " header"
	}
	if headerMethodValue != msg.Method {
		return "Header mismatch: " + headerMethod + " header value '" + headerMethodValue + "' does not match body value '" + msg.Method + "'"
	}
	if _, named := namedMethodParam[msg.Method]; !named {
		return ""
	}
	if len(headerNameValues) == 0 {
		return "Header mismatch: missing " + headerName + " header"
	}
	if len(headerNameValues) > 1 {
		return "Header mismatch: multiple " + headerName + " headers"
	}
	decoded, ok := decodeHeaderValue(headerNameValues[0])
	if !ok {
		return "Header mismatch: " + headerName + " header value is malformed"
	}
	if !info.hasName || decoded != info.nameValue {
		return "Header mismatch: " + headerName + " header value does not match the request body"
	}
	return ""
}

// isNotification reports whether a message carries no id and so expects no
// JSON-RPC response.
func isNotification(msg jsonRPCRequest) bool {
	if len(msg.ID) == 0 {
		return true
	}
	return bytes.Equal(bytes.TrimSpace(msg.ID), []byte("null")) && strings.HasPrefix(msg.Method, "notifications/")
}

func unsupportedVersionError(requested string) *jsonRPCError {
	return &jsonRPCError{
		Code:    codeUnsupportedProtocolVersion,
		Message: "Unsupported protocol version: " + requested + " (supported versions: " + strings.Join(supportedProtocolVersions, ", ") + ")",
		Data: map[string]any{
			"supported": supportedProtocolVersions,
			"requested": requested,
		},
	}
}
