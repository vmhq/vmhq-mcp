package oauth

import (
	"net/url"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/env"
)

// ClaudeWebAuthCallback is Claude.ai's canonical MCP OAuth callback URL.
const ClaudeWebAuthCallback = "https://claude.ai/api/mcp/auth_callback"

var loopbackHosts = map[string]struct{}{
	"localhost": {},
	"127.0.0.1": {},
	"::1":       {},
	"[::1]":     {},
}

var blockedSchemes = map[string]struct{}{
	"javascript":           {},
	"data":                 {},
	"vbscript":             {},
	"file":                 {},
	"filesystem":           {},
	"about":                {},
	"blob":                 {},
	"view-source":          {},
	"chrome":               {},
	"chrome-extension":     {},
	"moz-extension":        {},
	"ms-browser-extension": {},
	"resource":             {},
	"jar":                  {},
	"ws":                   {},
	"wss":                  {},
}

var redirectURIAliases = map[string]string{
	"https://claude.ai/callback": ClaudeWebAuthCallback,
}

// CanonicalRedirectURI maps known legacy redirect URI aliases to their canonical form.
func CanonicalRedirectURI(uri string) string {
	if target, ok := redirectURIAliases[uri]; ok {
		return target
	}
	return uri
}

// ExpandRedirectURIs adds canonical equivalents and known aliases for registered URIs.
func ExpandRedirectURIs(uris []string) []string {
	seen := make(map[string]struct{}, len(uris))
	out := make([]string, 0, len(uris))
	add := func(u string) {
		if _, exists := seen[u]; !exists {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	for _, uri := range uris {
		add(uri)
		add(CanonicalRedirectURI(uri))
		for alias, target := range redirectURIAliases {
			if uri == target {
				add(alias)
			}
		}
	}
	return out
}

func isLoopbackHostname(hostname string) bool {
	_, ok := loopbackHosts[strings.ToLower(hostname)]
	return ok
}

// IsRegistrableRedirectURI validates a redirect URI per RFC 8252:
// accepts loopback http, private-use native schemes (minus blocked browser schemes), and HTTPS.
func IsRegistrableRedirectURI(raw string) bool {
	p, err := url.Parse(raw)
	if err != nil || p.Scheme == "" {
		return false
	}
	if p.User != nil || p.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(p.Scheme)
	hostname := strings.ToLower(p.Hostname())

	// RFC 8252 §8.3: loopback must use http (not https).
	if isLoopbackHostname(hostname) {
		return scheme == "http"
	}

	// RFC 8252 §7.1: private-use URI schemes (e.g. claude://, cursor://), minus dangerous schemes.
	if scheme != "https" && scheme != "http" {
		if _, blocked := blockedSchemes[scheme]; blocked {
			return false
		}
		// Must have some authority or path/opaque component.
		return p.Host != "" || p.Path != "" || p.Opaque != ""
	}

	// Standard HTTPS only (reject http on non-loopback, 0.0.0.0, and wildcards).
	return scheme == "https" && hostname != "" && hostname != "0.0.0.0" && !strings.Contains(hostname, "*")
}

// AllowedRedirectHosts returns the lowercased hostnames in MCP_ALLOWED_REDIRECT_HOSTS.
func AllowedRedirectHosts() []string {
	return env.ReadCSV("MCP_ALLOWED_REDIRECT_HOSTS", true)
}

func hostMatches(hostname, allowed string) bool {
	return hostname == allowed || strings.HasSuffix(hostname, "."+allowed)
}

// IsAllowedRedirectTarget checks uri against MCP_ALLOWED_REDIRECT_HOSTS.
// Loopback and private-use schemes always pass.
func IsAllowedRedirectTarget(raw string, allowedOverride ...[]string) bool {
	var allowed []string
	if len(allowedOverride) > 0 {
		allowed = allowedOverride[0]
	} else {
		allowed = AllowedRedirectHosts()
	}
	if len(allowed) == 0 {
		return true
	}

	p, err := url.Parse(raw)
	if err != nil || p.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(p.Scheme)
	hostname := strings.ToLower(p.Hostname())

	if isLoopbackHostname(hostname) {
		return true
	}
	if scheme != "https" && scheme != "http" {
		return true
	}

	for _, entry := range allowed {
		if hostMatches(hostname, strings.ToLower(entry)) {
			return true
		}
	}
	return false
}

// RedirectTargetLabel returns a human-readable destination for the consent page.
func RedirectTargetLabel(raw string) string {
	p, err := url.Parse(raw)
	if err != nil || p.Scheme == "" {
		return raw
	}
	scheme := strings.ToLower(p.Scheme)
	if scheme != "https" && scheme != "http" {
		rest := p.Hostname()
		if rest == "" {
			rest = p.Path
		}
		if rest == "" {
			rest = p.Opaque
		}
		return strings.TrimRight(scheme+"://"+rest, "/")
	}
	return p.Host
}

// RedirectURIMatches checks requested against registered, applying RFC 8252 §7.3
// port-agnostic matching for loopback addresses and exact matching otherwise.
func RedirectURIMatches(requested, registered string) bool {
	if requested == registered {
		return true
	}
	if CanonicalRedirectURI(requested) == CanonicalRedirectURI(registered) {
		return true
	}
	reqU, err1 := url.Parse(requested)
	regU, err2 := url.Parse(registered)
	if err1 != nil || err2 != nil {
		return false
	}
	if !isLoopbackHostname(reqU.Hostname()) {
		return false
	}
	return strings.EqualFold(reqU.Scheme, regU.Scheme) &&
		strings.EqualFold(reqU.Hostname(), regU.Hostname()) &&
		reqU.Path == regU.Path &&
		reqU.RawQuery == regU.RawQuery
}
