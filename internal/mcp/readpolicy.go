// Package mcp implements the stateless MCP Streamable HTTP server, tool
// registry, and read-tier endpoint/URL allowlist enforcement.
package mcp

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/vmhq/vmhq-mcp/internal/services"
)

// IsReadOnlyEndpoint reports whether an API catalog endpoint is permitted on the read tier.
func IsReadOnlyEndpoint(ep services.APIEndpoint) bool {
	return ep.Method == services.MethodGET && !ep.Destructive
}

type compiledReadPolicy struct {
	origin   string
	patterns []*regexp.Regexp
}

const maxCachedPolicies = 128

var (
	policyMu    sync.RWMutex
	policyCache = make(map[string]*compiledReadPolicy)
	placeholder = regexp.MustCompile(`\{[^}]+\}`)
)

func compileReadPolicy(service services.ServiceDefinition) *compiledReadPolicy {
	key := string(service.ID) + "\x00" + service.BaseURL
	policyMu.RLock()
	if cached, ok := policyCache[key]; ok {
		policyMu.RUnlock()
		return cached
	}
	policyMu.RUnlock()

	baseURL, err := url.Parse(service.BaseURL)
	origin := ""
	if err == nil {
		origin = services.URLOrigin(baseURL)
	}

	var patterns []*regexp.Regexp
	if cat, ok := services.CatalogFor(service.ID); ok {
		for _, ep := range cat.Endpoints {
			if !IsReadOnlyEndpoint(ep) {
				continue
			}
			u, err := services.BuildURL(service, services.RequestInput{Method: services.MethodGET, Path: ep.Path})
			if err != nil {
				continue
			}
			decoded := u.Path
			parts := placeholder.Split(decoded, -1)
			escaped := make([]string, len(parts))
			for i, p := range parts {
				escaped[i] = regexp.QuoteMeta(p)
			}
			re, err := regexp.Compile("^" + strings.Join(escaped, "[^/]+") + "$")
			if err == nil {
				patterns = append(patterns, re)
			}
		}
	}

	compiled := &compiledReadPolicy{origin: origin, patterns: patterns}
	policyMu.Lock()
	if len(policyCache) >= maxCachedPolicies {
		policyCache = make(map[string]*compiledReadPolicy)
	}
	policyCache[key] = compiled
	policyMu.Unlock()
	return compiled
}

// IsReadOnlyURL checks whether u matches a catalogued non-destructive GET route
// for service, rejecting ambiguous separators, nested percent-escapes, and
// mutating query parameters (Miniflux update_content != false).
func IsReadOnlyURL(service services.ServiceDefinition, u *url.URL) bool {
	if u == nil {
		return false
	}
	policy := compileReadPolicy(service)
	if services.URLOrigin(u) != policy.origin {
		return false
	}

	// Reject encoded slashes/backslashes in raw path if present.
	rawLower := strings.ToLower(u.RawPath)
	if strings.Contains(rawLower, "%2f") || strings.Contains(rawLower, "%5c") {
		return false
	}

	path, err := url.PathUnescape(u.EscapedPath())
	if err != nil {
		return false
	}
	if strings.Contains(path, "%") || strings.Contains(path, `\`) || strings.Contains(path, "//") {
		return false
	}

	matched := false
	for _, pat := range policy.patterns {
		if pat.MatchString(path) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}

	if service.ID == services.ServiceMiniflux && strings.HasSuffix(path, "/fetch-content") {
		for _, v := range u.Query()["update_content"] {
			if v != "false" {
				return false
			}
		}
	}
	return true
}
