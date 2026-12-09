package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/env"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/services"
)

// Config holds the OAuth bridge's public URL, icon URL, and optional PocketID config.
type Config struct {
	PublicURL string
	IconURL   string
	PocketID  *PocketIDConfig
	// DisableCIMD turns off Client ID Metadata Document client_ids
	// (MCP_OAUTH_CIMD=false). Dynamic client registration keeps working.
	DisableCIMD bool
}

// CORSHeaders are emitted on OAuth discovery and token/registration responses.
var CORSHeaders = map[string]string{
	"Access-Control-Allow-Origin":  "*",
	"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
	"Access-Control-Allow-Headers": "Content-Type, Authorization",
}

// ApplyCORSHeaders writes OAuth CORS headers onto h.
func ApplyCORSHeaders(h http.Header) {
	for k, v := range CORSHeaders {
		h.Set(k, v)
	}
}

// SHA256Base64URL computes unpadded base64url(SHA-256(value)).
func SHA256Base64URL(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two strings in constant time via their SHA-256 hashes.
func ConstantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func randomBase64URL(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func allowedSubjects() []string {
	return env.ReadCSV("MCP_ALLOWED_SUBJECTS", true)
}

// IsAllowedSubject checks identity against MCP_ALLOWED_SUBJECTS.
// Emails match only when emailVerified is true.
func IsAllowedSubject(identity Identity, allowedOverride ...[]string) bool {
	var allowed []string
	if len(allowedOverride) > 0 {
		allowed = allowedOverride[0]
	} else {
		allowed = allowedSubjects()
	}
	if len(allowed) == 0 {
		return true
	}
	candidates := make([]string, 0, 2)
	if identity.Subject != "" {
		candidates = append(candidates, strings.ToLower(identity.Subject))
	}
	if identity.EmailVerified && identity.Email != "" {
		candidates = append(candidates, strings.ToLower(identity.Email))
	}
	for _, c := range candidates {
		if slices.Contains(allowed, c) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, payload any, extraHeaders map[string]string) {
	ApplyCORSHeaders(w.Header())
	for k, v := range extraHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOAuthError(w http.ResponseWriter, errCode string, status int) {
	if status == 0 {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]string{"error": errCode}, nil)
}

// RequestOrigin determines the scheme://host of req when PublicURL is not configured.
func RequestOrigin(req *http.Request) string {
	if req.URL != nil && req.URL.Scheme != "" && req.URL.Host != "" {
		return req.URL.Scheme + "://" + req.URL.Host
	}
	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	} else if proto := req.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = strings.TrimSpace(strings.Split(proto, ",")[0])
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	return scheme + "://" + host
}

// BaseURL returns the server's external base URL without trailing slash.
func BaseURL(cfg Config, req *http.Request) string {
	if cfg.PublicURL != "" {
		return strings.TrimRight(cfg.PublicURL, "/")
	}
	return strings.TrimRight(RequestOrigin(req), "/")
}

// OwnResources returns the admin and read RFC 8707 resource URIs for this server.
func OwnResources(cfg Config, req *http.Request) (admin, read string) {
	root := BaseURL(cfg, req)
	return root + endpoints.AdminMCPPath, root + endpoints.ReadMCPPath
}

// CallbackURI returns the OIDC callback URL registered with PocketID.
func CallbackURI(cfg Config, req *http.Request) string {
	return BaseURL(cfg, req) + "/oauth/callback"
}

// ResourceMatches compares two RFC 8707 resource URIs on normalized origin + path
// (ignoring trailing slashes and fragments).
func ResourceMatches(tokenResource, expected string) bool {
	a, err1 := url.Parse(tokenResource)
	b, err2 := url.Parse(expected)
	if err1 != nil || err2 != nil || a.Scheme == "" || a.Host == "" || b.Scheme == "" || b.Host == "" {
		return false
	}
	pathA := strings.TrimRight(a.Path, "/")
	pathB := strings.TrimRight(b.Path, "/")
	return services.URLOrigin(a) == services.URLOrigin(b) && pathA == pathB
}

// ParseFormOrJSON reads a capped JSON or application/x-www-form-urlencoded body into a string map.
func ParseFormOrJSON(req *http.Request) (map[string]string, error) {
	text, err := httpguards.ReadBodyTextCapped(req, httpguards.MaxRequestBodyBytes)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		if text != "" {
			var body map[string]any
			if json.Unmarshal([]byte(text), &body) == nil {
				for k, v := range body {
					if v == nil {
						out[k] = ""
					} else if s, ok := v.(string); ok {
						out[k] = s
					} else {
						out[k] = fmt.Sprint(v)
					}
				}
			}
		}
		return out, nil
	}
	for _, pair := range strings.Split(text, "&") {
		if pair == "" {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(pair, "=")
		key := lenientFormUnescape(rawKey)
		if _, seen := out[key]; !seen {
			out[key] = lenientFormUnescape(rawVal)
		}
	}
	return out, nil
}

// lenientFormUnescape decodes one x-www-form-urlencoded component like
// URLSearchParams: '+' becomes a space and malformed %-sequences are kept
// literally instead of failing the whole body (url.ParseQuery drops the pair
// and also rejects ';').
func lenientFormUnescape(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			b.WriteByte(unhexDigit(s[i+1])<<4 | unhexDigit(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func unhexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
