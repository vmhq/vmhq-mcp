package services

import (
	"fmt"
	"net/http"
	"net/textproto"
	"os"
	"strings"
)

var blockedRequestHeaders = map[string]struct{}{
	"authorization":          {},
	"proxy-authorization":    {},
	"cookie":                 {},
	"host":                   {},
	"x-api-key":              {},
	"x-auth-token":           {},
	"content-length":         {},
	"transfer-encoding":      {},
	"x-http-method-override": {},
	"x-http-method":          {},
	"x-method-override":      {},
	"forwarded":              {},
	"x-real-ip":              {},
}

var readTierHeaders = map[string]struct{}{
	"accept":            {},
	"accept-language":   {},
	"if-none-match":     {},
	"if-modified-since": {},
	"range":             {},
}

var responseHeaderAllowlist = []string{"content-type", "etag", "last-modified", "x-total-count"}

func requiredTokenEnv(auth ServiceAuth) string {
	if auth.Type == AuthBearer || auth.Type == AuthHeader {
		return auth.TokenEnv
	}
	return ""
}

func serviceToken(auth ServiceAuth) string {
	tokenEnv := requiredTokenEnv(auth)
	if tokenEnv == "" {
		return ""
	}
	return os.Getenv(tokenEnv)
}

func authHeaders(auth ServiceAuth) map[string]string {
	switch auth.Type {
	case AuthNone:
		return nil
	case AuthStatic:
		return map[string]string{auth.HeaderName: auth.Value}
	case AuthBearer:
		tok := serviceToken(auth)
		if tok == "" {
			return nil
		}
		return map[string]string{"Authorization": "Bearer " + tok}
	case AuthHeader:
		tok := serviceToken(auth)
		if tok == "" {
			return nil
		}
		return map[string]string{auth.HeaderName: tok}
	default:
		return nil
	}
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		// RFC 7230 token characters
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func isValidHeaderValue(val string) bool {
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}

func cleanHeaders(headers map[string]string, readOnly bool) (map[string]string, error) {
	cleaned := make(map[string]string)
	for name, val := range headers {
		lower := strings.ToLower(name)
		if readOnly {
			if _, ok := readTierHeaders[lower]; !ok {
				continue
			}
		} else {
			if _, blocked := blockedRequestHeaders[lower]; blocked || strings.HasPrefix(lower, "x-forwarded-") {
				continue
			}
		}
		if !isValidHeaderName(name) || !isValidHeaderValue(val) {
			return nil, fmt.Errorf("Invalid header: %s", name)
		}
		cleaned[name] = val
	}
	return cleaned, nil
}

func buildRequestHeaders(input RequestInput, auth ServiceAuth, readOnly bool) (http.Header, error) {
	h := make(http.Header)
	h.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.8")
	cleaned, err := cleanHeaders(input.Headers, readOnly)
	if err != nil {
		return nil, err
	}
	for name, val := range cleaned {
		h.Set(name, val)
	}
	// Server credentials are set last and override any caller header case-insensitively.
	for name, val := range authHeaders(auth) {
		h[textproto.CanonicalMIMEHeaderKey(name)] = []string{val}
	}
	return h, nil
}

func usefulResponseHeaders(h http.Header) map[string]string {
	picked := make(map[string]string)
	for _, name := range responseHeaderAllowlist {
		if v := h.Get(name); v != "" {
			picked[name] = v
		}
	}
	return picked
}
