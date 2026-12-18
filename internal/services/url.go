package services

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var pathPlaceholderPattern = regexp.MustCompile(`\{([^}]+)\}`)

// InterpolatePath replaces {key} placeholders with URL path-escaped values.
func InterpolatePath(path string, pathParams map[string]any) (string, error) {
	var missingErr error
	replaced := pathPlaceholderPattern.ReplaceAllStringFunc(path, func(match string) string {
		if missingErr != nil {
			return match
		}
		key := match[1 : len(match)-1]
		val, exists := pathParams[key]
		if !exists || val == nil {
			missingErr = fmt.Errorf("Missing required path parameter: %s", key)
			return match
		}
		return url.PathEscape(stringifyParam(val))
	})
	if missingErr != nil {
		return "", missingErr
	}
	return replaced, nil
}

func stringifyParam(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		return fmt.Sprint(t)
	}
}

var absHTTPPrefix = regexp.MustCompile(`(?i)^https?://`)

// URLOrigin returns scheme://host normalized for same-origin comparisons.
func URLOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if (scheme == "http" && strings.HasSuffix(host, ":80")) ||
		(scheme == "https" && strings.HasSuffix(host, ":443")) {
		host = host[:strings.LastIndexByte(host, ':')]
	}
	return scheme + "://" + host
}

// BuildURL resolves input.Path and input.Query against service.BaseURL, refusing
// absolute URLs or paths that escape the service's origin.
func BuildURL(service ServiceDefinition, input RequestInput) (*url.URL, error) {
	if absHTTPPrefix.MatchString(input.Path) {
		return nil, errors.New("Use relative paths only. Absolute URLs are not allowed.")
	}

	baseURL, err := url.Parse(service.BaseURL)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return nil, fmt.Errorf("Invalid service base URL: %s", service.BaseURL)
	}

	baseCopy := *baseURL
	if !strings.HasSuffix(baseCopy.Path, "/") {
		baseCopy.Path += "/"
	}
	relPath := strings.TrimLeft(input.Path, "/")
	relURL, err := url.Parse(relPath)
	if err != nil {
		return nil, fmt.Errorf("Invalid request path: %w", err)
	}
	// AdGuard catalog paths are relative to /control. Accept existing base
	// URLs and explicit request paths that already include the prefix.
	if service.ID == ServiceAdGuard {
		if strings.HasSuffix(baseCopy.Path, "/control/") {
			baseCopy.Path = strings.TrimSuffix(baseCopy.Path, "control/")
		}
		if relURL.Path != "control" && !strings.HasPrefix(relURL.Path, "control/") {
			baseCopy.Path += "control/"
		}
	}
	resolved := baseCopy.ResolveReference(relURL)

	if URLOrigin(resolved) != URLOrigin(baseURL) {
		return nil, errors.New("Resolved URL escaped the configured service origin.")
	}

	if len(input.Query) > 0 {
		q := resolved.Query()
		for name, val := range input.Query {
			switch typed := val.(type) {
			case []any:
				for _, item := range typed {
					q.Add(name, stringifyParam(item))
				}
			case []string:
				for _, item := range typed {
					q.Add(name, item)
				}
			default:
				q.Set(name, stringifyParam(val))
			}
		}
		resolved.RawQuery = q.Encode()
	}

	return resolved, nil
}
