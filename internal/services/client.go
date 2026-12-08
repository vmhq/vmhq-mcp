package services

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/fieldfilter"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/logger"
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

const (
	defaultUpstreamTimeoutMs = 30_000
	maxUpstreamBodyBytes     = 10 * 1024 * 1024 // 10 MiB
	maxRedirects             = 3
)

// NormalizedErrorType classifies failures returned from CallService.
type NormalizedErrorType string

const (
	ErrMissingUpstreamCredentials NormalizedErrorType = "missing_upstream_credentials"
	ErrInvalidRequest             NormalizedErrorType = "invalid_request"
	ErrUpstreamTimeout            NormalizedErrorType = "upstream_timeout"
	ErrUpstreamNetworkError       NormalizedErrorType = "upstream_network_error"
	ErrUpstreamRedirectBlocked    NormalizedErrorType = "upstream_redirect_blocked"
	ErrUpstreamTooManyRedirects   NormalizedErrorType = "upstream_too_many_redirects"
	ErrUpstreamError              NormalizedErrorType = "upstream_error"
)

// NormalizedError is the structured error shape returned to MCP callers.
type NormalizedError struct {
	Type      NormalizedErrorType `json:"type"`
	Service   ServiceID           `json:"service"`
	Message   string              `json:"message"`
	Retryable bool                `json:"retryable"`
}

// CallFailure represents a service call that failed before receiving a valid HTTP response.
type CallFailure struct {
	Error NormalizedError `json:"error"`
}

// CallRequestInfo summarizes the outgoing HTTP request.
type CallRequestInfo struct {
	Method ServiceMethod `json:"method"`
	URL    string        `json:"url"`
}

// CallResponseInfo summarizes the upstream HTTP response.
type CallResponseInfo struct {
	OK         bool              `json:"ok"`
	Status     int               `json:"status"`
	StatusText string            `json:"statusText"`
	Headers    map[string]string `json:"headers"`
	Body       any               `json:"body"`
}

// CallResult is either a response (Response != nil) or a failure (Response == nil, Error != nil).
type CallResult struct {
	Service  ServiceID         `json:"service,omitempty"`
	Request  *CallRequestInfo  `json:"request,omitempty"`
	Response *CallResponseInfo `json:"response,omitempty"`
	Error    *NormalizedError  `json:"error,omitempty"`
}

// IsResponse reports whether CallResult received an upstream HTTP response.
func (r CallResult) IsResponse() bool {
	return r.Response != nil
}

func makeFailure(errType NormalizedErrorType, service ServiceDefinition, msg string, retryable bool) CallResult {
	return CallResult{
		Error: &NormalizedError{
			Type:      errType,
			Service:   service.ID,
			Message:   msg,
			Retryable: retryable,
		},
	}
}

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

func usefulResponseHeaders(h http.Header) map[string]string {
	picked := make(map[string]string)
	for _, name := range responseHeaderAllowlist {
		if v := h.Get(name); v != "" {
			picked[name] = v
		}
	}
	return picked
}

func parseUpstreamBody(resp *http.Response) (any, error) {
	data, err := httpguards.ReadStreamCapped(resp.Body, maxUpstreamBodyBytes, func() error {
		return fmt.Errorf("Upstream response exceeded the %d-byte limit.", maxUpstreamBodyBytes)
	})
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") || strings.Contains(ct, "+json") {
		var parsed any
		if err := json.Unmarshal(data, &parsed); err == nil {
			return parsed, nil
		}
	}
	return string(data), nil
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func redirectTarget(resp *http.Response, current *url.URL) *url.URL {
	if !isRedirectStatus(resp.StatusCode) {
		return nil
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return nil
	}
	return current.ResolveReference(ref)
}

// CallOptions configures a single CallService invocation.
type CallOptions struct {
	AllowURL    func(*url.URL) bool
	ReadOnly    bool
	TimeoutMs   int
	OperationID string
	RequestID   string
	Actor       string
	// Transport optionally overrides the HTTP transport (used in tests).
	Transport http.RoundTripper
}

var (
	sharedTransport = &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	sharedInsecureTransport = &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          50,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // Scoped strictly to services with private-network *_INSECURE_TLS=true.
	}
)

// CallService executes a hardened upstream HTTP call with auth injection,
// header filtering, manual same-origin redirect following, response body caps,
// and field projection.
func CallService(ctx context.Context, service ServiceDefinition, input RequestInput, opts CallOptions) CallResult {
	startedAt := time.Now()
	auth := service.Auth
	if opts.ReadOnly && service.ReadAuth != nil {
		auth = *service.ReadAuth
	}

	targetURL, err := BuildURL(service, input)
	if err != nil {
		return makeFailure(ErrInvalidRequest, service, err.Error(), false)
	}
	if opts.AllowURL != nil && !opts.AllowURL(targetURL) {
		return makeFailure(ErrInvalidRequest, service, "not_available_on_read_tier: URL or parameters are not read-only.", false)
	}

	if tokenEnv := requiredTokenEnv(auth); tokenEnv != "" && serviceToken(auth) == "" {
		return makeFailure(ErrMissingUpstreamCredentials, service, fmt.Sprintf("Missing required credential environment variable: %s", tokenEnv), false)
	}

	headers, err := buildRequestHeaders(input, auth, opts.ReadOnly)
	if err != nil {
		return makeFailure(ErrInvalidRequest, service, err.Error(), false)
	}

	var bodyBytes []byte
	if input.Body != nil && input.Method != MethodGET {
		if s, ok := input.Body.(string); ok {
			bodyBytes = []byte(s)
		} else {
			bodyBytes, err = json.Marshal(input.Body)
			if err != nil {
				return makeFailure(ErrInvalidRequest, service, fmt.Sprintf("Invalid JSON body: %v", err), false)
			}
		}
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "application/json")
		}
	}

	timeoutMs := opts.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = defaultUpstreamTimeoutMs
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	logger.Log(logger.LevelInfo, "upstream_request_started", map[string]any{
		"service":     string(service.ID),
		"operationId": opts.OperationID,
		"requestId":   opts.RequestID,
		"actor":       opts.Actor,
		"method":      string(input.Method),
		"path":        targetURL.Path,
	})

	transport := opts.Transport
	if transport == nil {
		if service.InsecureTLS {
			transport = sharedInsecureTransport
		} else {
			transport = sharedTransport
		}
	}

	client := &http.Client{
		Transport: transport,
		// Always manual: redirects are validated and followed explicitly below.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	baseURLParsed, _ := url.Parse(service.BaseURL)
	baseOrigin := URLOrigin(baseURLParsed)

	doFetch := func(u *url.URL, body []byte) (*http.Response, error) {
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(reqCtx, string(input.Method), u.String(), bodyReader)
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header = headers.Clone()
		return client.Do(req)
	}

	requestURL := targetURL
	resp, err := doFetch(requestURL, bodyBytes)
	if err != nil {
		return handleUpstreamErr(startedAt, reqCtx, timeoutMs, service, input, targetURL, opts, err)
	}

	if input.Method == MethodGET {
		hops := 0
		for next := redirectTarget(resp, requestURL); next != nil; next = redirectTarget(resp, requestURL) {
			_ = resp.Body.Close()

			if opts.AllowURL != nil && !opts.AllowURL(next) {
				return makeFailure(ErrInvalidRequest, service, "not_available_on_read_tier: redirect is not read-only.", false)
			}
			if URLOrigin(next) != baseOrigin {
				logger.Log(logger.LevelError, "upstream_redirect_blocked", map[string]any{
					"service":     string(service.ID),
					"operationId": opts.OperationID,
					"requestId":   opts.RequestID,
					"actor":       opts.Actor,
					"from":        URLOrigin(requestURL),
					"to":          URLOrigin(next),
				})
				return makeFailure(
					ErrUpstreamRedirectBlocked,
					service,
					fmt.Sprintf("Upstream tried to redirect to %s, outside the configured service origin. Refusing to follow it, because the request carries this service's credentials.", next.Host),
					false,
				)
			}
			hops++
			if hops > maxRedirects {
				return makeFailure(
					ErrUpstreamTooManyRedirects,
					service,
					fmt.Sprintf("Upstream redirected more than %d times.", maxRedirects),
					false,
				)
			}
			requestURL = next
			resp, err = doFetch(requestURL, nil)
			if err != nil {
				return handleUpstreamErr(startedAt, reqCtx, timeoutMs, service, input, targetURL, opts, err)
			}
		}
	}
	defer resp.Body.Close()

	responseBody, err := parseUpstreamBody(resp)
	if err != nil {
		return handleUpstreamErr(startedAt, reqCtx, timeoutMs, service, input, targetURL, opts, err)
	}

	if len(input.Fields) > 0 {
		responseBody = fieldfilter.Filter(responseBody, fieldfilter.Parse(input.Fields))
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	durationMs := time.Since(startedAt).Milliseconds()
	lvl := logger.LevelInfo
	if !ok {
		lvl = logger.LevelError
	}
	logger.Log(lvl, "upstream_request_finished", map[string]any{
		"service":     string(service.ID),
		"operationId": opts.OperationID,
		"requestId":   opts.RequestID,
		"actor":       opts.Actor,
		"method":      string(input.Method),
		"path":        targetURL.Path,
		"status":      resp.StatusCode,
		"durationMs":  durationMs,
	})

	reqPath := targetURL.Path
	if targetURL.RawQuery != "" {
		reqPath += "?" + targetURL.RawQuery
	}

	// Prefer the upstream reason phrase (as fetch's response.statusText did);
	// resp.Status is "<code> <reason>".
	statusText := strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
	if resp.Status == "" {
		statusText = http.StatusText(resp.StatusCode)
	}
	result := CallResult{
		Service: service.ID,
		Request: &CallRequestInfo{
			Method: input.Method,
			URL:    reqPath,
		},
		Response: &CallResponseInfo{
			OK:         ok,
			Status:     resp.StatusCode,
			StatusText: statusText,
			Headers:    usefulResponseHeaders(resp.Header),
			Body:       responseBody,
		},
	}
	if !ok {
		result.Error = &NormalizedError{
			Type:      ErrUpstreamError,
			Service:   service.ID,
			Message:   fmt.Sprintf("Upstream responded with HTTP %d.", resp.StatusCode),
			Retryable: resp.StatusCode >= 500,
		}
	}
	return result
}

func handleUpstreamErr(
	startedAt time.Time,
	reqCtx context.Context,
	timeoutMs int,
	service ServiceDefinition,
	input RequestInput,
	targetURL *url.URL,
	opts CallOptions,
	err error,
) CallResult {
	durationMs := time.Since(startedAt).Milliseconds()
	timedOut := errors.Is(reqCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
	logger.Log(logger.LevelError, "upstream_request_failed", map[string]any{
		"service":     string(service.ID),
		"operationId": opts.OperationID,
		"requestId":   opts.RequestID,
		"actor":       opts.Actor,
		"method":      string(input.Method),
		"path":        targetURL.Path,
		"durationMs":  durationMs,
		"error":       err.Error(),
		"timeout":     timedOut,
	})
	if timedOut {
		return makeFailure(ErrUpstreamTimeout, service, fmt.Sprintf("Upstream request exceeded %dms.", timeoutMs), true)
	}
	return makeFailure(ErrUpstreamNetworkError, service, err.Error(), true)
}
