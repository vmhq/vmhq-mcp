package services

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/logger"
)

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

// upstreamCall keeps request metadata together across redirects and logging.
type upstreamCall struct {
	service   ServiceDefinition
	input     RequestInput
	opts      CallOptions
	startedAt time.Time
}

func (c *upstreamCall) failure(kind NormalizedErrorType, message string, retryable bool) *NormalizedError {
	return &NormalizedError{Type: kind, Service: c.service.ID, Message: message, Retryable: retryable}
}

// CallService executes a hardened upstream HTTP call with auth injection,
// header filtering, manual same-origin redirect following, response body caps,
// and field projection.
func CallService(ctx context.Context, service ServiceDefinition, input RequestInput, opts CallOptions) CallResult {
	if opts.TimeoutMs <= 0 {
		opts.TimeoutMs = defaultUpstreamTimeoutMs
	}
	call := upstreamCall{service: service, input: input, opts: opts, startedAt: time.Now()}
	req, failure := call.prepare(ctx)
	if failure != nil {
		return CallResult{Error: failure}
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(opts.TimeoutMs)*time.Millisecond)
	defer cancel()
	logger.Log(logger.LevelInfo, "upstream_request_started", call.logFields(req.URL))
	resp, failure := call.fetch(req.WithContext(reqCtx))
	if failure != nil {
		return CallResult{Error: failure}
	}
	defer resp.Body.Close()

	body, err := parseUpstreamBody(resp)
	if err != nil {
		return CallResult{Error: call.upstreamError(reqCtx, req.URL, err)}
	}
	return call.response(req.URL, resp, body)
}

func (c *upstreamCall) logFields(target *url.URL) map[string]any {
	return map[string]any{
		"service":     string(c.service.ID),
		"operationId": c.opts.OperationID,
		"requestId":   c.opts.RequestID,
		"actor":       c.opts.Actor,
		"method":      string(c.input.Method),
		"path":        target.Path,
	}
}

func (c *upstreamCall) upstreamError(ctx context.Context, target *url.URL, err error) *NormalizedError {
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
	fields := c.logFields(target)
	fields["durationMs"] = time.Since(c.startedAt).Milliseconds()
	fields["error"] = err.Error()
	fields["timeout"] = timedOut
	logger.Log(logger.LevelError, "upstream_request_failed", fields)
	if timedOut {
		return c.failure(ErrUpstreamTimeout, fmt.Sprintf("Upstream request exceeded %dms.", c.opts.TimeoutMs), true)
	}
	return c.failure(ErrUpstreamNetworkError, err.Error(), true)
}
