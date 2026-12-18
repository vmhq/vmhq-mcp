package services

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/logger"
)

func (c *upstreamCall) prepare(ctx context.Context) (*http.Request, *NormalizedError) {
	service, input, opts := c.service, c.input, c.opts
	auth := service.Auth
	if opts.ReadOnly && service.ReadAuth != nil {
		auth = *service.ReadAuth
	}

	targetURL, err := BuildURL(service, input)
	if err != nil {
		return nil, c.failure(ErrInvalidRequest, err.Error(), false)
	}
	if opts.AllowURL != nil && !opts.AllowURL(targetURL) {
		return nil, c.failure(ErrInvalidRequest, "not_available_on_read_tier: URL or parameters are not read-only.", false)
	}

	if tokenEnv := requiredTokenEnv(auth); tokenEnv != "" && serviceToken(auth) == "" {
		return nil, c.failure(ErrMissingUpstreamCredentials, fmt.Sprintf("Missing required credential environment variable: %s", tokenEnv), false)
	}

	headers, err := buildRequestHeaders(input, auth, opts.ReadOnly)
	if err != nil {
		return nil, c.failure(ErrInvalidRequest, err.Error(), false)
	}

	var body io.Reader
	if input.Body != nil && input.Method != MethodGET {
		if s, ok := input.Body.(string); ok {
			body = strings.NewReader(s)
		} else {
			data, err := json.Marshal(input.Body)
			if err != nil {
				return nil, c.failure(ErrInvalidRequest, fmt.Sprintf("Invalid JSON body: %v", err), false)
			}
			body = bytes.NewReader(data)
		}
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "application/json")
		}
	}

	req, err := http.NewRequestWithContext(ctx, string(input.Method), targetURL.String(), body)
	if err != nil {
		return nil, c.upstreamError(ctx, targetURL, err)
	}
	req.Header = headers
	return req, nil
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

func (c *upstreamCall) fetch(req *http.Request) (*http.Response, *NormalizedError) {
	service, opts := c.service, c.opts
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

	// BuildURL already verified this origin against the configured service.
	target := req.URL
	baseOrigin := URLOrigin(target)
	for hops := 0; ; hops++ {
		resp, err := client.Do(req)
		if err != nil {
			return nil, c.upstreamError(req.Context(), target, err)
		}
		if req.Method != http.MethodGet {
			return resp, nil
		}
		next := redirectTarget(resp, req.URL)
		if next == nil {
			return resp, nil
		}
		_ = resp.Body.Close()

		if opts.AllowURL != nil && !opts.AllowURL(next) {
			return nil, c.failure(ErrInvalidRequest, "not_available_on_read_tier: redirect is not read-only.", false)
		}
		if URLOrigin(next) != baseOrigin {
			logger.Log(logger.LevelError, "upstream_redirect_blocked", map[string]any{
				"service":     string(service.ID),
				"operationId": opts.OperationID,
				"requestId":   opts.RequestID,
				"actor":       opts.Actor,
				"from":        URLOrigin(req.URL),
				"to":          URLOrigin(next),
			})
			return nil, c.failure(ErrUpstreamRedirectBlocked,
				fmt.Sprintf("Upstream tried to redirect to %s, outside the configured service origin. Refusing to follow it, because the request carries this service's credentials.", next.Host),
				false,
			)
		}
		if hops >= maxRedirects {
			return nil, c.failure(ErrUpstreamTooManyRedirects,
				fmt.Sprintf("Upstream redirected more than %d times.", maxRedirects),
				false,
			)
		}

		nextReq, err := http.NewRequestWithContext(req.Context(), http.MethodGet, next.String(), nil)
		if err != nil {
			return nil, c.upstreamError(req.Context(), target, err)
		}
		nextReq.Header = req.Header.Clone()
		req = nextReq
	}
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
