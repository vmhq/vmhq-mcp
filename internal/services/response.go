package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/fieldfilter"
	"github.com/vmhq/vmhq-mcp/internal/httpguards"
	"github.com/vmhq/vmhq-mcp/internal/logger"
)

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

func (c *upstreamCall) response(targetURL *url.URL, resp *http.Response, responseBody any) CallResult {
	input := c.input
	if len(input.Fields) > 0 {
		responseBody = fieldfilter.Filter(responseBody, fieldfilter.Parse(input.Fields))
	}

	ok := resp.StatusCode >= 200 && resp.StatusCode < 300
	lvl := logger.LevelInfo
	if !ok {
		lvl = logger.LevelError
	}

	fields := c.logFields(targetURL)
	fields["status"] = resp.StatusCode
	fields["durationMs"] = time.Since(c.startedAt).Milliseconds()
	logger.Log(lvl, "upstream_request_finished", fields)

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
		Service: c.service.ID,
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
		result.Error = c.failure(ErrUpstreamError, fmt.Sprintf("Upstream responded with HTTP %d.", resp.StatusCode), resp.StatusCode >= 500)
	}
	return result
}
