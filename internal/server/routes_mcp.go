package server

import (
	"net/http"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/mcp"
)

func (h *handler) serveMCP(w http.ResponseWriter, req *http.Request, tier endpoints.ToolTier, reqCtx mcp.RequestContext, startedAt time.Time) {
	rec := &statusRecorder{ResponseWriter: w}
	if tier == endpoints.TierRead {
		h.read.ServeHTTP(rec, req, reqCtx)
	} else {
		h.admin.ServeHTTP(rec, req, reqCtx)
	}

	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	logger.Log(logger.LevelInfo, "mcp_request_finished", map[string]any{
		"method":     req.Method,
		"path":       req.URL.Path,
		"status":     status,
		"durationMs": time.Since(startedAt).Milliseconds(),
		"requestId":  reqCtx.RequestID,
		"actor":      reqCtx.Actor,
	})
}
