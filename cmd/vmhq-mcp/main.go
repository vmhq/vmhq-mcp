package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/assets"
	"github.com/vmhq/vmhq-mcp/internal/config"
	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
	"github.com/vmhq/vmhq-mcp/internal/server"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	oauthStore, err := oauth.NewStore(oauth.StoreOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "OAuth initialization error: %v\n", err)
		os.Exit(1)
	}
	defer oauthStore.Close()

	limiter := ratelimit.New()
	defer limiter.Close()

	handler := server.NewHandler(cfg, server.HandlerOptions{
		IconSVG:     assets.IconSVG,
		OAuthStore:  oauthStore,
		RateLimiter: limiter,
	})

	addr := fmt.Sprintf(":%d", cfg.Port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Log(logger.LevelInfo, "server_started", map[string]any{
			"url": fmt.Sprintf("http://0.0.0.0:%d%s", cfg.Port, endpoints.AdminMCPPath),
		})
		if cfg.PublicURL != "" {
			logger.Log(logger.LevelInfo, "server_public_url", map[string]any{
				"url":     cfg.PublicURL + endpoints.AdminMCPPath,
				"readUrl": cfg.PublicURL + endpoints.ReadMCPPath,
			})
		}
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		logger.Log(logger.LevelError, "server_failed", map[string]any{"error": err.Error()})
		os.Exit(1)
	case <-sigCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}
}
