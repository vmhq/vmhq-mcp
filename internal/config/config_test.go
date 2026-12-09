package config

import (
	"strings"
	"testing"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("MCP_LOG_LEVEL", "silent")
	for _, k := range []string{
		"MCP_ACCESS_TOKEN", "MCP_STATIC_TOKEN_TIER", "MCP_PUBLIC_URL", "MCP_PORT",
		"MCP_ICON_URL", "MCP_CORS_ORIGIN", "MCP_UPSTREAM_TIMEOUT_MS", "MCP_ALLOWED_HOSTS",
		"MCP_TRUST_PROXY", "MCP_TRUSTED_IP_HEADER", "MCP_ALLOWED_REDIRECT_HOSTS",
		"MCP_ALLOWED_SUBJECTS", "MCP_ADMIN_CLIENT_IDS",
		"POCKETID_ISSUER", "POCKETID_CLIENT_ID", "POCKETID_CLIENT_SECRET", "POCKETID_SCOPES",
		"PROXMOX_SSH_ENABLED", "PROXMOX_SSH_HOST", "PROXMOX_SSH_PORT", "PROXMOX_SSH_USER",
		"PROXMOX_SSH_HOST_FINGERPRINT", "PROXMOX_SSH_CONTAINER_SHELL", "PROXMOX_SSH_ALLOWED_VMIDS",
		"PROXMOX_SSH_SUDO", "PROXMOX_SSH_JOB_RETENTION_DAYS",
		"MINIFLUX_BASE_URL", "KARAKEEP_BASE_URL", "SEARXNG_BASE_URL",
		"PROXMOX_BASE_URL", "ADGUARD_BASE_URL", "TELLTALEDNS_BASE_URL",
		"NEXTDNS_BASE_URL", "NEXTDNS_API_KEY", "NEXTDNS_ENABLED",
	} {
		t.Setenv(k, "")
	}
}

func TestLoadConfigValidation(t *testing.T) {
	clearConfigEnv(t)

	// Missing MCP_ACCESS_TOKEN fails by default.
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MCP_ACCESS_TOKEN") {
		t.Fatalf("expected missing MCP_ACCESS_TOKEN error, got %v", err)
	}

	// Short token fails.
	t.Setenv("MCP_ACCESS_TOKEN", "short")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "32 characters") {
		t.Fatalf("expected min length error, got %v", err)
	}

	// Valid static token defaults to read tier.
	t.Setenv("MCP_ACCESS_TOKEN", strings.Repeat("a", 32))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.StaticTokenTier != endpoints.StaticTierRead || cfg.Port != 3010 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Static token tier off allows empty MCP_ACCESS_TOKEN.
	t.Setenv("MCP_ACCESS_TOKEN", "")
	t.Setenv("MCP_STATIC_TOKEN_TIER", "off")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("expected off tier to allow missing token, got %v", err)
	}
	if cfg.AccessToken != "" || cfg.StaticTokenTier != endpoints.StaticTierOff {
		t.Fatalf("unexpected off config: %+v", cfg)
	}
}

func TestPocketIDConfigValidation(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("MCP_STATIC_TOKEN_TIER", "off")
	t.Setenv("POCKETID_ISSUER", "https://id.example.com")
	t.Setenv("POCKETID_CLIENT_ID", "cid")
	t.Setenv("POCKETID_CLIENT_SECRET", "sec")

	// Requires MCP_PUBLIC_URL.
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MCP_PUBLIC_URL") {
		t.Fatalf("expected MCP_PUBLIC_URL error, got %v", err)
	}

	t.Setenv("MCP_PUBLIC_URL", "https://mcp.example.com/")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.PublicURL != "https://mcp.example.com" || cfg.PocketID == nil {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	// Public HTTP PocketID issuer is rejected.
	t.Setenv("POCKETID_ISSUER", "http://id.example.com")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("expected https requirement error, got %v", err)
	}

	// Private HTTP PocketID issuer is allowed.
	t.Setenv("POCKETID_ISSUER", "http://192.168.1.20:3000")
	if _, err := Load(); err != nil {
		t.Fatalf("expected private HTTP issuer to pass, got %v", err)
	}
}

func TestProxmoxSSHConfigValidation(t *testing.T) {
	clearConfigEnv(t)

	// Public host requires fingerprint.
	t.Setenv("PROXMOX_SSH_HOST", "pve.example.com")
	if _, err := LoadProxmoxSSHConfig(); err == nil || !strings.Contains(err.Error(), "PROXMOX_SSH_HOST_FINGERPRINT") {
		t.Fatalf("expected fingerprint error for public host, got %v", err)
	}

	// Private IP or single-label host allowed without fingerprint (TOFU).
	t.Setenv("PROXMOX_SSH_HOST", "192.168.3.10")
	cfg, err := LoadProxmoxSSHConfig()
	if err != nil || cfg == nil || cfg.ContainerShell != "/bin/sh" {
		t.Fatalf("expected private SSH config, got %+v err=%v", cfg, err)
	}

	t.Setenv("PROXMOX_SSH_HOST", "pve")
	if cfg, err = LoadProxmoxSSHConfig(); err != nil || cfg == nil {
		t.Fatalf("expected single-label SSH host to pass, got %+v err=%v", cfg, err)
	}

	// Invalid shell rejected at startup.
	t.Setenv("PROXMOX_SSH_CONTAINER_SHELL", "/bin/sh; rm -rf /")
	if _, err := LoadProxmoxSSHConfig(); err == nil {
		t.Fatal("expected invalid container shell error")
	}
	t.Setenv("PROXMOX_SSH_CONTAINER_SHELL", "/bin/bash")

	// Disabled flag hides SSH completely.
	t.Setenv("PROXMOX_SSH_ENABLED", "false")
	if cfg, err = LoadProxmoxSSHConfig(); err != nil || cfg != nil {
		t.Fatalf("expected disabled SSH to return nil, got %+v err=%v", cfg, err)
	}
}
