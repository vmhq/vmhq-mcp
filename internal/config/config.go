// Package config loads and validates runtime configuration from environment variables.
package config

import (
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/endpoints"
	"github.com/vmhq/vmhq-mcp/internal/env"
	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/oauth"
	"github.com/vmhq/vmhq-mcp/internal/ratelimit"
	"github.com/vmhq/vmhq-mcp/internal/services"
	"github.com/vmhq/vmhq-mcp/internal/ssh"
)

const minAccessTokenLength = 32

// AppConfig holds the validated startup configuration for vmhq-mcp.
type AppConfig struct {
	Port              int
	PublicURL         string
	IconURL           string
	AccessToken       string
	StaticTokenTier   endpoints.StaticTokenTier
	CORSOrigin        string
	UpstreamTimeoutMs int
	Services          []services.ServiceDefinition
	PocketID          *oauth.PocketIDConfig
	ProxmoxSSH        *ssh.Config
	AllowedHosts      []string
	// OAuthCIMDDisabled rejects Client ID Metadata Document URLs as OAuth
	// client_ids (MCP_OAUTH_CIMD=false; accepted by default).
	OAuthCIMDDisabled bool
}

func requireEnv(name string) (string, error) {
	val := os.Getenv(name)
	if val == "" {
		return "", fmt.Errorf("Missing required environment variable: %s", name)
	}
	return val, nil
}

func requireAccessToken() (string, error) {
	token, err := requireEnv("MCP_ACCESS_TOKEN")
	if err != nil {
		return "", err
	}
	if len(token) < minAccessTokenLength {
		return "", fmt.Errorf("MCP_ACCESS_TOKEN must be at least %d characters. Generate one with: openssl rand -base64 48", minAccessTokenLength)
	}
	return token, nil
}

// ReadStaticTokenTier reads and validates MCP_STATIC_TOKEN_TIER (default "read").
func ReadStaticTokenTier() (endpoints.StaticTokenTier, error) {
	raw := strings.ToLower(strings.TrimSpace(env.DefaultReader("MCP_STATIC_TOKEN_TIER", "read")))
	if raw == "" {
		raw = "read"
	}
	tier := endpoints.StaticTokenTier(raw)
	if !slices.Contains(endpoints.StaticTokenTiers, tier) {
		valid := make([]string, len(endpoints.StaticTokenTiers))
		for i, t := range endpoints.StaticTokenTiers {
			valid[i] = string(t)
		}
		return "", fmt.Errorf("MCP_STATIC_TOKEN_TIER must be one of %s. Got: %s", strings.Join(valid, ", "), raw)
	}
	return tier, nil
}

func parseVMIDList(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		vmid, err := strconv.Atoi(trimmed)
		if err != nil || vmid <= 0 {
			return nil, fmt.Errorf("PROXMOX_SSH_ALLOWED_VMIDS contains an invalid container ID: %s", trimmed)
		}
		out = append(out, vmid)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// LoadProxmoxSSHConfig loads optional Proxmox SSH configuration.
func LoadProxmoxSSHConfig() (*ssh.Config, error) {
	enabled, err := services.IsEnvEnabled("PROXMOX_SSH_ENABLED", env.DefaultReader)
	if err != nil || !enabled {
		return nil, err
	}

	host := strings.TrimSpace(os.Getenv("PROXMOX_SSH_HOST"))
	if host == "" {
		return nil, nil
	}

	hostFingerprint := strings.TrimSpace(os.Getenv("PROXMOX_SSH_HOST_FINGERPRINT"))
	isLocalNode := services.IsPrivateHost(host) || !strings.Contains(host, ".")
	if hostFingerprint == "" && !isLocalNode {
		return nil, fmt.Errorf(
			"PROXMOX_SSH_HOST_FINGERPRINT is required for the public host %s. "+
				"Get it with: ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -",
			host,
		)
	}

	containerShell := strings.TrimSpace(env.DefaultReader("PROXMOX_SSH_CONTAINER_SHELL", "/bin/sh"))
	if containerShell == "" {
		containerShell = "/bin/sh"
	}
	if !ssh.IsAllowedShell(containerShell) {
		return nil, fmt.Errorf("PROXMOX_SSH_CONTAINER_SHELL must be an absolute path to an interpreter, for example /bin/sh. Got: %s", containerShell)
	}

	port, err := env.ReadPositiveInt("PROXMOX_SSH_PORT", 22, "")
	if err != nil {
		return nil, err
	}
	timeoutMs, err := env.ReadPositiveInt("PROXMOX_SSH_TIMEOUT_MS", 120_000, "")
	if err != nil {
		return nil, err
	}
	maxOutput, err := env.ReadPositiveInt("PROXMOX_SSH_MAX_OUTPUT", 30_000, "")
	if err != nil {
		return nil, err
	}
	allowedVMIDs, err := parseVMIDList(os.Getenv("PROXMOX_SSH_ALLOWED_VMIDS"))
	if err != nil {
		return nil, err
	}
	sudo, err := env.ReadBoolean("PROXMOX_SSH_SUDO", false, env.DefaultReader)
	if err != nil {
		return nil, err
	}
	retentionDays, err := env.ReadNonNegativeInt("PROXMOX_SSH_JOB_RETENTION_DAYS", 30)
	if err != nil {
		return nil, err
	}

	return &ssh.Config{
		Host:             host,
		Port:             port,
		User:             env.DefaultReader("PROXMOX_SSH_USER", "root"),
		HostFingerprint:  hostFingerprint,
		TimeoutMs:        timeoutMs,
		MaxOutputChars:   maxOutput,
		AllowedVMIDs:     allowedVMIDs,
		Sudo:             sudo,
		ContainerShell:   containerShell,
		JobDir:           env.DefaultReader("PROXMOX_SSH_JOB_DIR", "/var/log/vmhq-mcp"),
		JobRetentionDays: retentionDays,
	}, nil
}

func loadPocketIDConfig() (*oauth.PocketIDConfig, error) {
	issuer := strings.TrimRight(os.Getenv("POCKETID_ISSUER"), "/")
	clientID := os.Getenv("POCKETID_CLIENT_ID")
	clientSecret := os.Getenv("POCKETID_CLIENT_SECRET")
	if issuer == "" || clientID == "" || clientSecret == "" {
		return nil, nil
	}

	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Scheme == "" || issuerURL.Host == "" {
		return nil, fmt.Errorf("POCKETID_ISSUER is not a valid URL: %s", issuer)
	}
	if !strings.EqualFold(issuerURL.Scheme, "https") && !services.IsPrivateHost(issuerURL.Hostname()) {
		return nil, fmt.Errorf(
			"POCKETID_ISSUER must use https for the public host %s; the client secret and id_token travel over it.",
			issuerURL.Hostname(),
		)
	}

	scopes := strings.Fields(env.DefaultReader("POCKETID_SCOPES", "openid profile email"))
	if len(scopes) == 0 {
		scopes = []string{"openid"}
	}

	return &oauth.PocketIDConfig{
		Issuer:       issuer,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Scopes:       scopes,
	}, nil
}

// Load reads and validates the full application configuration from process environment.
func Load() (AppConfig, error) {
	svcs := make([]services.ServiceDefinition, 0, len(services.Registry))
	for _, entry := range services.Registry {
		svc, err := services.FromRegistryEntry(entry, env.DefaultReader)
		if err != nil {
			return AppConfig{}, err
		}
		if svc != nil {
			svcs = append(svcs, *svc)
		}
	}

	proxmoxSSH, err := LoadProxmoxSSHConfig()
	if err != nil {
		return AppConfig{}, err
	}

	if len(oauth.AllowedRedirectHosts()) == 0 {
		logger.Log(logger.LevelError, "oauth_redirect_allowlist_not_configured", map[string]any{
			"hint": "Set MCP_ALLOWED_REDIRECT_HOSTS (e.g. claude.ai) so authorization codes can only be delivered to clients you expect.",
		})
	}

	allowedSubjects := env.ReadCSV("MCP_ALLOWED_SUBJECTS", false)
	if len(allowedSubjects) > 0 {
		logger.Log(logger.LevelInfo, "oauth_subject_allowlist_configured", map[string]any{
			"count": len(allowedSubjects),
		})
	}

	trustProxy, err := env.ReadBoolean("MCP_TRUST_PROXY", true, env.DefaultReader)
	if err != nil {
		return AppConfig{}, err
	}
	if trustProxy && ratelimit.TrustedIPHeader() == "" {
		logger.Log(logger.LevelError, "rate_limit_proxy_header_not_pinned", map[string]any{
			"hint": "Set MCP_TRUSTED_IP_HEADER to the one header your reverse proxy sets (e.g. cf-connecting-ip or x-forwarded-for), or MCP_TRUST_PROXY=false if nothing sits in front of this server.",
		})
	}

	oauthCIMD, err := env.ReadBoolean("MCP_OAUTH_CIMD", true, env.DefaultReader)
	if err != nil {
		return AppConfig{}, err
	}

	allowedHosts := env.ReadCSV("MCP_ALLOWED_HOSTS", false)
	publicURL := strings.TrimRight(os.Getenv("MCP_PUBLIC_URL"), "/")

	pocketID, err := loadPocketIDConfig()
	if err != nil {
		return AppConfig{}, err
	}
	if pocketID != nil && publicURL == "" {
		return AppConfig{}, fmt.Errorf("MCP_PUBLIC_URL is required when PocketID is configured: issued tokens are bound to <MCP_PUBLIC_URL>/mcp or /mcp/read.")
	}

	if pocketID != nil && len(oauth.AdminClientIDs()) == 0 {
		logger.Log(logger.LevelError, "oauth_admin_clients_not_pinned", map[string]any{
			"hint": "Set MCP_ADMIN_CLIENT_IDS to the client ids allowed to use /mcp (the admin tier). Until then any client that completes a sign-in can.",
		})
	}

	for _, subj := range allowedSubjects {
		if strings.Contains(subj, "@") {
			logger.Log(logger.LevelError, "oauth_subject_allowlist_uses_email", map[string]any{
				"hint": "MCP_ALLOWED_SUBJECTS matches emails only when PocketID asserts email_verified. Prefer the OIDC subject (sub), shown by vmhq_sessions.",
			})
			break
		}
	}

	staticTokenTier, err := ReadStaticTokenTier()
	if err != nil {
		return AppConfig{}, err
	}
	if staticTokenTier == endpoints.StaticTierAdmin {
		logger.Log(logger.LevelError, "static_token_admin_tier", map[string]any{
			"hint": "MCP_ACCESS_TOKEN opens the admin endpoint. It never expires and names no one; set MCP_STATIC_TOKEN_TIER=read or off unless a client needs it.",
		})
	}

	var accessToken string
	if staticTokenTier != endpoints.StaticTierOff {
		accessToken, err = requireAccessToken()
		if err != nil {
			return AppConfig{}, err
		}
	}

	defaultIconURL := "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/lovable.svg"
	if publicURL != "" {
		defaultIconURL = publicURL + "/icon.svg"
	}

	port, err := env.ReadPositiveInt("MCP_PORT", 3010, "")
	if err != nil {
		return AppConfig{}, err
	}
	upstreamTimeoutMs, err := env.ReadPositiveInt("MCP_UPSTREAM_TIMEOUT_MS", 30_000, "")
	if err != nil {
		return AppConfig{}, err
	}

	return AppConfig{
		Port:              port,
		PublicURL:         publicURL,
		IconURL:           env.DefaultReader("MCP_ICON_URL", defaultIconURL),
		AccessToken:       accessToken,
		StaticTokenTier:   staticTokenTier,
		CORSOrigin:        os.Getenv("MCP_CORS_ORIGIN"),
		UpstreamTimeoutMs: upstreamTimeoutMs,
		Services:          svcs,
		PocketID:          pocketID,
		ProxmoxSSH:        proxmoxSSH,
		AllowedHosts:      allowedHosts,
		OAuthCIMDDisabled: !oauthCIMD,
	}, nil
}
