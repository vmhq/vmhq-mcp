package services

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/vmhq/vmhq-mcp/internal/env"
)

// RegistryEntry declaratively describes how a service is loaded from the environment.
type RegistryEntry struct {
	ID                ServiceID
	Title             string
	DefaultPathPrefix string
	BaseURLEnv        string
	DefaultBaseURL    string
	DefaultBaseURLIf  string // optional env var that activates DefaultBaseURL when BaseURLEnv is unset
	EnabledEnv        string
	AuthFunc          func(readEnv env.Reader) (ServiceAuth, error)
	ReadAuthFunc      func(readEnv env.Reader) (*ServiceAuth, error)
	TimeoutMs         int
	PingPath          string
	InsecureTLSEnv    string
}

// IsEnvEnabled parses an optional *_ENABLED boolean flag (defaults to true).
func IsEnvEnabled(envName string, readEnv env.Reader) (bool, error) {
	return env.ReadBoolean(envName, true, readEnv)
}

var (
	ipv6ULASegment = regexp.MustCompile(`^f[cd][0-9a-f]{2}:`)
	ipv4Pattern    = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)
)

// IsPrivateHost reports whether hostname is a loopback, RFC1918, CGNAT,
// link-local, or .local/.internal address.
func IsPrivateHost(hostname string) bool {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(hostname, "["), "]"))

	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}

	if host == "::1" || ipv6ULASegment.MatchString(host) || strings.HasPrefix(host, "fe80:") {
		return true
	}

	m := ipv4Pattern.FindStringSubmatch(host)
	if m == nil {
		return false
	}

	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	d, _ := strconv.Atoi(m[4])
	if a > 255 || b > 255 || c > 255 || d > 255 {
		return false
	}
	if a == 127 || a == 10 {
		return true
	}
	if a == 192 && b == 168 {
		return true
	}
	if a == 172 && b >= 16 && b <= 31 {
		return true
	}
	if a == 169 && b == 254 {
		return true
	}
	if a == 100 && b >= 64 && b <= 127 {
		return true
	}
	return false
}

func readInsecureTLS(entry RegistryEntry, baseURL string, readEnv env.Reader) (bool, error) {
	if entry.InsecureTLSEnv == "" {
		return false, nil
	}
	enabled, err := env.ReadBoolean(entry.InsecureTLSEnv, false, readEnv)
	if err != nil || !enabled {
		return false, err
	}

	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		name := entry.BaseURLEnv
		if name == "" {
			name = string(entry.ID)
		}
		return false, fmt.Errorf("%s is not a valid URL.", name)
	}

	hostname := parsed.Hostname()
	if !IsPrivateHost(hostname) {
		return false, fmt.Errorf(
			"%s may only be enabled for private-network hosts, but %s is public. "+
				"Use a valid certificate (or SSL_CERT_FILE) for public upstreams.",
			entry.InsecureTLSEnv, hostname,
		)
	}
	return true, nil
}

func bearerAuth(tokenEnv string) func(env.Reader) (ServiceAuth, error) {
	return func(env.Reader) (ServiceAuth, error) {
		return ServiceAuth{Type: AuthBearer, TokenEnv: tokenEnv}, nil
	}
}

func headerAuth(tokenEnv, headerName string) func(env.Reader) (ServiceAuth, error) {
	return func(env.Reader) (ServiceAuth, error) {
		return ServiceAuth{Type: AuthHeader, TokenEnv: tokenEnv, HeaderName: headerName}, nil
	}
}

func noneAuth() func(env.Reader) (ServiceAuth, error) {
	return func(env.Reader) (ServiceAuth, error) {
		return ServiceAuth{Type: AuthNone}, nil
	}
}

func proxmoxAuth(readEnv env.Reader) (ServiceAuth, error) {
	tokenID := readEnv("PROXMOX_TOKEN_ID")
	tokenSecret := readEnv("PROXMOX_TOKEN_SECRET")
	if tokenID == "" && tokenSecret == "" {
		return ServiceAuth{Type: AuthNone}, nil
	}
	if tokenID == "" || tokenSecret == "" {
		return ServiceAuth{}, fmt.Errorf("PROXMOX_TOKEN_ID and PROXMOX_TOKEN_SECRET must be configured together.")
	}
	return ServiceAuth{
		Type:       AuthStatic,
		HeaderName: "Authorization",
		Value:      fmt.Sprintf("PVEAPIToken=%s=%s", tokenID, tokenSecret),
	}, nil
}

func proxmoxReadAuth(readEnv env.Reader) (*ServiceAuth, error) {
	tokenID := readEnv("PROXMOX_READ_TOKEN_ID")
	tokenSecret := readEnv("PROXMOX_READ_TOKEN_SECRET")
	if tokenID == "" && tokenSecret == "" {
		return nil, nil
	}
	if tokenID == "" || tokenSecret == "" {
		return nil, fmt.Errorf("PROXMOX_READ_TOKEN_ID and PROXMOX_READ_TOKEN_SECRET must be configured together.")
	}
	return &ServiceAuth{
		Type:       AuthStatic,
		HeaderName: "Authorization",
		Value:      fmt.Sprintf("PVEAPIToken=%s=%s", tokenID, tokenSecret),
	}, nil
}

func minifluxAuth(readEnv env.Reader) (ServiceAuth, error) {
	authMode := readEnv("MINIFLUX_AUTH_MODE", "x-auth-token")
	if authMode == "bearer" {
		return ServiceAuth{Type: AuthBearer, TokenEnv: "MINIFLUX_TOKEN"}, nil
	}
	return ServiceAuth{Type: AuthHeader, TokenEnv: "MINIFLUX_TOKEN", HeaderName: "X-Auth-Token"}, nil
}

func adguardAuth(readEnv env.Reader) (ServiceAuth, error) {
	username := readEnv("ADGUARD_USERNAME")
	password := readEnv("ADGUARD_PASSWORD")
	if username == "" && password == "" {
		return ServiceAuth{Type: AuthNone}, nil
	}
	if username == "" || password == "" {
		return ServiceAuth{}, fmt.Errorf("ADGUARD_USERNAME and ADGUARD_PASSWORD must be configured together.")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	return ServiceAuth{
		Type:       AuthStatic,
		HeaderName: "Authorization",
		Value:      "Basic " + encoded,
	}, nil
}

func telltalednsReadAuth(readEnv env.Reader) (*ServiceAuth, error) {
	if readEnv("TELLTALEDNS_READ_TOKEN") == "" {
		return nil, nil
	}
	return &ServiceAuth{Type: AuthBearer, TokenEnv: "TELLTALEDNS_READ_TOKEN"}, nil
}

// Registry declares all built-in upstream services.
var Registry = []RegistryEntry{
	{
		ID:                ServiceMiniflux,
		Title:             "Miniflux",
		BaseURLEnv:        "MINIFLUX_BASE_URL",
		EnabledEnv:        "MINIFLUX_ENABLED",
		AuthFunc:          minifluxAuth,
		DefaultPathPrefix: "/v1",
		PingPath:          "/v1/me",
	},
	{
		ID:                ServiceKarakeep,
		Title:             "Karakeep",
		BaseURLEnv:        "KARAKEEP_BASE_URL",
		EnabledEnv:        "KARAKEEP_ENABLED",
		AuthFunc:          bearerAuth("KARAKEEP_TOKEN"),
		DefaultPathPrefix: "/api/v1",
		PingPath:          "/api/v1/lists",
	},
	{
		ID:                ServiceSearXNG,
		Title:             "SearXNG",
		BaseURLEnv:        "SEARXNG_BASE_URL",
		EnabledEnv:        "SEARXNG_ENABLED",
		AuthFunc:          noneAuth(),
		DefaultPathPrefix: "/",
		PingPath:          "/",
	},
	{
		ID:                ServiceProxmox,
		Title:             "Proxmox",
		BaseURLEnv:        "PROXMOX_BASE_URL",
		EnabledEnv:        "PROXMOX_ENABLED",
		AuthFunc:          proxmoxAuth,
		ReadAuthFunc:      proxmoxReadAuth,
		DefaultPathPrefix: "/api2/json",
		TimeoutMs:         120_000,
		PingPath:          "/api2/json/version",
		InsecureTLSEnv:    "PROXMOX_INSECURE_TLS",
	},
	{
		ID:                ServiceAdGuard,
		Title:             "AdGuard Home",
		BaseURLEnv:        "ADGUARD_BASE_URL",
		EnabledEnv:        "ADGUARD_ENABLED",
		AuthFunc:          adguardAuth,
		DefaultPathPrefix: "/control",
		PingPath:          "/control/status",
	},
	{
		ID:                ServiceTelltaleDNS,
		Title:             "TelltaleDNS",
		BaseURLEnv:        "TELLTALEDNS_BASE_URL",
		EnabledEnv:        "TELLTALEDNS_ENABLED",
		AuthFunc:          bearerAuth("TELLTALEDNS_TOKEN"),
		ReadAuthFunc:      telltalednsReadAuth,
		DefaultPathPrefix: "/api/v1",
		PingPath:          "/api/v1/system/info",
		InsecureTLSEnv:    "TELLTALEDNS_INSECURE_TLS",
	},
	{
		ID:                ServiceNextDNS,
		Title:             "NextDNS",
		BaseURLEnv:        "NEXTDNS_BASE_URL",
		DefaultBaseURL:    "https://api.nextdns.io",
		DefaultBaseURLIf:  "NEXTDNS_API_KEY",
		EnabledEnv:        "NEXTDNS_ENABLED",
		AuthFunc:          headerAuth("NEXTDNS_API_KEY", "X-Api-Key"),
		DefaultPathPrefix: "/",
		PingPath:          "/profiles",
	},
}

// FromRegistryEntry resolves a RegistryEntry against readEnv, returning nil
// when the service is disabled or has no base URL.
func FromRegistryEntry(entry RegistryEntry, readEnv env.Reader) (*ServiceDefinition, error) {
	if readEnv == nil {
		readEnv = env.DefaultReader
	}
	if entry.EnabledEnv != "" {
		enabled, err := IsEnvEnabled(entry.EnabledEnv, readEnv)
		if err != nil {
			return nil, err
		}
		if !enabled {
			return nil, nil
		}
	}

	defaultBaseURL := entry.DefaultBaseURL
	if entry.DefaultBaseURLIf != "" && strings.TrimSpace(readEnv(entry.DefaultBaseURLIf)) == "" {
		defaultBaseURL = ""
	}

	var baseURL string
	if entry.BaseURLEnv != "" {
		baseURL = strings.TrimSpace(readEnv(entry.BaseURLEnv, defaultBaseURL))
	} else {
		baseURL = strings.TrimSpace(defaultBaseURL)
	}
	if baseURL == "" {
		return nil, nil
	}

	auth, err := entry.AuthFunc(readEnv)
	if err != nil {
		return nil, err
	}

	var readAuth *ServiceAuth
	if entry.ReadAuthFunc != nil {
		readAuth, err = entry.ReadAuthFunc(readEnv)
		if err != nil {
			return nil, err
		}
	}

	insecureTLS, err := readInsecureTLS(entry, baseURL, readEnv)
	if err != nil {
		return nil, err
	}

	return &ServiceDefinition{
		ID:                entry.ID,
		Title:             entry.Title,
		BaseURL:           baseURL,
		Auth:              auth,
		ReadAuth:          readAuth,
		DefaultPathPrefix: entry.DefaultPathPrefix,
		TimeoutMs:         entry.TimeoutMs,
		PingPath:          entry.PingPath,
		InsecureTLS:       insecureTLS,
	}, nil
}
