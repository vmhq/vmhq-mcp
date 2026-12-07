package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/vmhq/vmhq-mcp/internal/logger"
	"github.com/vmhq/vmhq-mcp/internal/services"
)

// PocketIDConfig configures the upstream PocketID OIDC provider.
type PocketIDConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
}

// PocketIDIdentity is the verified identity asserted by PocketID's signed id_token.
type PocketIDIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
}

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// ProviderTimeout caps every outbound HTTP call to PocketID.
const ProviderTimeout = 10 * time.Second

const discoveryTTL = time.Hour

// Allowed asymmetric JWS algorithms for OIDC id_token verification (excludes none and HS*).
var allowedOIDCAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

type cachedDiscovery struct {
	issuer    string
	data      oidcDiscovery
	expiresAt time.Time
}

type cachedJWKS struct {
	issuer    string
	uri       string
	keySet    jose.JSONWebKeySet
	fetchedAt time.Time
}

// PocketIDClient handles OIDC discovery, authorization URL building, code
// exchange, and JWKS-backed id_token verification.
type PocketIDClient struct {
	mu             sync.Mutex
	discoveryCache *cachedDiscovery
	jwksCache      *cachedJWKS
	transport      http.RoundTripper
	now            func() time.Time
}

// NewPocketIDClient creates a PocketIDClient with an optional custom HTTP transport.
func NewPocketIDClient(transport http.RoundTripper) *PocketIDClient {
	return &PocketIDClient{
		transport: transport,
		now:       time.Now,
	}
}

// ResetCache clears cached discovery documents and JWKS (used in tests).
func (c *PocketIDClient) ResetCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.discoveryCache = nil
	c.jwksCache = nil
}

func (c *PocketIDClient) httpClient(blockRedirects bool) *http.Client {
	cl := &http.Client{
		Transport: c.transport,
		Timeout:   ProviderTimeout,
	}
	if blockRedirects {
		cl.CheckRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not allowed on token exchange")
		}
	}
	return cl
}

func (c *PocketIDClient) discover(ctx context.Context, cfg PocketIDConfig) (oidcDiscovery, error) {
	c.mu.Lock()
	if c.discoveryCache != nil && c.discoveryCache.issuer == cfg.Issuer && c.discoveryCache.expiresAt.After(c.now()) {
		data := c.discoveryCache.data
		c.mu.Unlock()
		return data, nil
	}
	c.mu.Unlock()

	discURL := cfg.Issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcDiscovery{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient(false).Do(req)
	if err != nil {
		return oidcDiscovery{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return oidcDiscovery{}, fmt.Errorf("pocketid_discovery_http_%d", resp.StatusCode)
	}

	var data oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&data); err != nil {
		return oidcDiscovery{}, fmt.Errorf("pocketid_discovery_invalid_json: %w", err)
	}
	if data.AuthorizationEndpoint == "" || data.TokenEndpoint == "" || data.JWKSURI == "" || data.Issuer == "" {
		return oidcDiscovery{}, errors.New("pocketid_discovery_incomplete")
	}
	if data.Issuer != cfg.Issuer {
		return oidcDiscovery{}, errors.New("pocketid_discovery_issuer_mismatch")
	}

	issuerURL, err := url.Parse(cfg.Issuer)
	if err != nil {
		return oidcDiscovery{}, errors.New("pocketid_discovery_insecure_endpoint")
	}
	issuerOrigin := services.URLOrigin(issuerURL)

	for _, endpoint := range []string{data.AuthorizationEndpoint, data.TokenEndpoint, data.JWKSURI} {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
			return oidcDiscovery{}, errors.New("pocketid_discovery_insecure_endpoint")
		}
		isHTTPS := strings.EqualFold(parsed.Scheme, "https")
		sameHTTPOrigin := strings.EqualFold(issuerURL.Scheme, "http") && services.URLOrigin(parsed) == issuerOrigin
		if !isHTTPS && !sameHTTPOrigin {
			return oidcDiscovery{}, errors.New("pocketid_discovery_insecure_endpoint")
		}
	}

	c.mu.Lock()
	c.discoveryCache = &cachedDiscovery{
		issuer:    cfg.Issuer,
		data:      data,
		expiresAt: c.now().Add(discoveryTTL),
	}
	c.mu.Unlock()
	return data, nil
}

func (c *PocketIDClient) fetchJWKS(ctx context.Context, issuer, jwksURI string, forceRefresh bool) (jose.JSONWebKeySet, error) {
	c.mu.Lock()
	if !forceRefresh && c.jwksCache != nil && c.jwksCache.issuer == issuer && c.jwksCache.uri == jwksURI &&
		c.now().Sub(c.jwksCache.fetchedAt) < discoveryTTL {
		ks := c.jwksCache.keySet
		c.mu.Unlock()
		return ks, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient(false).Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return jose.JSONWebKeySet{}, fmt.Errorf("pocketid_jwks_http_%d", resp.StatusCode)
	}

	var ks jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&ks); err != nil {
		return jose.JSONWebKeySet{}, err
	}

	c.mu.Lock()
	c.jwksCache = &cachedJWKS{
		issuer:    issuer,
		uri:       jwksURI,
		keySet:    ks,
		fetchedAt: c.now(),
	}
	c.mu.Unlock()
	return ks, nil
}

type audienceList []string

func (a *audienceList) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = audienceList{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = audienceList(multi)
		return nil
	}
	return errors.New("invalid aud claim")
}

type idTokenClaims struct {
	Issuer        string       `json:"iss"`
	Subject       string       `json:"sub"`
	Audience      audienceList `json:"aud"`
	Expiry        *int64       `json:"exp"`
	NotBefore     *int64       `json:"nbf"`
	Email         string       `json:"email"`
	EmailVerified bool         `json:"email_verified"`
	Name          string       `json:"name"`
}

func (c *PocketIDClient) verifyIDToken(ctx context.Context, cfg PocketIDConfig, discovery oidcDiscovery, idToken string) (PocketIDIdentity, error) {
	jws, err := jose.ParseSigned(idToken, allowedOIDCAlgs)
	if err != nil {
		return PocketIDIdentity{}, fmt.Errorf("parse id_token: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return PocketIDIdentity{}, errors.New("id_token must have exactly one signature")
	}
	kid := jws.Signatures[0].Header.KeyID

	ks, err := c.fetchJWKS(ctx, discovery.Issuer, discovery.JWKSURI, false)
	if err != nil {
		return PocketIDIdentity{}, err
	}

	candidateKeys := selectKeys(ks, kid)
	if len(candidateKeys) == 0 && kid != "" {
		// Refetch on unknown kid to support key rotation without restart.
		ks, err = c.fetchJWKS(ctx, discovery.Issuer, discovery.JWKSURI, true)
		if err != nil {
			return PocketIDIdentity{}, err
		}
		candidateKeys = selectKeys(ks, kid)
	}
	if len(candidateKeys) == 0 {
		return PocketIDIdentity{}, errors.New("no matching JWKS key found")
	}

	var payload []byte
	verified := false
	for _, key := range candidateKeys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		p, verifyErr := jws.Verify(key.Key)
		if verifyErr == nil {
			payload = p
			verified = true
			break
		}
	}
	if !verified {
		return PocketIDIdentity{}, errors.New("id_token signature verification failed")
	}

	var claims idTokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return PocketIDIdentity{}, fmt.Errorf("decode id_token claims: %w", err)
	}

	nowSec := c.now().Unix()
	if claims.Issuer != discovery.Issuer {
		return PocketIDIdentity{}, errors.New("id_token issuer mismatch")
	}
	if !slices.Contains(claims.Audience, cfg.ClientID) {
		return PocketIDIdentity{}, errors.New("id_token audience mismatch")
	}
	if claims.Expiry == nil || nowSec >= *claims.Expiry {
		return PocketIDIdentity{}, errors.New("id_token expired")
	}
	if claims.NotBefore != nil && nowSec < *claims.NotBefore {
		return PocketIDIdentity{}, errors.New("id_token not yet valid")
	}
	if claims.Subject == "" {
		return PocketIDIdentity{}, errors.New("pocketid_id_token_without_subject")
	}

	return PocketIDIdentity{
		Subject:       claims.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          claims.Name,
	}, nil
}

func selectKeys(ks jose.JSONWebKeySet, kid string) []jose.JSONWebKey {
	if kid != "" {
		return ks.Key(kid)
	}
	return ks.Keys
}

// BuildAuthURL builds the PocketID authorization URL with PKCE S256 parameters.
func (c *PocketIDClient) BuildAuthURL(ctx context.Context, cfg PocketIDConfig, callbackURI, state, codeChallenge string) (string, error) {
	disc, err := c.discover(ctx, cfg)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", callbackURI)
	q.Set("scope", strings.Join(cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ExchangeCode exchanges a PocketID authorization code (client_secret_post,
// no redirects) and cryptographically verifies the returned id_token.
func (c *PocketIDClient) ExchangeCode(ctx context.Context, cfg PocketIDConfig, callbackURI, code, codeVerifier string) (PocketIDIdentity, string) {
	disc, err := c.discover(ctx, cfg)
	if err != nil {
		return PocketIDIdentity{}, err.Error()
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {callbackURI},
		"client_id":     {cfg.ClientID},
		"client_secret": {cfg.ClientSecret},
		"code_verifier": {codeVerifier},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return PocketIDIdentity{}, err.Error()
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient(true).Do(req)
	if err != nil {
		return PocketIDIdentity{}, err.Error()
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := string(bodyBytes)
		if len(detail) > 200 {
			detail = detail[:200]
		}
		logger.Log(logger.LevelError, "pocketid_token_exchange_http_error", map[string]any{
			"status": resp.StatusCode,
			"detail": detail,
		})
		return PocketIDIdentity{}, fmt.Sprintf("pocketid_token_http_%d", resp.StatusCode)
	}

	var tokens map[string]any
	_ = json.Unmarshal(bodyBytes, &tokens)
	idToken, _ := tokens["id_token"].(string)
	if idToken == "" {
		logger.Log(logger.LevelError, "pocketid_id_token_missing", map[string]any{
			"hint": "POCKETID_SCOPES must include openid.",
		})
		return PocketIDIdentity{}, "pocketid_id_token_missing"
	}

	identity, err := c.verifyIDToken(ctx, cfg, disc, idToken)
	if err != nil {
		logger.Log(logger.LevelError, "pocketid_id_token_invalid", map[string]any{
			"error": err.Error(),
		})
		return PocketIDIdentity{}, "pocketid_id_token_invalid"
	}
	return identity, ""
}
