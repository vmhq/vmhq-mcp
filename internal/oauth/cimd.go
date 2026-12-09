package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OAuth Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
// a client uses an HTTPS URL as its client_id, and the authorization server
// fetches the JSON document at that URL to learn its name and redirect URIs.

const (
	CIMDFetchTimeout   = 5 * time.Second
	CIMDMaxBytes       = 64 * 1024
	CIMDDefaultTTL     = 5 * time.Minute
	CIMDMaxTTL         = time.Hour
	CIMDMaxCacheItems  = 100
	cimdClientNameMax  = 256
	cimdMaxRedirectURI = 20
)

// IsClientIDMetadataURL reports whether clientID is a valid Client ID
// Metadata Document URL: https, with a path, and without fragments,
// credentials or dot segments.
func IsClientIDMetadataURL(clientID string) bool {
	if !strings.HasPrefix(clientID, "https://") {
		return false
	}
	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(clientID, "#") {
		return false
	}
	if u.Path == "" || u.Path == "/" {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// ClientMetadata is the validated subset of a Client ID Metadata Document.
type ClientMetadata struct {
	ClientID     string
	ClientName   string
	RedirectURIs []string
}

type cachedClientMetadata struct {
	data      ClientMetadata
	expiresAt time.Time
}

// CIMDFetcher downloads and validates Client ID Metadata Documents.
type CIMDFetcher struct {
	mu        sync.Mutex
	cache     map[string]cachedClientMetadata
	transport http.RoundTripper
	now       func() time.Time
}

// NewCIMDFetcher returns a fetcher. A nil transport uses one that only dials
// public IP addresses, so client_id URLs cannot reach the internal network.
func NewCIMDFetcher(transport http.RoundTripper) *CIMDFetcher {
	if transport == nil {
		transport = publicOnlyTransport()
	}
	return &CIMDFetcher{
		cache:     make(map[string]cachedClientMetadata),
		transport: transport,
		now:       time.Now,
	}
}

// IsPublicAddr reports whether addr is a globally routable unicast address.
func IsPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can map to private IPv4
	netip.MustParsePrefix("2001:db8::/32"),
}

func publicOnlyTransport() http.RoundTripper {
	dialer := &net.Dialer{Timeout: CIMDFetchTimeout}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			for _, a := range addrs {
				if !IsPublicAddr(a) {
					return nil, fmt.Errorf("client metadata host %s resolves to a non-public address", host)
				}
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("client metadata host %s did not resolve", host)
			}
			// Dial the address that was checked, not a second resolution.
			return dialer.DialContext(ctx, network, net.JoinHostPort(addrs[0].Unmap().String(), port))
		},
		TLSHandshakeTimeout:   CIMDFetchTimeout,
		ResponseHeaderTimeout: CIMDFetchTimeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

// Fetch returns the validated metadata for clientID, from cache when fresh.
func (f *CIMDFetcher) Fetch(ctx context.Context, clientID string) (ClientMetadata, error) {
	if !IsClientIDMetadataURL(clientID) {
		return ClientMetadata{}, errors.New("client_id is not a valid metadata document URL")
	}
	f.mu.Lock()
	if c, ok := f.cache[clientID]; ok && c.expiresAt.After(f.now()) {
		f.mu.Unlock()
		return c.data, nil
	}
	f.mu.Unlock()

	data, ttl, err := f.download(ctx, clientID)
	if err != nil {
		return ClientMetadata{}, err
	}
	if ttl > 0 {
		f.store(clientID, data, ttl)
	}
	return data, nil
}

func (f *CIMDFetcher) store(clientID string, data ClientMetadata, ttl time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	if len(f.cache) >= CIMDMaxCacheItems {
		for k, v := range f.cache {
			if !v.expiresAt.After(now) {
				delete(f.cache, k)
			}
		}
		for k := range f.cache {
			if len(f.cache) < CIMDMaxCacheItems {
				break
			}
			delete(f.cache, k)
		}
	}
	f.cache[clientID] = cachedClientMetadata{data: data, expiresAt: now.Add(ttl)}
}

func (f *CIMDFetcher) download(ctx context.Context, clientID string) (ClientMetadata, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, CIMDFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return ClientMetadata{}, 0, err
	}
	req.Header.Set("Accept", "application/json")
	client := &http.Client{
		Transport: f.transport,
		Timeout:   CIMDFetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ClientMetadata{}, 0, fmt.Errorf("fetch client metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ClientMetadata{}, 0, fmt.Errorf("client metadata returned HTTP %d", resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
		return ClientMetadata{}, 0, errors.New("client metadata is not served as JSON")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, CIMDMaxBytes+1))
	if err != nil {
		return ClientMetadata{}, 0, fmt.Errorf("read client metadata: %w", err)
	}
	if len(body) > CIMDMaxBytes {
		return ClientMetadata{}, 0, errors.New("client metadata document is too large")
	}
	data, err := parseClientMetadata(clientID, body)
	if err != nil {
		return ClientMetadata{}, 0, err
	}
	return data, cacheTTL(resp.Header.Get("Cache-Control")), nil
}

func parseClientMetadata(clientID string, body []byte) (ClientMetadata, error) {
	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod *string  `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return ClientMetadata{}, errors.New("client metadata is not a valid JSON object")
	}
	if doc.ClientID != clientID {
		return ClientMetadata{}, errors.New("client metadata client_id does not match its URL")
	}
	if strings.TrimSpace(doc.ClientName) == "" {
		return ClientMetadata{}, errors.New("client metadata is missing client_name")
	}
	if doc.TokenEndpointAuthMethod != nil && *doc.TokenEndpointAuthMethod != "none" {
		return ClientMetadata{}, errors.New("only public clients (token_endpoint_auth_method none) are supported")
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > cimdMaxRedirectURI {
		return ClientMetadata{}, errors.New("client metadata must list between 1 and 20 redirect_uris")
	}
	var redirectURIs []string
	for _, u := range doc.RedirectURIs {
		if IsRegistrableRedirectURI(u) {
			redirectURIs = append(redirectURIs, u)
		}
	}
	if len(redirectURIs) == 0 {
		return ClientMetadata{}, errors.New("client metadata has no acceptable redirect_uris")
	}
	name := doc.ClientName
	if len(name) > cimdClientNameMax {
		name = name[:cimdClientNameMax]
	}
	return ClientMetadata{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: ExpandRedirectURIs(redirectURIs),
	}, nil
}

// cacheTTL derives the cache lifetime from Cache-Control: no-store/no-cache
// disable caching, max-age is honored up to CIMDMaxTTL, otherwise the default.
func cacheTTL(cacheControl string) time.Duration {
	ttl := CIMDDefaultTTL
	for _, directive := range strings.Split(cacheControl, ",") {
		d := strings.ToLower(strings.TrimSpace(directive))
		switch {
		case d == "no-store" || d == "no-cache":
			return 0
		case strings.HasPrefix(d, "max-age="):
			secs, err := strconv.Atoi(strings.TrimPrefix(d, "max-age="))
			if err != nil || secs < 0 {
				continue
			}
			ttl = time.Duration(secs) * time.Second
		}
	}
	return min(ttl, CIMDMaxTTL)
}
