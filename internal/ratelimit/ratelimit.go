// Package ratelimit implements in-memory per-IP fixed-window rate limiting with
// reverse-proxy header pinning and real socket IP fallback.
package ratelimit

import (
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vmhq/vmhq-mcp/internal/env"
)

const unknownClientKey = "__no_client_ip__"

// LegacyProxyHeaders are consulted in order when MCP_TRUSTED_IP_HEADER is unset.
var LegacyProxyHeaders = []string{"cf-connecting-ip", "x-real-ip", "x-forwarded-for"}

// Config defines a rate-limit bucket's capacity and window.
type Config struct {
	MaxRequests int
	Window      time.Duration
}

// ClientIPOptions overrides proxy trust / socket IP extraction for a request.
type ClientIPOptions struct {
	TrustProxy    *bool
	SocketIP      string
	TrustedHeader string
}

var defaultConfigs = map[string]Config{
	"oauth_authorize":  {MaxRequests: 30, Window: time.Minute},
	"oauth_register":   {MaxRequests: 30, Window: time.Minute},
	"oauth_token":      {MaxRequests: 60, Window: time.Minute},
	"oauth_revoke":     {MaxRequests: 20, Window: time.Minute},
	"mcp":              {MaxRequests: 120, Window: time.Minute},
	"mcp_auth_failure": {MaxRequests: 10, Window: time.Minute},
}

var unknownClientConfigs = map[string]Config{
	"oauth_register":  {MaxRequests: 60, Window: time.Minute},
	"oauth_authorize": {MaxRequests: 30, Window: time.Minute},
	"oauth_token":     {MaxRequests: 60, Window: time.Minute},
}

type windowEntry struct {
	count   int
	resetAt time.Time
}

// Limiter holds per-bucket, per-IP counters safely across goroutines.
type Limiter struct {
	mu      sync.Mutex
	windows map[string]map[string]*windowEntry
	now     func() time.Time
	stopCh  chan struct{}
	once    sync.Once
}

// New creates a Limiter with a background cleanup ticker every 5 minutes.
func New() *Limiter {
	l := &Limiter{
		windows: make(map[string]map[string]*windowEntry),
		now:     time.Now,
		stopCh:  make(chan struct{}),
	}
	go l.cleanupLoop()
	return l
}

// Close stops the background cleanup goroutine.
func (l *Limiter) Close() {
	l.once.Do(func() { close(l.stopCh) })
}

func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.Cleanup()
		case <-l.stopCh:
			return
		}
	}
}

// Cleanup evicts expired windows from memory.
func (l *Limiter) Cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for bucket, bucketMap := range l.windows {
		for ip, entry := range bucketMap {
			if !entry.resetAt.After(now) {
				delete(bucketMap, ip)
			}
		}
		if len(bucketMap) == 0 {
			delete(l.windows, bucket)
		}
	}
}

// Reset clears all counters (for tests).
func (l *Limiter) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.windows = make(map[string]map[string]*windowEntry)
}

// TrustedIPHeader returns the lowercased MCP_TRUSTED_IP_HEADER value, if set.
func TrustedIPHeader() string {
	return strings.ToLower(strings.TrimSpace(os.Getenv("MCP_TRUSTED_IP_HEADER")))
}

func trustProxyHeaders() bool {
	v, err := env.ReadBoolean("MCP_TRUST_PROXY", true, nil)
	if err != nil {
		return true
	}
	return v
}

func ipFromHeader(req *http.Request, header string) string {
	val := strings.TrimSpace(req.Header.Get(header))
	if val == "" {
		return ""
	}
	if strings.EqualFold(header, "x-forwarded-for") {
		if idx := strings.IndexByte(val, ','); idx >= 0 {
			val = val[:idx]
		}
		return strings.TrimSpace(val)
	}
	return val
}

// SocketIPFromRequest extracts the host IP from req.RemoteAddr.
func SocketIPFromRequest(req *http.Request) string {
	if req == nil || req.RemoteAddr == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err == nil {
		return host
	}
	return req.RemoteAddr
}

// ClientIP extracts the client IP from reverse-proxy headers when trusted,
// falling back to the real socket IP.
func ClientIP(req *http.Request, opts ClientIPOptions) string {
	trust := trustProxyHeaders()
	if opts.TrustProxy != nil {
		trust = *opts.TrustProxy
	}
	if trust {
		pinned := strings.ToLower(strings.TrimSpace(opts.TrustedHeader))
		if pinned == "" {
			pinned = TrustedIPHeader()
		}
		headers := LegacyProxyHeaders
		if pinned != "" {
			headers = []string{pinned}
		}
		for _, h := range headers {
			if v := ipFromHeader(req, h); v != "" {
				return v
			}
		}
	}
	if opts.SocketIP != "" {
		return opts.SocketIP
	}
	return SocketIPFromRequest(req)
}

func rateLimitKey(req *http.Request, opts ClientIPOptions) string {
	if ip := ClientIP(req, opts); ip != "" {
		return ip
	}
	return unknownClientKey
}

// Check consumes one slot in bucket for the request's client IP. Returns false
// when the bucket is exhausted.
func (l *Limiter) Check(req *http.Request, bucket string, opts ClientIPOptions) bool {
	key := rateLimitKey(req, opts)
	var (
		cfg Config
		ok  bool
	)
	if key == unknownClientKey {
		cfg, ok = unknownClientConfigs[bucket]
		if !ok {
			cfg, ok = defaultConfigs[bucket]
		}
	} else {
		cfg, ok = defaultConfigs[bucket]
	}
	if !ok {
		return true
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	bucketMap, exists := l.windows[bucket]
	if !exists {
		bucketMap = make(map[string]*windowEntry)
		l.windows[bucket] = bucketMap
	}

	now := l.now()
	entry, exists := bucketMap[key]
	if !exists || !entry.resetAt.After(now) {
		bucketMap[key] = &windowEntry{
			count:   1,
			resetAt: now.Add(cfg.Window),
		}
		return true
	}

	if entry.count >= cfg.MaxRequests {
		return false
	}

	entry.count++
	return true
}

// RetryAfterSec returns seconds until the current rate-limit window resets.
func (l *Limiter) RetryAfterSec(req *http.Request, bucket string, opts ClientIPOptions) int {
	key := rateLimitKey(req, opts)

	l.mu.Lock()
	defer l.mu.Unlock()

	bucketMap := l.windows[bucket]
	if bucketMap == nil {
		return 60
	}
	entry := bucketMap[key]
	if entry == nil {
		return 60
	}
	sec := int(math.Ceil(entry.resetAt.Sub(l.now()).Seconds()))
	if sec < 1 {
		return 1
	}
	return sec
}
