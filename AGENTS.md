# AGENTS.md

See also `CLAUDE.md` for architecture, package layout, request flow, and adding new services.

## Runtime

Go (`go.mod`, Go 1.27+). Static single-binary deployment with minimal dependencies (`golang.org/x/crypto/ssh` and `github.com/go-jose/go-jose/v4`).

```bash
go run ./cmd/vmhq-mcp                                       # run locally
go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp          # build binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp # static Linux binary
go vet ./...                                                # static analysis
go test -race -count=1 ./...                                # full test suite with race detector
```

Correctness gates are `go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0 go build ./cmd/vmhq-mcp`. The test suite lives alongside each package under `internal/*/*_test.go` and covers HTTP routing, security headers, body-size guards, tier access, MCP tools and read-tier regressions, OAuth (registration, browser-bound authorize/callback, token rotation/revocation, identity/subjects, redirect URIs, HTML views, PocketID OIDC/JWKS), rate limiting, config, service registry, service client, SSH client (including an in-process SSH server), field projection, and atomic JSON writes.

## Services & Auth modes

Included services (`internal/services/registry.go`): `miniflux`, `karakeep`, `searxng`, `proxmox`, `adguard`, `telltaledns`, `nextdns` (plus optional Proxmox SSH tools).

| type | behavior |
|------|----------|
| `bearer` | `Authorization: Bearer ***` |
| `header` | Custom header name (e.g., `X-Auth-Token`) |
| `static` | Fixed header name/value pair built at startup (used by Proxmox `PVEAPIToken=` and AdGuard Home `Basic`) |
| `none` | No auth header added |

Miniflux auth mode is controlled by `MINIFLUX_AUTH_MODE`:
- `x-auth-token` (default) → `X-Auth-Token` header
- `bearer` → standard `Authorization: Bearer ***` header

## Environment variables

Only `MCP_ACCESS_TOKEN` (minimum 32 characters) is required at startup — unless `MCP_STATIC_TOKEN_TIER=off`, in which case it is optional. `MCP_PUBLIC_URL` is also required once PocketID is configured, because issued tokens are bound to `<MCP_PUBLIC_URL>/mcp` or `/mcp/read`. `MCP_STATIC_TOKEN_TIER` (`read` default, `admin`, `off`) controls which endpoints the static token opens (`/openapi.json` and `/docs` count as admin). All other env vars are optional. `MCP_PORT` sets the listen port (default `3010`).

A service is silently **disabled** when its `*_BASE_URL` is empty/unset or when its `<SERVICE>_ENABLED` flag is falsy (`false`/`0`/`no`/`off`; `PROXMOX_SSH_ENABLED` does the same for Proxmox SSH). Disabled services are not exposed anywhere in the MCP (no tools registered, omitted from `vmhq_status`, `vmhq_find_operation`, and `/openapi.json`). Boolean flags share `env.ReadBoolean()` in `internal/env/env.go` and fail on invalid values. Service tokens are read lazily at request time from the environment — missing tokens produce a normalized `missing_upstream_credentials` tool error instead of crashing.

`PROXMOX_INSECURE_TLS=true` and `TELLTALEDNS_INSECURE_TLS=true` disable TLS certificate verification for that upstream only (via a dedicated `http.Transport` with `InsecureSkipVerify: true`), and fail at startup if the base URL points at a public host (`services.IsPrivateHost()`).

Read-tier upstream credentials (`ReadAuth`) let the upstream itself enforce read-only access on `/mcp/read`:
- Proxmox: `PROXMOX_READ_TOKEN_ID` / `PROXMOX_READ_TOKEN_SECRET` (for a `PVEAuditor` token)
- TelltaleDNS: `TELLTALEDNS_READ_TOKEN` (for a `read`-scoped viewer token)

### Proxmox SSH

`PROXMOX_SSH_HOST` enables SSH shell tools for the Proxmox node (`proxmox_lxc_list`, `proxmox_lxc_exec`, `proxmox_node_exec`, `proxmox_job_status`), implemented in `internal/ssh/` on top of `golang.org/x/crypto/ssh`.

`internal/server/server.go` pre-builds two `mcp.Server` instances (`admin` for `/mcp`, `read` for `/mcp/read`). On the read tier, `proxmox_lxc_exec`, `proxmox_node_exec`, and `vmhq_sessions` are never registered, and HTTP service tools are restricted to catalogued non-destructive GET routes checked by `mcp.IsReadOnlyEndpoint()` and `mcp.IsReadOnlyURL()` (including redirect hops and requiring Miniflux `fetch-content`'s `update_content` parameter to be absent or `false`).

Credentials (`PROXMOX_SSH_KEY`, `PROXMOX_SSH_KEY_PATH`, `PROXMOX_SSH_KEY_PASSPHRASE`, `PROXMOX_SSH_PASSWORD`) are read lazily at call time. `config.LoadProxmoxSSHConfig()` fails at startup when a public host has no `PROXMOX_SSH_HOST_FINGERPRINT` (reusing `IsPrivateHost()`, plus single-label local hostnames). Private hosts use fail-closed TOFU pinned atomically (`0600`) to `PROXMOX_SSH_KNOWN_HOSTS_PATH` (default `./data/proxmox-known-hosts.json`), refusing changed keys with `ssh_host_key_mismatch` and unreadable/corrupt/unwritable stores with `ssh_host_key_store_failed`. Commands are single-quoted via `ssh.ShellQuote()`, shells validated by `ssh.IsAllowedShell()`, job IDs validated against `ssh.JobIDPattern`, and logged commands redacted/truncated (200 chars) via `ssh.RedactCommand()`.

## OAuth, rate limiting, and security headers

`internal/oauth/` implements the OAuth 2.1 bridge: RFC 9728 protected-resource metadata, RFC 8414 authorization-server metadata, public DCR (`/oauth/register`, capped at 200 clients with oldest-idle eviction), browser-bound interactive authorization (`GET/POST /oauth/authorize` + `GET /oauth/callback`, `HttpOnly` `SameSite=Lax` cookie + `Origin` check + memory-only `pendingAuth` capped at 100 total / 3 per client), PKCE S256, rotating refresh tokens with reuse detection (`revokeFamily`) and 90d hard `familyExpiresAt` cap, PocketID OIDC discovery + JWKS JWT verification (`github.com/go-jose/go-jose/v4`), and atomic `0600` persistence to `MCP_OAUTH_STATE_PATH` (default `./data/oauth-state.json`, wire-compatible with the legacy TS `[key, value]` JSON format).

`internal/server/server.go` handles all HTTP routes, applies security headers (`HSTS` on HTTPS `MCP_PUBLIC_URL`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `X-Permitted-Cross-Domain-Policies`), enforces 1 MiB request body caps, per-IP rate limits (`internal/ratelimit/`), admin-authenticated `/openapi.json` and `/docs` (`SWAGGER_UI_CSP`), and optional DNS-rebinding protection via `MCP_ALLOWED_HOSTS`.

## Docker & CI

- Primary image (`docker-compose.yml`, default `VMHQ_MCP_IMAGE`): `registry.vmhq.cl/vmhq/vmhq-mcp:latest`, published to Zot via `.github/workflows/zot.yml`.
- Mirror image: `ghcr.io/vmhq/vmhq-mcp`, built for `linux/amd64` and `linux/arm64` on native runners by `.github/workflows/docker.yml`. `.forgejo/workflows/docker.yml` builds/pushes to Forgejo (`git.vmhq.cl`).
- `Dockerfile` uses a multi-stage `golang:1.27-alpine` → `scratch` build producing a static binary (`CGO_ENABLED=0`), CA certs, non-root user `app`, `/app/data`, and `GOMEMLIMIT=64MiB`.
- `docker-compose.yml` binds `${HOST_BIND:-127.0.0.1}:${HOST_PORT:-3010}:${MCP_PORT:-3010}` and mounts `vmhq-mcp-data:/app/data`.

## Code conventions

- Keep side-effect-free utilities isolated: `internal/env`, `internal/atomicfile`, `internal/httpguards`, `internal/fieldfilter`, `internal/endpoints`, `internal/logger`.
- `cmd/vmhq-mcp/main.go` is the thin server entrypoint; HTTP routing and middleware live in `internal/server/server.go` so routes stay testable in-process with `httptest`.
- `internal/mcp` never imports `internal/oauth` — session listing/revocation is injected via `mcp.SessionStore`.
- `internal/services/catalog.go` (`APICatalogs`) is the single runtime source for `*_api_reference`, `*_operation`, `vmhq_find_operation`, read-tier URL allowlists, and `/openapi.json`.
