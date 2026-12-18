# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
go run ./cmd/vmhq-mcp                                          # run locally
go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp             # build binary
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp # static binary
go vet ./...                                                   # static analysis
go test -race -count=1 ./...                                   # run full test suite with race detector
```

Correctness gates are `go vet ./...`, `go test -race -count=1 ./...`, and `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp`.

CI runs `go vet`, `go test -race`, and `go build` before building Docker images:
- `.github/workflows/docker.yml` (GitHub only) builds `linux/amd64` and `linux/arm64` on native runners (no QEMU), pushes by digest, and merges one multi-arch manifest to `ghcr.io/vmhq/vmhq-mcp` on pushes to `main` (PRs build without pushing).
- `.github/workflows/zot.yml` (self-hosted Proxmox runner on `git.cafe`) builds and pushes the primary image to Zot (`registry.vmhq.cl/vmhq/vmhq-mcp`, the default in `docker-compose.yml`).
- `.forgejo/workflows/docker.yml` runs the same gates and builds/pushes `linux/amd64` to Forgejo (`git.vmhq.cl`).

## Architecture

The server is a **stateless Go HTTP server** (`net/http`) speaking MCP Streamable HTTP for protocol `2026-07-28` (per-request `_meta` version, no `initialize`) and, on the same endpoints, the legacy handshake revisions `2025-11-25` back to `2024-11-05`. It wraps personal self-hosted and cloud APIs (Miniflux, Karakeep, SearXNG, Proxmox, AdGuard Home, TelltaleDNS, NextDNS, plus optional Proxmox SSH) behind authenticated MCP endpoints (`/mcp` for admin, `/mcp/read` for read-only).

**Primary MCP request flow:**

```
HTTP client → /mcp or /mcp/read → body size guard → rate limit → Bearer or OAuth token + tier check → pre-built mcp.Server (admin|read) → services.CallService() / ssh.RunCommand() → upstream
```

The HTTP server also exposes `/health`, `/icon.svg`, RFC 9728/8414 OAuth discovery metadata, dynamic client registration, browser-bound PocketID authorization, token exchange/rotation/revocation, and admin-protected OpenAPI endpoints (`/openapi.json`, `/docs`).

### Package layout

- `cmd/vmhq-mcp/main.go` — Thin entrypoint: loads config, initializes OAuth store and rate limiter, starts `http.Server`, handles `SIGINT`/`SIGTERM` graceful shutdown.
- `internal/assets/` — Embedded `icon.svg` (`//go:embed`).
- `internal/config/` — Startup env parsing, validation, and security warnings (`Load()`, `LoadProxmoxSSHConfig()`, `ReadStaticTokenTier()`).
- `internal/endpoints/` — Endpoint-to-tier table (`/mcp` → `admin`, `/mcp/read` → `read`) and `StaticTokenOpens()`.
- `internal/env/` — Side-effect-free env parsers (`ReadPositiveInt`, `ReadNonNegativeInt`, `ReadBoolean`, `ReadCSV`).
- `internal/atomicfile/` — `WriteJSONAtomic()` owner-only `0600` atomic JSON writes.
- `internal/httpguards/` — 1 MiB request body caps (`RequestBodyTooLarge`, `ReadStreamCapped`, `ReadBodyTextCapped`).
- `internal/logger/` — Structured JSON logging controlled by `MCP_LOG_LEVEL`.
- `internal/ratelimit/` — In-memory per-IP fixed-window rate limits (`oauth_*`, `mcp`, `mcp_auth_failure`) with `MCP_TRUST_PROXY`, `MCP_TRUSTED_IP_HEADER`, and socket IP fallback.
- `internal/fieldfilter/` — Dotted-path JSON `fields` projection with prototype-pollution segment blocking and Miniflux `{ total, entries }` awareness.
- `internal/services/` — `types.go`, declarative `registry.go` (`IsPrivateHost`, `FromRegistryEntry`), `catalog.go` (`APICatalogs`), and hardened HTTP upstream client (`client.go`, `url.go`, `headers.go`, `request.go`, `response.go`) (`CallService`, blocked/read-tier headers, manual same-origin redirects max 3 hops, 10 MiB response cap, per-service `InsecureTLS`).
- `internal/openapi/` — OpenAPI 3.0.3 spec generation and SRI-pinned Swagger UI (`SwaggerUICSP`).
- `internal/ssh/` — `golang.org/x/crypto/ssh` Proxmox node/LXC execution (`client.go`, `credentials.go`, `handshake.go`, `output.go`), shell quoting & redaction (`shell.go`), detached background jobs (`jobs.go`), fail-closed TOFU host-key pinning (`knownhosts.go`), and types (`types.go`).
- `internal/oauth/` — OAuth 2.1 bridge + PocketID OIDC/JWKS client (`github.com/go-jose/go-jose/v4`): `state.go`, `persistence.go`, `metadata.go`, `authorize.go`, `tokens.go`, `pocketid.go`, `redirecturi.go`, `adminclients.go`, `sessions.go`, `views.go`, `shared.go`, and SSRF-guarded Client ID Metadata Document fetching (`cimd.go`).
- `internal/mcp/` — Stateless MCP Streamable HTTP JSON-RPC 2.0 server (`server.go`), dual-era protocol handling — versions, `_meta`, `Mcp-*` header validation (`protocol.go`), tool registration (`tools.go`), shared arguments and schemas (`tools_args.go`, `tools_schema.go`), handlers (`tools_service.go`, `tools_sessions.go`, `tools_ssh.go`, `tools_status.go`), read-tier endpoint & URL allowlist (`readpolicy.go`), and response helpers (`shared.go`).
- `internal/server/` — HTTP server construction and dispatch (`server.go`), request guards and rate limits (`middleware.go`), tier authentication (`auth.go`), public, OAuth, documentation and MCP handlers (`routes_*.go`).

## Adding a new service

1. Add a `ServiceID` constant in `internal/services/types.go`.
2. Add a declarative `RegistryEntry` in `internal/services/registry.go`.
3. Add an `APICatalog` entry to `APICatalogs` in `internal/services/catalog.go` (mark state-changing or sensitive endpoints `Destructive: true`).
4. Update `.env.example` and `README.md`.
5. Add or update tests in `internal/services/services_test.go` and `internal/mcp/mcp_test.go`.

<!-- rtk-instructions v2 -->
# RTK (Rust Token Killer) - Token-Optimized Commands

## Golden Rule

**Always prefix commands with `rtk`**. If RTK has a dedicated filter, it uses it. If not, it passes through unchanged. This means RTK is always safe to use.
<!-- /rtk-instructions -->
