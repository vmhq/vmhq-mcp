# AGENTS.md

See also `CLAUDE.md` for architecture, module layout, request flow, and adding new services.

## Runtime

Bun only. There is no Node.js fallback, no `npm`, no `npx`. All scripts use `bun`.

```bash
bun install       # frozen lockfile via bun.lock
bun run dev       # bun --watch src/index.ts (hot reload)
bun run start     # bun src/index.ts (production)
bun run typecheck # tsc --noEmit (no compilation output)
bun audit         # dependency vulnerability audit
bun test          # bun test
```

The `build` script is a misnomer — it only type-checks (`tsc --noEmit`). There is no compilation step and no `dist/` directory; Bun runs `.ts` files directly from `src/`.

Correctness gates are `bun run typecheck`, `bun audit`, and `bun test`. Transitive dependency advisories are pinned away via `overrides` in `package.json`. The test suite under `tests/` covers HTTP routing, security headers, body-size guards, tier access, MCP tools, OAuth (registration, browser-bound authorize/callback, token rotation/revocation, identity/subjects, redirect URIs, HTML views), security regressions, rate limiting, config, service registry, service client, SSH client, and atomic JSON writes. CI runs typecheck, audit, and tests before building Docker images.

## Services & Auth modes

Included services (`src/serviceRegistry.ts`): `miniflux`, `karakeep`, `searxng`, `proxmox`, `adguard`, `telltaledns` (plus optional Proxmox SSH tools).

| type | behavior |
|------|----------|
| `bearer` | `Authorization: Bearer ***` |
| `header` | Custom header name (e.g., `X-Auth-Token`) |
| `prefixed` | `Authorization: ***` (prefix + token from env) |
| `static` | Fixed header name/value pair built at startup (used by Proxmox `PVEAPIToken=` and AdGuard Home `Basic`) |
| `none` | No auth header added |

Miniflux auth mode is controlled by `MINIFLUX_AUTH_MODE`:
- `x-auth-token` (default) → `X-Auth-Token` header
- `bearer` → standard `Authorization: Bearer ***` header

## Environment variables

Only `MCP_ACCESS_TOKEN` (minimum 32 characters) is required at startup — unless `MCP_STATIC_TOKEN_TIER=off`, in which case it is optional. `MCP_PUBLIC_URL` is also required once PocketID is configured, because issued tokens are bound to `<MCP_PUBLIC_URL>/mcp` or `/mcp/read`. `MCP_STATIC_TOKEN_TIER` (`read` default, `admin`, `off`) controls which endpoints the static token opens (`/openapi.json` and `/docs` count as admin). All other env vars are optional. `MCP_PORT` sets the listen port (default `3010`).

A service is silently **disabled** when its `*_BASE_URL` is empty/unset or when its `<SERVICE>_ENABLED` flag is falsy (`false`/`0`/`no`/`off`; `PROXMOX_SSH_ENABLED` does the same for Proxmox SSH). Disabled services are not exposed anywhere in the MCP (no tools registered, omitted from `vmhq_status`, `vmhq_find_operation`, and `/openapi.json`). Invalid values for `*_ENABLED` throw at startup. Registry entries with `enabledWhenEnv` are disabled unless that env var is present. Service tokens are read lazily at request time from `process.env` — missing tokens produce a normalized `missing_upstream_credentials` tool error instead of crashing.

`PROXMOX_INSECURE_TLS=true` and `TELLTALEDNS_INSECURE_TLS=true` disable TLS certificate verification for that upstream only (for self-signed certs on local networks). Both are resolved declaratively via `insecureTlsEnv` in `serviceRegistry.ts` and applied as a per-request `tls: { rejectUnauthorized: false }` option on that service's `fetch`, so every other upstream keeps verifying normally (unlike process-wide `NODE_TLS_REJECT_UNAUTHORIZED=0`). `readInsecureTls()` throws at startup if the flag is set while the base URL points at a public host, as checked by `isPrivateHost()`.

Read-tier upstream credentials (`readAuth`) let the upstream itself enforce read-only access on `/mcp/read`:
- Proxmox: `PROXMOX_READ_TOKEN_ID` / `PROXMOX_READ_TOKEN_SECRET` (for a `PVEAuditor` token)
- TelltaleDNS: `TELLTALEDNS_READ_TOKEN` (for a `read`-scoped viewer token)

### Proxmox SSH

`PROXMOX_SSH_HOST` enables SSH shell tools for the Proxmox node (`proxmox_lxc_list`, `proxmox_lxc_exec`, `proxmox_node_exec`, `proxmox_job_status`), implemented in `src/sshClient.ts` + `src/ssh/` on top of `ssh2`. This is the one upstream that is not HTTP: the Proxmox REST API has no exec endpoint for LXC containers, so commands run inside a container go over SSH via `pct exec`.

`createMcpServer()` takes a `ToolTier` (`"admin"` | `"read"`): `src/server.ts` maps `/mcp` to `"admin"` and `/mcp/read` to `"read"` via `MCP_ENDPOINTS` (`src/mcpEndpoints.ts`). On the read tier, `proxmox_lxc_exec` and `proxmox_node_exec` are never registered, and HTTP service tools are restricted to catalogued non-destructive GET routes checked by `isReadOnlyEndpoint()` and `isReadOnlyUrl()` (including redirect hops and requiring Miniflux `fetch-content`'s `update_content` parameter to be absent or `false`).

The exec tools expose an unrestricted remote shell by design — the SSH credential is the security boundary, not the tool surface. Credentials (`PROXMOX_SSH_KEY`, `PROXMOX_SSH_KEY_PATH`, `PROXMOX_SSH_KEY_PASSPHRASE`, `PROXMOX_SSH_PASSWORD`) are read lazily at request time so a missing key produces `missing_upstream_credentials`. `loadProxmoxSshConfig()` throws at startup when a public host has no `PROXMOX_SSH_HOST_FINGERPRINT` (reusing `isPrivateHost()`, plus single-label local hostnames). `PROXMOX_SSH_ALLOWED_VMIDS` optionally restricts reachable containers; `PROXMOX_SSH_SUDO=true` wraps commands in `sudo -n /bin/sh -c`; `PROXMOX_SSH_TIMEOUT_MS` (default `120000`) and `PROXMOX_SSH_MAX_OUTPUT` (default `30000`) bound each call.

Both exec tools accept `background: true`, detaching the command (`setsid`, falling back to `nohup`) and returning a `jobId` immediately so long maintenance tasks don't hit MCP client timeouts. `backgroundScript()` writes `.pid`, `.log`, and `.status` files under `PROXMOX_SSH_JOB_DIR` (default `/var/log/vmhq-mcp`) and runs the command in a subshell so an `exit` still records status; `proxmox_job_status` reads them back as `starting` / `running` / `finished` / `orphaned` / `not_found`. Files age out after `PROXMOX_SSH_JOB_RETENTION_DAYS` (default `30`, `0` disables) via `jobPurgeCommand()` on each launch. Job IDs are validated against `JOB_ID_PATTERN`. Commands built for `pct exec` are single-quoted via `shellQuote()`, and `PROXMOX_SSH_CONTAINER_SHELL` / per-call `shell` are restricted to plain absolute paths by `isAllowedShell()` / `assertShellAllowed()` / `resolveShell()`.

`src/sshKnownHosts.ts` pins the node's SSH host key on first use when `PROXMOX_SSH_HOST_FINGERPRINT` is unset, writing atomically at `0600` (via `writeJsonAtomic`) to `PROXMOX_SSH_KNOWN_HOSTS_PATH` (default `./data/proxmox-known-hosts.json`) and refusing a changed key with `ssh_host_key_mismatch`. Verification fails closed: only `ENOENT` permits enrollment, while an unreadable, corrupt, or unwritable store blocks the connection before exec with `ssh_host_key_store_failed`. An explicit fingerprint always wins. `redactCommand()` masks known secret shapes and truncates to 200 characters before commands reach the `ssh_exec_started` / `ssh_exec_finished` / `ssh_exec_failed` logs.

## OAuth, rate limiting, and security headers

`src/oauth.ts` (implementation under `src/oauth/`) makes the server an OAuth 2.1 bridge: it serves RFC 9728 protected-resource metadata, RFC 8414 authorization-server metadata, public dynamic client registration (`/oauth/register`, capped at `MAX_REGISTERED_CLIENTS = 200` with idle eviction via `reserveClientSlot()`), authorization-code + PKCE (S256), rotating refresh tokens, and token revocation, while delegating human login to PocketID OIDC (`src/oauth/pocketid.ts`).

Interactive authorization is browser-bound:
1. `GET /oauth/authorize` validates client, redirect URI, PKCE, resource, and admin-client pinning, creates an in-memory unapproved transaction (`pendingAuth`, 10 min TTL, capped at 100 total / 3 per client via `admitPendingAuth()`), sets an `HttpOnly`, `SameSite=Lax` (`Secure` on HTTPS) cookie, and renders a consent page showing only the client name and redirect destination (never server capabilities).
2. `POST /oauth/authorize` requires the same-origin `Origin` header and the per-transaction browser cookie before 303-redirecting to PocketID.
3. `GET /oauth/callback` requires that same cookie and prior approval, exchanges the PocketID code (with `redirect: "error"` and `PROVIDER_TIMEOUT_MS` = 10 s), verifies the `id_token` via JWKS, enforces `MCP_ALLOWED_SUBJECTS`, and issues the single-use MCP authorization code (5 min TTL).

PocketID is configured via `POCKETID_ISSUER`, `POCKETID_CLIENT_ID`, and `POCKETID_CLIENT_SECRET` (optional `POCKETID_SCOPES`, default `openid profile email`); all three must be set together (`POCKETID_ISSUER` must use `https:` for public hosts). Discovery enforces exact issuer matching, HTTPS endpoints (HTTP allowed only on the same origin as an HTTP private issuer), and no embedded credentials. Register `<MCP_PUBLIC_URL>/oauth/callback` as the OIDC client redirect URI.

Because registration is public:
- `MCP_ALLOWED_REDIRECT_HOSTS` restricts which hosts may receive authorization codes (`isAllowedRedirectTarget()`, enforced at registration and re-checked at `/oauth/authorize`; loopback and private-use schemes always pass; unset logs `oauth_redirect_allowlist_not_configured`).
- `MCP_ADMIN_CLIENT_IDS` pins which clients may obtain or use `/mcp` admin tokens (unset logs `oauth_admin_clients_not_pinned`; pinned clients are never pruned or evicted).
- `MCP_ALLOWED_SUBJECTS` restricts who may sign in (re-checked on every request and refresh; emails match only when `email_verified: true`; prefer OIDC `sub` from `vmhq_sessions`).

Every token is bound to `<MCP_PUBLIC_URL>/mcp` or `/mcp/read` (no `resource` defaults to `/mcp/read`; foreign resources are refused; persisted unbound tokens count as `/mcp/read`). Tokens without an identity are rejected by `verifyAccessToken()`. Verified identities are logged as `actor` (`static-token` for `MCP_ACCESS_TOKEN`). Access tokens default to 24h (`MCP_OAUTH_TOKEN_TTL_S`), refresh tokens to 30d (`MCP_OAUTH_REFRESH_TTL_S`) with rotation on every use (replay revokes the whole family via `revokeFamily()`), and sessions have a hard 90d cap (`MCP_OAUTH_SESSION_MAX_S`, `familyExpiresAt`). `vmhq_sessions` (admin tier) lists and revokes sessions. Clients, codes, access-token SHA-256 hashes, refresh tokens, and consumed-refresh records persist atomically (`0600`) to `MCP_OAUTH_STATE_PATH` (default `./data/oauth-state.json`); `pendingAuth` stays in memory only.

`src/server.ts` handles all HTTP routes, wraps responses with security headers, enforces a 1 MiB body limit (`MAX_REQUEST_BODY_BYTES`, also set on `Bun.serve.maxRequestBodySize`), exposes `/health`, `/icon.svg`, OAuth routes, `/mcp`, `/mcp/read`, and admin-authenticated `/openapi.json` and `/docs` (with `SWAGGER_UI_CSP`). `/mcp` preflights emit no `Access-Control-Allow-Origin` when `MCP_CORS_ORIGIN` is unset (OAuth discovery/endpoints keep `*`). `MCP_ALLOWED_HOSTS` optionally turns on MCP transport DNS-rebinding protection (with `allowedOrigins` from `MCP_PUBLIC_URL`).

`src/rateLimit.ts` applies in-memory per-IP limits to OAuth endpoints (`/oauth/callback` shares `oauth_authorize`), `/mcp`, and a separate `mcp_auth_failure` bucket (10/min per IP). Pin the single reverse-proxy header via `MCP_TRUSTED_IP_HEADER` (`cf-connecting-ip`, `x-real-ip`, or `x-forwarded-for`); leaving it unset with `MCP_TRUST_PROXY=true` falls back to consulting all three and logs `rate_limit_proxy_header_not_pinned`. Set `MCP_TRUST_PROXY=false` when directly exposed; absent trusted headers fall back to the real socket IP (`server.requestIP(req)`).

`callService()` blocks dangerous caller headers (`BLOCKED_REQUEST_HEADERS`, `x-forwarded-*`), restricts the read tier to `READ_TIER_HEADERS`, caps upstream response bodies at 10 MiB (`MAX_UPSTREAM_BODY_BYTES`), and follows redirects manually (`redirect: "manual"`, GET only, max 3 hops), refusing cross-origin hops with `upstream_redirect_blocked` and enforcing `isReadOnlyUrl()` on read-tier hops.

`MCP_PORT` (default `3010`), `MCP_CORS_ORIGIN`, `MCP_UPSTREAM_TIMEOUT_MS` (default `30000`), `MCP_LOG_LEVEL` (default `info`), `MCP_PUBLIC_URL`, and `MCP_ICON_URL` tune runtime behavior.

## Docker & CI

- Primary image (`docker-compose.yml`, default `VMHQ_MCP_IMAGE`): `registry.vmhq.cl/vmhq/vmhq-mcp:latest`, published to Zot via `.github/workflows/zot.yml` (self-hosted Proxmox runner on `git.cafe`).
- Mirror image: `ghcr.io/vmhq/vmhq-mcp`, built for `linux/amd64` and `linux/arm64` on native runners (no QEMU) and merged into a multi-arch manifest by `.github/workflows/docker.yml` (runs on GitHub only; pushes on `main`, PRs build without pushing). `.forgejo/workflows/docker.yml` also exists for Forgejo (`git.vmhq.cl`).
- `Dockerfile` uses digest-pinned `oven/bun:1.3-alpine`, runs `bun install --frozen-lockfile --production`, copies `src/`, and runs `bun src/index.ts` as non-root user `app`.
- `docker-compose.yml` binds `${HOST_BIND:-127.0.0.1}:${HOST_PORT:-3010}:${MCP_PORT:-3010}` and mounts `vmhq-mcp-data:/app/data`.

## Code conventions

- All imports use `.js` extensions (Bun/NodeNext resolution).
- Keep side-effect-free helpers out of stateful modules: `src/env.ts` for env parsing, `src/atomicFile.ts` for atomic `0600` JSON writes, `src/httpGuards.ts` for body/stream caps, `src/oauth/adminClients.ts` for admin client IDs, `src/ssh/types.ts` for SSH types.
- `src/index.ts` is the thin Bun server entrypoint; HTTP routing and middleware live in `src/server.ts` (`createFetchHandler`) so routes stay testable in-process.
- `src/services.ts` defines `ServiceId`, `ServiceAuth`, and `ServiceDefinition` — every service addition touches this file.
- `src/serviceRegistry.ts` declares service metadata in `SERVICE_REGISTRY` (including `enabledEnv`, `readAuth`, `insecureTlsEnv`, `pingPath`); `src/config.ts` maps entries to `ServiceDefinition[]` and skips disabled/unconfigured services.
- `src/apiCatalog.ts` exports `API_CATALOGS: Record<ServiceId, ApiCatalog>` — the single runtime source for `*_api_reference`, `*_operation`, `vmhq_find_operation`, read-tier URL allowlists, and `/openapi.json`.
- `src/mcp.ts` assembles tools from `src/mcp/` (`shared.ts`, `readPolicy.ts`, `statusTools.ts`, `serviceTools.ts`, `proxmoxSshTools.ts`). Never import `src/oauth.ts` from `src/mcp.ts` — inject `SessionStore` via `CreateMcpServerOptions.sessions`.
- `src/oauth.ts`, `src/rateLimit.ts`, and `src/logger.ts` are active runtime modules; keep docs and tests aligned when changing auth, request limits, or structured logging.
- `src/openapi.ts` generates OpenAPI 3.0.3 (`generateOpenApiSpec`) and Swagger UI HTML (`renderSwaggerUI` + `SWAGGER_UI_CSP`); both `/openapi.json` and `/docs` require admin-tier authentication.
- Response body parsing in `src/serviceClient.ts` returns `null` for empty bodies, parsed JSON for `application/json` / `+json`, and raw text otherwise; `src/fieldFilter.ts` handles dotted-path `fields` projection and `src/multipart.ts` handles `{ _multipart: true }` uploads.
