# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
bun install          # install dependencies (frozen lockfile via bun.lock)
bun run dev          # start with watch mode (auto-reload)
bun run start        # start without watch
bun run typecheck    # type-check with tsc --noEmit (no compilation output)
bun audit            # check dependency advisories
bun test             # run the Bun test suite
```

Correctness gates are `bun run typecheck`, `bun audit`, and `bun test`. There is no compilation step (`build` only runs `tsc --noEmit`). The test suite lives under `tests/` (18 test files + `tests/helpers/oauthHarness.ts`) and covers HTTP routing (`server.test.ts`), security headers, body/stream guards, tier access, MCP tool registration and read policy, OAuth (registration, browser-bound authorize/callback, token rotation/revocation, identity/subjects, redirect URIs, HTML views), security regressions, rate limiting, config, service registry, service client, SSH client, and atomic JSON writes.

CI runs `bun install --frozen-lockfile`, `bun run typecheck`, `bun audit`, and `bun test` before building Docker images:
- `.github/workflows/docker.yml` (GitHub only) builds `linux/amd64` and `linux/arm64` on native runners (no QEMU), pushes by digest, and merges one multi-arch manifest to `ghcr.io/vmhq/vmhq-mcp` on pushes to `main` (PRs build without pushing).
- `.github/workflows/zot.yml` (self-hosted Proxmox runner on `git.cafe`) builds and pushes the primary image to Zot (`registry.vmhq.cl/vmhq/vmhq-mcp`, the default in `docker-compose.yml`).
- `.forgejo/workflows/docker.yml` runs the same gates and builds/pushes `linux/amd64` to Forgejo (`git.vmhq.cl`).

## Architecture

The server is a **stateless Bun HTTP server** that wraps personal self-hosted APIs (Miniflux, Karakeep, SearXNG, Proxmox, AdGuard Home, TelltaleDNS, plus optional Proxmox SSH) behind authenticated MCP endpoints (`/mcp` for admin, `/mcp/read` for read-only).

**Primary MCP request flow:**

```
HTTP client → /mcp or /mcp/read → body size guard → rate limit → Bearer or OAuth token + tier check → McpServer (per-request) → callService() / runSshCommand() → upstream
```

The HTTP server also exposes `/health`, `/icon.svg`, RFC 9728/8414 OAuth discovery metadata, dynamic client registration, browser-bound PocketID authorization, token exchange/rotation/revocation, and admin-protected OpenAPI endpoints (`/openapi.json`, `/docs`).

### Core HTTP & Runtime

- `src/index.ts` — Thin Bun runtime entrypoint. Calls `loadConfig()`, loads `src/assets/icon.svg`, builds the handler via `createFetchHandler()`, starts `Bun.serve` with `maxRequestBodySize: MAX_REQUEST_BODY_BYTES` (1 MiB) and real socket IP forwarding (`server.requestIP(req)`), and handles `SIGINT`/`SIGTERM`.
- `src/server.ts` — Pure HTTP request handler factory (`createFetchHandler(config, { iconSvg })`), kept separate from `index.ts` so tests can exercise every route, header, CORS preflight, and auth tier in-process without binding a port. Routes `/health`, `/icon.svg`, OAuth discovery/endpoints, `/mcp`, `/mcp/read`, `/openapi.json`, and `/docs`. Creates a fresh `McpServer` + `WebStandardStreamableHTTPServerTransport` pair per MCP request, wraps all responses with common security headers (`HSTS` on HTTPS `MCP_PUBLIC_URL`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `X-Permitted-Cross-Domain-Policies`), enforces `MCP_ALLOWED_HOSTS` DNS-rebinding protection when configured, and applies per-IP rate limits (including the narrower `mcp_auth_failure` bucket).
- `src/mcpEndpoints.ts` — Shared endpoint-to-tier table (`MCP_ENDPOINTS`: `/mcp` → `"admin"`, `/mcp/read` → `"read"`), `ToolTier`, `StaticTokenTier` (`"admin"` | `"read"` | `"off"`), and `staticTokenOpens()`.
- `src/config.ts` — `loadConfig()`, `loadProxmoxSshConfig()`, `readStaticTokenTier()`. Validates required vars (`MCP_ACCESS_TOKEN` ≥ 32 chars unless `MCP_STATIC_TOKEN_TIER=off`; `MCP_PUBLIC_URL` when PocketID is configured), maps `SERVICE_REGISTRY` to enabled `ServiceDefinition[]`, validates `POCKETID_ISSUER` HTTPS policy, SSH host-fingerprint/shell rules, and emits startup security warnings.
- `src/env.ts` — Side-effect-free env parsers (`readPositiveNumberEnv`, `readNonNegativeNumberEnv`, `readCsvEnv`).
- `src/atomicFile.ts` — `writeJsonAtomic()` atomic JSON persistence with owner-only `0600` permissions (shared by OAuth state and SSH known-hosts).
- `src/httpGuards.ts` — `MAX_REQUEST_BODY_BYTES` (1 MiB), `requestBodyTooLarge()`, `RequestBodyTooLargeError`, `readStreamTextCapped()`, and `readBodyTextCapped()`.
- `src/rateLimit.ts` — In-memory per-IP rate limits (`oauth_authorize`, `oauth_register`, `oauth_token`, `oauth_revoke`, `mcp`, `mcp_auth_failure`) with `MCP_TRUST_PROXY`, `MCP_TRUSTED_IP_HEADER`, and socket IP fallback.
- `src/logger.ts` — Structured JSON runtime logging controlled by `MCP_LOG_LEVEL` (`silent`, `error`, `info`, `debug`).

### MCP Server (`src/mcp.ts` + `src/mcp/`)

- `src/mcp.ts` — `createMcpServer()` entrypoint and public re-exports (`isReadOnlyEndpoint`, `isReadOnlyUrl`, `operationBody`, `ToolTier`, `RequestContext`, `SessionStore`). Defaults `tier` to `"admin"` so an omitted tier cannot silently widen access; injects `SessionStore` via options so `mcp.ts` never imports `oauth.ts`.
- `src/mcp/shared.ts` — Shared Zod input schemas, `RequestContext`, `SessionStore`, and response helpers (`textResult`, `errorResult`, `readTierRefusal`, `maxLength` truncation).
- `src/mcp/readPolicy.ts` — Read-tier enforcement: `isReadOnlyEndpoint()` (`GET` and not `destructive` in the catalog) and `isReadOnlyUrl()` (precompiled per-`(service.id, baseUrl)` regex allowlist of catalogued safe GET paths, rejects ambiguous escapes/separators, and requires Miniflux `/fetch-content` `update_content` to be absent or `false`). Applied to `*_operation`, `*_request`, and every redirect hop.
- `src/mcp/statusTools.ts` — Registers `vmhq_status` (always available, reports active tier, supports `ping: true` with 3 s timeout across enabled HTTP services and Proxmox SSH), `vmhq_find_operation` (cross-service keyword/method search filtered by tier), and admin-tier `vmhq_sessions` (lists and revokes active OAuth sessions).
- `src/mcp/serviceTools.ts` — Registers three tools per enabled service (`*_api_reference`, `*_operation`, `*_request`, derived from `service.id`), merges `defaultBody` via `operationBody()`, and passes `readOnly: true` + `allowUrl` on the read tier.
- `src/mcp/proxmoxSshTools.ts` — When `PROXMOX_SSH_HOST` is configured (and `PROXMOX_SSH_ENABLED` is not false), registers `proxmox_lxc_list` and `proxmox_job_status` on both tiers, and `proxmox_lxc_exec` / `proxmox_node_exec` on the admin tier only.

### OAuth Bridge (`src/oauth.ts` + `src/oauth/`)

- `src/oauth.ts` — Barrel re-exporting the OAuth 2.1 bridge implementation (importing loads persisted state and starts the hourly prune interval). The server stays the authorization server toward MCP clients while delegating human login to PocketID OIDC.
- `src/oauth/state.ts` — In-memory maps, SHA-256 token hashing, `constantTimeEqual`, `writeJsonAtomic`-backed disk persistence (`MCP_OAUTH_STATE_PATH`), TTLs, `admitPendingAuth()` (in-memory only, capped at 100 total / 3 per client, protecting pinned admin clients), `reserveClientSlot()` (`MAX_REGISTERED_CLIENTS = 200`, evicts idle clients oldest first), `revokeFamily()`, and periodic pruning.
- `src/oauth/metadata.ts` — RFC 9728 protected-resource metadata (`/.well-known/oauth-protected-resource[/path]`), RFC 8414 authorization-server metadata, 401 `WWW-Authenticate` challenge, and RFC 7591 public DCR (`/oauth/register`).
- `src/oauth/authorize.ts` — Browser-bound `GET /oauth/authorize` (creates unapproved transaction, sets `HttpOnly` `SameSite=Lax` cookie, renders consent), `POST /oauth/authorize` (checks same-origin `Origin` + cookie → 303 to PocketID), and `GET /oauth/callback` (checks cookie + approval, exchanges PocketID code, checks `MCP_ALLOWED_SUBJECTS`, issues single-use MCP code).
- `src/oauth/tokens.ts` — `POST /oauth/token` (`authorization_code` + rotating `refresh_token` with reuse detection and `familyExpiresAt` hard cap, `Cache-Control: no-store`), `POST /oauth/revoke` (whole-family revocation), and `verifyAccessToken()` / `isOAuthAccessToken()`.
- `src/oauth/pocketid.ts` — PocketID OIDC client: cached discovery with strict issuer matching, HTTPS/same-origin endpoint policy, no embedded credentials, `PROVIDER_TIMEOUT_MS` (10 s), `redirect: "error"` on token exchange, and JWKS-verified `id_token` via `jose`.
- `src/oauth/redirectUri.ts` — RFC 8252 redirect URI validation, loopback port-agnostic matching, and `MCP_ALLOWED_REDIRECT_HOSTS` allowlist (`isAllowedRedirectTarget()`).
- `src/oauth/adminClients.ts` — Side-effect-free `MCP_ADMIN_CLIENT_IDS` helpers (`adminClientIds()`, `isAdminClient()`).
- `src/oauth/sessions.ts` — Admin session inventory (`listSessions()`) and revocation (`revokeSessions()`).
- `src/oauth/views.ts` — Consent, error, and auto-redirect success HTML pages with strict CSP (consent page lists only client name + destination and adds the PocketID origin to `form-action` so Chrome follows the 303 redirect).
- `src/oauth/shared.ts` — Shared OAuth types, `OAUTH_CORS_HEADERS`, capped `parseFormOrJson()`, `ownResources()`, `resourceMatches()`, and `isAllowedSubject()`.

### Services, HTTP Client & OpenAPI

- `src/services.ts` — Types only: `ServiceId`, `ServiceAuth` (five auth modes), `ServiceDefinition`, `SERVICE_METHODS`, `ServiceRequestInput`.
- `src/serviceRegistry.ts` — Declarative `SERVICE_REGISTRY` (env vars, `enabledEnv`, `auth`, optional `readAuth`, `defaultPathPrefix`, `defaultPathParams`, `timeoutMs`, `pingPath`, `insecureTlsEnv`), plus `isEnvEnabled()`, `isPrivateHost()`, and `serviceFromRegistryEntry()`.
- `src/serviceClient.ts` — `callService()`, `buildUrl()`, `interpolatePath()`. Injects auth headers (using `readAuth` on the read tier when configured), blocks `BLOCKED_REQUEST_HEADERS` and `x-forwarded-*` (or allows only `READ_TIER_HEADERS` on the read tier), assembles headers case-insensitively so server credentials always win, caps upstream response bodies at 10 MiB (`MAX_UPSTREAM_BODY_BYTES`), follows redirects manually (`redirect: "manual"`, GET only, max 3 hops, refusing cross-origin hops with `upstream_redirect_blocked` and enforcing `allowUrl` per hop), applies per-service `insecureTls` and timeouts, logs structured events, and normalizes errors.
- `src/fieldFilter.ts` — Dotted-path JSON `fields` projection with prototype-pollution guards and Miniflux `{ total, entries }` awareness.
- `src/multipart.ts` — `{ _multipart: true }` detection and `FormData` builder (base64 or raw bytes).
- `src/apiCatalog.ts` — Static `API_CATALOGS: Record<ServiceId, ApiCatalog>`, `catalogFor()`, `endpointFor()`.
- `src/openapi.ts` — `generateOpenApiSpec()` (OpenAPI 3.0.3 for enabled services), `renderSwaggerUI()` (pinned SRI-checked Swagger UI), and `SWAGGER_UI_CSP`. Both `/openapi.json` and `/docs` require admin-tier auth.

### Proxmox SSH (`src/sshClient.ts` + `src/ssh/` + `src/sshKnownHosts.ts`)

- `src/sshClient.ts` — Per-call `ssh2` execution (`runSshCommand()`), lazy credential lookup, host key verification (explicit fingerprint or fail-closed TOFU), output capping, timeouts, audit logging with `redactCommand()`, and re-exports of `./ssh/*`.
- `src/ssh/types.ts` — Transport-free `ProxmoxSshConfig`, `SshErrorType`, and result types.
- `src/ssh/shell.ts` — `shellQuote()`, `isAllowedShell()`, `assertShellAllowed()`, `resolveShell()`, `redactCommand()`, `nodeCommand()`, `lxcCommand()`, `assertVmidAllowed()`, and `parsePctList()`.
- `src/ssh/jobs.ts` — Detached background jobs (`backgroundScript()`, `jobStatusScript()`, `parseJobStatus()`, `jobPurgeCommand()`, `jobPaths()`, `newJobId()`, `JOB_ID_PATTERN`).
- `src/sshKnownHosts.ts` — Fail-closed TOFU host-key store (`PROXMOX_SSH_KNOWN_HOSTS_PATH`, default `./data/proxmox-known-hosts.json`, written via `writeJsonAtomic()`).

## Adding a new service

1. Add `ServiceId` union member in `src/services.ts`.
2. Add a declarative entry in `SERVICE_REGISTRY` in `src/serviceRegistry.ts` (including `enabledEnv`, `auth`, optional `readAuth`, `pingPath`, and `insecureTlsEnv` if needed).
3. Add an `ApiCatalog` entry to `API_CATALOGS` in `src/apiCatalog.ts` (mark state-changing or sensitive endpoints `destructive: true` where appropriate so the read tier stays safe).
4. Update `.env.example` and `README.md`.
5. Add or update tests under `tests/` (`serviceRegistry.test.ts`, `serviceClient.test.ts`, `mcp.test.ts`, etc.).

The three service MCP tools (`*_api_reference`, `*_operation`, `*_request`), `vmhq_status`, `vmhq_find_operation`, read-tier URL allowlist, and `/openapi.json` pick up the new service automatically.

## Auth modes

| type | behavior |
|------|----------|
| `bearer` | `Authorization: Bearer <token>` |
| `header` | Custom header name (e.g., `X-Auth-Token`) |
| `prefixed` | `Authorization: <prefix><token>` |
| `static` | Fixed header name/value pair built at startup (Proxmox `PVEAPIToken=`, AdGuard Home `Basic`) |
| `none` | No auth header added |

## Environment variables & Security model

`MCP_ACCESS_TOKEN` (minimum 32 characters) is the only hard requirement to start (optional when `MCP_STATIC_TOKEN_TIER=off`). `MCP_PUBLIC_URL` is also required once PocketID is configured, because tokens are bound to `<MCP_PUBLIC_URL>/mcp` or `/mcp/read`. `MCP_STATIC_TOKEN_TIER` (`read` default, `admin`, `off`) controls which endpoints the static token opens (`/openapi.json` and `/docs` count as admin).

Service `*_BASE_URL` vars are optional; leaving one empty or setting `<SERVICE>_ENABLED=false` (and `PROXMOX_SSH_ENABLED=false` for SSH) disables that service so it is completely hidden from MCP tools, `vmhq_status`, `vmhq_find_operation`, and `/openapi.json`. Invalid boolean values for `*_ENABLED` throw at startup. Registry entries with `enabledWhenEnv` are disabled unless that env var is present. Service tokens are read lazily at request time — missing tokens return `missing_upstream_credentials`.

- **Per-service insecure TLS**: `PROXMOX_INSECURE_TLS=true` and `TELLTALEDNS_INSECURE_TLS=true` disable TLS verification for that service only (per-request `tls: { rejectUnauthorized: false }`), and throw at startup if the base URL points at a public host (`isPrivateHost()`).
- **Read-tier upstream credentials**: `PROXMOX_READ_TOKEN_ID` / `PROXMOX_READ_TOKEN_SECRET` (for a `PVEAuditor` token) and `TELLTALEDNS_READ_TOKEN` (for a `read`-scoped token) back `/mcp/read` so the upstream itself rejects writes.
- **Proxmox SSH**: `PROXMOX_SSH_HOST` enables `proxmox_lxc_list`, `proxmox_lxc_exec`, `proxmox_node_exec`, and `proxmox_job_status` (the two exec tools are registered on `/mcp` admin tier only). Credentials (`PROXMOX_SSH_KEY`, `PROXMOX_SSH_KEY_PATH`, `PROXMOX_SSH_KEY_PASSPHRASE`, `PROXMOX_SSH_PASSWORD`) are read lazily at call time. Public hosts require `PROXMOX_SSH_HOST_FINGERPRINT` at startup; private hosts use fail-closed TOFU in `PROXMOX_SSH_KNOWN_HOSTS_PATH` (default `./data/proxmox-known-hosts.json`, atomic `0600`), where unreadable/corrupt/unwritable stores fail with `ssh_host_key_store_failed`. `PROXMOX_SSH_ALLOWED_VMIDS`, `PROXMOX_SSH_SUDO`, `PROXMOX_SSH_CONTAINER_SHELL` (strictly validated absolute path), `PROXMOX_SSH_TIMEOUT_MS` (default `120000`), `PROXMOX_SSH_MAX_OUTPUT` (default `30000`), `PROXMOX_SSH_JOB_DIR` (default `/var/log/vmhq-mcp`), and `PROXMOX_SSH_JOB_RETENTION_DAYS` (default `30`, `0` disables) configure execution and detached background jobs (`background: true`). Commands are single-quoted via `shellQuote()` and redacted/truncated (200 chars) via `redactCommand()` before hitting `ssh_exec_*` logs.
- **PocketID & OAuth**: `POCKETID_ISSUER`, `POCKETID_CLIENT_ID`, and `POCKETID_CLIENT_SECRET` (optional `POCKETID_SCOPES`, default `openid profile email`) must be set together; `POCKETID_ISSUER` must use `https:` for public hosts, and discovery must match the configured issuer and secure endpoint policy. Register `<MCP_PUBLIC_URL>/oauth/callback` in PocketID.
  - Every token is bound to `/mcp` or `/mcp/read` (none → `/mcp/read`; foreign → refused; persisted unbound tokens → `/mcp/read`) and carries a JWKS-verified identity (`sub`/`email`) logged as `actor`; identity-less tokens are refused by `verifyAccessToken()`.
  - `MCP_ALLOWED_REDIRECT_HOSTS` gates redirect destinations at registration and authorize time (unset logs `oauth_redirect_allowlist_not_configured`).
  - `MCP_ADMIN_CLIENT_IDS` pins which clients may start an admin authorize or use `/mcp` (unset logs `oauth_admin_clients_not_pinned`; pinned clients are never pruned or evicted).
  - `MCP_ALLOWED_SUBJECTS` gates sign-in and is re-checked on every request and refresh (emails require `email_verified: true`; prefer OIDC `sub` from `vmhq_sessions`).
  - Lifetimes: `MCP_OAUTH_TOKEN_TTL_S` (default 24h), `MCP_OAUTH_REFRESH_TTL_S` (default 30d, rotates on every use; replay revokes the whole family and logs `oauth_refresh_reuse_detected`), `MCP_OAUTH_SESSION_MAX_S` (default 90d hard `familyExpiresAt` cap). State persists atomically (`0600`) to `MCP_OAUTH_STATE_PATH` (default `./data/oauth-state.json`); `pendingAuth` is memory-only (100 total / 3 per client).
- **Rate limiting, headers & runtime**: `MCP_TRUSTED_IP_HEADER` pins one proxy IP header (`cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`; unset with `MCP_TRUST_PROXY=true` logs `rate_limit_proxy_header_not_pinned`). Set `MCP_TRUST_PROXY=false` if directly exposed; `docker-compose.yml` binds `HOST_BIND` (`127.0.0.1` by default). `MCP_ALLOWED_HOSTS` enables MCP transport DNS-rebinding protection; `/mcp` preflights emit no wildcard CORS when `MCP_CORS_ORIGIN` is unset. `MCP_PORT` (`3010`), `MCP_UPSTREAM_TIMEOUT_MS` (`30000`), `MCP_LOG_LEVEL` (`info`), and `MCP_ICON_URL` tune runtime behavior. See `SECURITY_REMEDIATION.md` for audit history and rollout checklists.

<!-- rtk-instructions v2 -->
# RTK (Rust Token Killer) - Token-Optimized Commands

## Golden Rule

**Always prefix commands with `rtk`**. If RTK has a dedicated filter, it uses it. If not, it passes through unchanged. This means RTK is always safe to use.

**Important**: Even in command chains with `&&`, use `rtk`:
```bash
# ❌ Wrong
git add . && git commit -m "msg" && git push

# ✅ Correct
rtk git add . && rtk git commit -m "msg" && rtk git push
```

## RTK Commands by Workflow

### Build & Compile (80-90% savings)
```bash
rtk cargo build         # Cargo build output
rtk cargo check         # Cargo check output
rtk cargo clippy        # Clippy warnings grouped by file (80%)
rtk tsc                 # TypeScript errors grouped by file/code (83%)
rtk lint                # ESLint/Biome violations grouped (84%)
rtk prettier --check    # Files needing format only (70%)
rtk next build          # Next.js build with route metrics (87%)
```

### Test (60-99% savings)
```bash
rtk cargo test          # Cargo test failures only (90%)
rtk go test             # Go test failures only (90%)
rtk jest                # Jest failures only (99.5%)
rtk vitest              # Vitest failures only (99.5%)
rtk playwright test     # Playwright failures only (94%)
rtk pytest              # Python test failures only (90%)
rtk rake test           # Ruby test failures only (90%)
rtk rspec               # RSpec test failures only (60%)
rtk test <cmd>          # Generic test wrapper - failures only
```

### Git (59-80% savings)
```bash
rtk git status          # Compact status
rtk git log             # Compact log (works with all git flags)
rtk git diff            # Compact diff (80%)
rtk git show            # Compact show (80%)
rtk git add             # Ultra-compact confirmations (59%)
rtk git commit          # Ultra-compact confirmations (59%)
rtk git push            # Ultra-compact confirmations
rtk git pull            # Ultra-compact confirmations
rtk git branch          # Compact branch list
rtk git fetch           # Compact fetch
rtk git stash           # Compact stash
rtk git worktree        # Compact worktree
```

Note: Git passthrough works for ALL subcommands, even those not explicitly listed.

### GitHub (26-87% savings)
```bash
rtk gh pr view <num>    # Compact PR view (87%)
rtk gh pr checks        # Compact PR checks (79%)
rtk gh run list         # Compact workflow runs (82%)
rtk gh issue list       # Compact issue list (80%)
rtk gh api              # Compact API responses (26%)
```

### JavaScript/TypeScript Tooling (70-90% savings)
```bash
rtk pnpm list           # Compact dependency tree (70%)
rtk pnpm outdated       # Compact outdated packages (80%)
rtk pnpm install        # Compact install output (90%)
rtk npm run <script>    # Compact npm script output
rtk npx <cmd>           # Compact npx command output
rtk prisma              # Prisma without ASCII art (88%)
```

### Files & Search (60-75% savings)
```bash
rtk ls <path>           # Tree format, compact (65%)
rtk read <file>         # Code reading with filtering (60%)
rtk grep <pattern>      # Search grouped by file (75%). Format flags (-c, -l, -L, -o, -Z) run raw.
rtk find <pattern>      # Find grouped by directory (70%)
```

### Analysis & Debug (70-90% savings)
```bash
rtk err <cmd>           # Filter errors only from any command
rtk log <file>          # Deduplicated logs with counts
rtk json <file>         # JSON structure without values
rtk deps                # Dependency overview
rtk env                 # Environment variables compact
rtk summary <cmd>       # Smart summary of command output
rtk diff                # Ultra-compact diffs
```

### Infrastructure (85% savings)
```bash
rtk docker ps           # Compact container list
rtk docker images       # Compact image list
rtk docker logs <c>     # Deduplicated logs
rtk kubectl get         # Compact resource list
rtk kubectl logs        # Deduplicated pod logs
```

### Network (65-70% savings)
```bash
rtk curl <url>          # Compact HTTP responses (70%)
rtk wget <url>          # Compact download output (65%)
```

### Meta Commands
```bash
rtk gain                # View token savings statistics
rtk gain --history      # View command history with savings
rtk discover            # Analyze Claude Code sessions for missed RTK usage
rtk proxy <cmd>         # Run command without filtering (for debugging)
rtk init                # Add RTK instructions to CLAUDE.md
rtk init --global       # Add RTK to ~/.claude/CLAUDE.md
```

## Token Savings Overview

| Category | Commands | Typical Savings |
|----------|----------|-----------------|
| Tests | vitest, playwright, cargo test | 90-99% |
| Build | next, tsc, lint, prettier | 70-87% |
| Git | status, log, diff, add, commit | 59-80% |
| GitHub | gh pr, gh run, gh issue | 26-87% |
| Package Managers | pnpm, npm, npx | 70-90% |
| Files | ls, read, grep, find | 60-75% |
| Infrastructure | docker, kubectl | 85% |
| Network | curl, wget | 65-70% |

Overall average: **60-90% token reduction** on common development operations.
<!-- /rtk-instructions -->
