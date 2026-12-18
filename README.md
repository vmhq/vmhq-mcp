# vmhq-mcp

Remote MCP server that exposes personal self-hosted APIs to AI agents from a single authenticated entry point.

The server protects the MCP endpoint with its own bearer token (`MCP_ACCESS_TOKEN`) and keeps real service credentials in server-side environment variables.

## Included services

- Miniflux
- Karakeep
- SearXNG
- Proxmox
- AdGuard Home
- TelltaleDNS
- NextDNS

Each service's real URL is configured only in `.env`. Every service is optional: if you leave its `*_BASE_URL` empty or set `<SERVICE>_ENABLED=false` (e.g. `ADGUARD_ENABLED=false`, or `PROXMOX_SSH_ENABLED=false` for SSH tools), the MCP server starts normally and does not expose that service anywhere (not in tools, `vmhq_status`, `vmhq_find_operation`, or `/openapi.json`).

Each service exposes three tool types:

- `*_api_reference`: lists the documented operations the MCP knows about.
- `*_operation`: executes a documented operation by `operationId`.
- `*_request`: calls any relative endpoint as an escape hatch for new or uncatalogued endpoints.

AdGuard Home paths are relative to `/control`. Set `ADGUARD_BASE_URL` to the server URL and use paths such as `/status`. The client also accepts an existing `/control` prefix in the base URL or request path.

Proxmox additionally supports optional SSH shell tools, so an agent can maintain the node and its LXC containers. See [Proxmox SSH](#proxmox-ssh).

## Local development

Requires Go 1.27.4 or later, as specified in `go.mod`.

```bash
cp .env.example .env
set -a && source .env && set +a
go run ./cmd/vmhq-mcp
```

Run checks and tests:

```bash
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/vmhq-mcp
```

The MCP endpoint is available at:

```text
http://localhost:3010/mcp
```

The server also exposes an OpenAPI 3.0.3 specification and an interactive Swagger UI for discovering the available tools and endpoints. These endpoints require the same credentials as the admin `/mcp` endpoint (an admin-tier OAuth token, or `MCP_ACCESS_TOKEN` with `MCP_STATIC_TOKEN_TIER=admin`):

- `GET /openapi.json` — Live OpenAPI specification scoped to currently configured services.
- `GET /docs` — Interactive Swagger UI.

## Docker Compose

```bash
cp .env.example .env
docker compose up -d --build
```

Full example (`registry.vmhq.cl/vmhq/vmhq-mcp:latest` is the primary OCI image; `ghcr.io/vmhq/vmhq-mcp:latest` is also published as a multi-arch `linux/amd64` and `linux/arm64` mirror):

```yaml
services:
  vmhq-mcp:
    image: registry.vmhq.cl/vmhq/vmhq-mcp:latest
    env_file:
      - path: .env
        required: false
    ports:
      - "${HOST_PORT:-3010}:${MCP_PORT:-3010}"
    volumes:
      - vmhq-mcp-data:/app/data
    restart: unless-stopped

volumes:
  vmhq-mcp-data:
```

The `vmhq-mcp-data` Docker volume persists OAuth state (registered clients, short-lived authorization codes, and token hashes) across container restarts.

## Example .env

```dotenv
# MCP server
MCP_PORT=3010
HOST_PORT=3010
MCP_PUBLIC_URL=https://mcp.example.com
# Optional. Defaults to <MCP_PUBLIC_URL>/icon.svg (served same-origin, per the MCP icons spec).
# Set only to override with a different icon.
# MCP_ICON_URL=https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/lovable.svg
# Required. Minimum 32 characters; the server refuses to start with a weaker token.
# Generate one with: openssl rand -base64 48
MCP_ACCESS_TOKEN=change-me

# How far MCP_ACCESS_TOKEN reaches: read (default, /mcp/read only), admin
# (/mcp too, plus /openapi.json and /docs) or off (never authenticates, and
# MCP_ACCESS_TOKEN becomes optional). The static token never expires and names
# no one, so keep it off the admin tier unless a client needs it there.
# MCP_STATIC_TOKEN_TIER=read

# PocketID identity provider (interactive OAuth login)
# When all three are set, the OAuth authorize flow delegates user authentication
# to your PocketID instance (MCP_PUBLIC_URL is then required). The static
# MCP_ACCESS_TOKEN bearer keeps working as MCP_STATIC_TOKEN_TIER allows. In PocketID, create an OIDC client and register
# this redirect/callback URI: <MCP_PUBLIC_URL>/oauth/callback
# Restrict who can sign in via the OIDC client's allowed groups in PocketID.
POCKETID_ISSUER=https://id.example.com
POCKETID_CLIENT_ID=
POCKETID_CLIENT_SECRET=
# Optional OIDC scopes (space-separated). Defaults to "openid profile email".
# POCKETID_SCOPES=openid profile email

# Service base URLs
# Leave a URL empty — or set <SERVICE>_ENABLED=false — to disable that service.
MINIFLUX_BASE_URL=https://miniflux.example.com
KARAKEEP_BASE_URL=https://karakeep.example.com
SEARXNG_BASE_URL=https://searxng.example.com
PROXMOX_BASE_URL=https://proxmox.example.com
ADGUARD_BASE_URL=https://adguard.example.com
TELLTALEDNS_BASE_URL=https://telltaledns.example.com
# NextDNS defaults to https://api.nextdns.io when NEXTDNS_API_KEY is set.
# NEXTDNS_BASE_URL=https://api.nextdns.io

# Optional per-service enable flags (default: true when *_BASE_URL is set).
# Set to false/0/no/off to disable without clearing its URL or credentials.
# MINIFLUX_ENABLED=true
# KARAKEEP_ENABLED=true
# SEARXNG_ENABLED=true
# PROXMOX_ENABLED=true
# ADGUARD_ENABLED=true
# TELLTALEDNS_ENABLED=true
# NEXTDNS_ENABLED=true

# Service credentials
MINIFLUX_TOKEN=
KARAKEEP_TOKEN=
ADGUARD_USERNAME=
ADGUARD_PASSWORD=

# TelltaleDNS API token (format: tt_<id>_<secret>)
TELLTALEDNS_TOKEN=
# Optional second token used by the read tier (/mcp/read) instead of the one
# above. Give it the `read` scope so TelltaleDNS itself refuses writes.
# TELLTALEDNS_READ_TOKEN=
# Skip TLS verification for TelltaleDNS only (self-signed API TLS cert).
# Only accepted when TELLTALEDNS_BASE_URL points at a private-network host.
# TELLTALEDNS_INSECURE_TLS=true

# NextDNS API key (from https://my.nextdns.io/account; sent as X-Api-Key)
NEXTDNS_API_KEY=

# Proxmox API token
# Token ID format: USER@REALM!TOKENID
PROXMOX_TOKEN_ID=root@pam!mcp
PROXMOX_TOKEN_SECRET=
# Optional second token used by the read tier (/mcp/read) instead of the one
# above. Give it only the PVEAuditor role, so Proxmox itself refuses writes.
# PROXMOX_READ_TOKEN_ID=mcp@pve!audit
# PROXMOX_READ_TOKEN_SECRET=
# Skip TLS verification for Proxmox only (self-signed PVE cluster CA on :8006).
# Only accepted when PROXMOX_BASE_URL points at a private-network host.
# Prefer a hostname covered by the node certificate + SSL_CERT_FILE when possible.
# PROXMOX_INSECURE_TLS=true

# Proxmox SSH (shell access for a maintainer agent)
# Setting PROXMOX_SSH_HOST registers proxmox_lxc_list, proxmox_lxc_exec,
# proxmox_node_exec and proxmox_job_status. The Proxmox REST API has no exec endpoint for LXC, so
# running commands inside a container means SSH + pct exec on the node.
# WARNING: these tools are an unrestricted shell on the hypervisor. Whoever can
# call /mcp can run anything the SSH user can run. Scope the SSH credential
# itself (dedicated user + restricted sudoers) if you want narrower access.
# Set PROXMOX_SSH_ENABLED=false to disable the SSH tools without clearing PROXMOX_SSH_HOST.
# PROXMOX_SSH_ENABLED=true
# PROXMOX_SSH_HOST=192.168.1.10
# PROXMOX_SSH_PORT=22
# PROXMOX_SSH_USER=root
# One of the three below. The key never leaves the server.
# PROXMOX_SSH_KEY_PATH=/app/data/ssh/id_ed25519
# PROXMOX_SSH_KEY="-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----"
# PROXMOX_SSH_KEY_PASSPHRASE=
# PROXMOX_SSH_PASSWORD=
# Pinned host key, OpenSSH format. Required when the node is not on a private
# network. Get it with: ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -
# PROXMOX_SSH_HOST_FINGERPRINT=SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
# Set true when PROXMOX_SSH_USER is not root; commands run via sudo -n.
# PROXMOX_SSH_SUDO=false
# Restrict which containers proxmox_lxc_exec can reach. Empty means all of them.
# PROXMOX_SSH_ALLOWED_VMIDS=101,102
# Default shell used inside containers. Alpine guests have no bash.
# Absolute path to an interpreter, no arguments (validated at startup).
# PROXMOX_SSH_CONTAINER_SHELL=/bin/sh
# Per-command timeout and output cap. Defaults: 120000 ms and 30000 characters.
# PROXMOX_SSH_TIMEOUT_MS=120000
# PROXMOX_SSH_MAX_OUTPUT=30000
# Where background jobs (background: true) keep their log, pid and status files,
# on the node or inside the container. Default: /var/log/vmhq-mcp
# PROXMOX_SSH_JOB_DIR=/var/log/vmhq-mcp

# Where the node's SSH host key is pinned on first use (private nodes).
# PROXMOX_SSH_KNOWN_HOSTS_PATH=./data/proxmox-known-hosts.json
# Days a job's files are kept. Each launch prunes older ones. 0 disables it.
# PROXMOX_SSH_JOB_RETENTION_DAYS=30

# Optional auth/header overrides
MINIFLUX_AUTH_MODE=x-auth-token

# Optional runtime/security settings
# Browser origin allowed on /mcp preflights (e.g. https://claude.ai). Unset means
# no Access-Control-Allow-Origin at all on /mcp; the OAuth endpoints keep their *.
# MCP_CORS_ORIGIN=https://claude.ai

# Comma-separated hosts allowed to receive OAuth authorization codes. Dynamic
# client registration is public, so without this ANY client that registers can
# ask you to approve it. Subdomains match; loopback and native-app schemes
# (cursor://) are always allowed. Strongly recommended.
# MCP_ALLOWED_REDIRECT_HOSTS=claude.ai

# Host header values accepted on /mcp. When set, DNS-rebinding protection is
# enabled on the MCP transport. Leave unset unless you know the Host your proxy
# forwards, since a mismatch makes /mcp reject every request.
# MCP_ALLOWED_HOSTS=mcp.example.com

# Comma-separated OIDC subjects or emails allowed to sign in. Unset means
# PocketID's own per-client group restriction is the only gate. Re-checked on
# every request and refresh, so removing someone here ends their session.
# Prefer the subject (vmhq_sessions lists it): an email only matches when
# PocketID asserts email_verified.
# MCP_ALLOWED_SUBJECTS=3f2b8c1e-0000-0000-0000-000000000000

# Comma-separated OAuth client ids allowed to use /mcp (the admin tier, with the
# Proxmox shell). Registration is public, so without this any client that
# completes a sign-in can obtain an admin token. Connect your client once: the
# error page (or the oauth_admin_client_not_pinned log line) names its id.
# Listed clients are never aged out. Strongly recommended. Clients that use a
# Client ID Metadata Document have a stable URL id
# (e.g. https://app.example.com/oauth/client.json), which can be pinned too.
# MCP_ADMIN_CLIENT_IDS=vmhq_xxxxxxxxxxxxxxxxxxxxxxxx

# Accept OAuth Client ID Metadata Documents: a client may use an https URL as its
# client_id, and the server fetches that JSON document (public addresses only,
# no redirects, 64 KiB cap) to learn its name and redirect URIs. Defaults to true.
# Redirect hosts are still checked against MCP_ALLOWED_REDIRECT_HOSTS.
# MCP_OAUTH_CIMD=true

# Access token lifetime in seconds (default 86400 = 24h). Clients renew with a
# refresh token, which rotates on every use.
# MCP_OAUTH_TOKEN_TTL_S=86400
# Refresh token lifetime in seconds (default 2592000 = 30 days).
# MCP_OAUTH_REFRESH_TTL_S=2592000
# Hard limit on a session's total life in seconds, refreshes included
# (default 7776000 = 90 days). After this the person signs in again.
# MCP_OAUTH_SESSION_MAX_S=7776000
# Timeout for upstream API calls. Defaults to 30000.
# MCP_UPSTREAM_TIMEOUT_MS=30000
# Structured log level: silent, error, info, debug. Defaults to info.
# MCP_LOG_LEVEL=info
# Path for persisting OAuth state inside the container (matches the vmhq-mcp-data:/app/data Docker volume).
# Stored OAuth access tokens are persisted as SHA-256 hashes.
# The data/ directory is gitignored — runtime OAuth state must never be committed.
# MCP_OAUTH_STATE_PATH=/app/data/oauth-state.json
# Whether to trust reverse-proxy IP headers for per-IP rate limiting. Defaults to true.
# Set to false if this server is ever reachable without a trusted reverse proxy in front
# of it, since those headers are otherwise spoofable and let a caller dodge rate limits.
# When false, rate limits are keyed by the real socket IP instead.
# MCP_TRUST_PROXY=true
# The ONE header your proxy sets with the client IP: cf-connecting-ip (Cloudflare),
# x-real-ip (nginx) or x-forwarded-for (Traefik/Dokploy). Strongly recommended: when
# unset all three are consulted, and a client can supply whichever one your proxy
# does not strip and dodge the per-IP limits.
# MCP_TRUSTED_IP_HEADER=x-forwarded-for
```

## Claude configuration

In Claude, add a custom connector pointing to:

```text
https://mcp.example.com/mcp
```

Leave the advanced OAuth Client ID and OAuth Client Secret fields empty. The server publishes OAuth metadata and accepts both ways an MCP client can register itself without help:

- **Client ID Metadata Documents** (preferred since MCP `2026-07-28`): the client uses an `https://` URL as its `client_id`, and the server fetches that JSON document to learn the client's name and redirect URIs. The fetch only reaches public IP addresses, follows no redirects, and is capped at 64 KiB. The consent page shows which host published the document, and warns when the code goes to a `localhost` redirect. Disable with `MCP_OAUTH_CIMD=false`.
- **Dynamic Client Registration** at `/oauth/register` (deprecated by MCP `2026-07-28`, kept for older clients).

Authorization responses carry the RFC 9207 `iss` parameter, and the metadata advertises it (`authorization_response_iss_parameter_supported`).

When you click **Authorize**, the server redirects you to your **PocketID** instance to sign in (passkey). After a successful PocketID login you briefly see a “Connected” page and return to Claude automatically. If OAuth fails after a server reset or state wipe, remove the connector in Claude and add it again so it re-registers.

Claude.ai registers `https://claude.ai/api/mcp/auth_callback` as its web redirect URI. Older clients may send `https://claude.ai/callback`; the server maps that alias to the canonical callback automatically.

`MCP_ACCESS_TOKEN` is still available as a direct bearer token for clients that support it (e.g. `curl` testing). By default it only opens `/mcp/read`; `MCP_STATIC_TOKEN_TIER=admin` extends it to `/mcp`, and `off` disables it. Do not paste it into Claude's advanced OAuth Client ID/Secret fields.

To keep a stranger's client from obtaining the admin tier, set `MCP_ADMIN_CLIENT_IDS` to your own client's id. Connect the admin connector once: the error page names the client id to add. Then restart and connect again.

### PocketID setup

The interactive OAuth login delegates user authentication to a self-hosted [PocketID](https://pocket-id.org/docs/introduction) instance via OIDC. The MCP server stays the OAuth authorization server toward MCP clients (DCR + PKCE + token issuance); it adds PocketID only as the upstream identity provider for the human login step.

1. In PocketID, create a new **OIDC client** for vmhq-mcp.
2. Register the callback/redirect URI: `<MCP_PUBLIC_URL>/oauth/callback` (e.g. `https://mcp.example.com/oauth/callback`).
3. Restrict who can sign in by assigning the allowed user groups to that OIDC client in PocketID.
4. Copy the generated **Client ID** and **Client Secret** into `POCKETID_CLIENT_ID` / `POCKETID_CLIENT_SECRET`, and set `POCKETID_ISSUER` to your PocketID base URL.

If the `POCKETID_*` vars are not set, the interactive `/oauth/authorize` flow returns an error page; the static `MCP_ACCESS_TOKEN` bearer still works for machine access.

## MCP protocol versions

The server speaks the Streamable HTTP transport for MCP `2026-07-28` and for the earlier `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05` revisions on the same endpoints.

- **`2026-07-28` (stateless):** there is no `initialize` handshake. Every request carries its version in `params._meta["io.modelcontextprotocol/protocolVersion"]`, plus the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` (for `tools/call`) headers. A header that disagrees with the body gets `400` with error `-32020` (HeaderMismatch); an unknown version gets `400` with `-32022` and the supported list; an unknown method (including the removed `ping` and `logging/setLevel`) gets `404` with `-32601`. `server/discover` returns the supported versions and capabilities. Results carry `resultType: "complete"` and the server identity in `_meta`; `server/discover` and `tools/list` add `ttlMs` (10 minutes) and `cacheScope: "private"`. JSON-RPC batches are rejected.
- **Older revisions:** clients still send `initialize` and get the version they asked for, or `2025-11-25` when they asked for one the server does not know. Batches and `ping` keep working, and results keep their old shape.

The server never mints sessions, opens no GET stream (GET and DELETE answer `405`), and sends no server-initiated requests, so none of the removed session, SSE-resumption or subscription mechanics apply.

## MCP tools

`vmhq_status` is always available and shows the active tier and enabled services (disabled services are not exposed).

For each service:

- `miniflux_api_reference`, `miniflux_operation`, `miniflux_request`
- `karakeep_api_reference`, `karakeep_operation`, `karakeep_request`
- `searxng_api_reference`, `searxng_operation`, `searxng_request`
- `proxmox_api_reference`, `proxmox_operation`, `proxmox_request`
- `proxmox_lxc_list`, `proxmox_lxc_exec`, `proxmox_node_exec`, `proxmox_job_status` — SSH shell tools (enabled by `PROXMOX_SSH_HOST`)
- `adguard_api_reference`, `adguard_operation`, `adguard_request`
- `telltaledns_api_reference`, `telltaledns_operation`, `telltaledns_request`
- `nextdns_api_reference`, `nextdns_operation`, `nextdns_request`

Recommended agent workflow:

1. Call `*_api_reference` with `group` or `search` to discover available operations.
2. Pick an `operationId`.
3. Run `*_operation` with `pathParams`, `query`, and/or `body`.
4. Use `*_request` only when the service's documentation has an endpoint not yet in the local catalogue.

Example:

```json
{
  "operationId": "list_entries",
  "query": {
    "status": "unread",
    "limit": 20
  }
}
```

Example with path parameters:

```json
{
  "operationId": "qemu_start",
  "pathParams": {
    "node": "pve",
    "vmid": 101
  }
}
```

## Proxmox SSH

The Proxmox REST API has no exec endpoint for LXC containers — only QEMU guests expose one, through the guest agent. Running a command inside a container therefore means SSHing into the node and calling `pct exec`. Setting `PROXMOX_SSH_HOST` enables four tools for that:

- `proxmox_lxc_list` — runs `pct list` and returns the containers as JSON (`vmid`, `status`, `lock`, `name`).
- `proxmox_lxc_exec` — runs a shell command inside a container: `pct exec <vmid> -- /bin/sh -c '<command>'`.
- `proxmox_node_exec` — runs a shell command on the node itself (`pveversion`, `systemctl`, `journalctl`, `apt`, `zfs`, …).
- `proxmox_job_status` — reports a background job started by either exec tool.

Both exec tools take a full command string interpreted by a remote shell, so pipes, redirects, `&&` and heredocs work as typed. They also accept `stdin` (handy for writing files with `tee`), a per-call `timeoutMs`, and `maxLength` to cap output. Non-zero exit codes come back as a normal result with `exitCode`, `stdout` and `stderr`; only transport problems (timeout, auth, host key, connection) are returned as errors.

```json
{
  "vmid": 101,
  "command": "systemctl restart nginx && systemctl is-active nginx"
}
```

### Long-running commands

The real limit on a long command is not `PROXMOX_SSH_TIMEOUT_MS` but the MCP client, which gives up on a tool call long before a raised `timeoutMs` would. So both exec tools take `background: true` instead: the command is detached from the SSH session with `setsid` (falling back to `nohup`), the call returns immediately with a `jobId`, and the job keeps running on the target with its output going to `<PROXMOX_SSH_JOB_DIR>/<jobId>.log`.

```json
{
  "command": "apt-get update && apt-get -y dist-upgrade",
  "background": true
}
```

`proxmox_job_status` then reports the job and the tail of its log, with `vmid` when the job was started inside a container:

| state | meaning |
|-------|---------|
| `starting` | launched, has not recorded its pid yet |
| `running` | the job process is alive |
| `finished` | done, with its `exitCode` |
| `orphaned` | the process is gone but never recorded an exit code (node rebooted, OOM killer, a command the shell could not parse) |
| `not_found` | no such job in the job directory |

The command runs in a subshell, so an `exit` inside it ends the job without stopping the wrapper from recording the exit code.

Job files are kept for `PROXMOX_SSH_JOB_RETENTION_DAYS` (default 30, `0` disables it) so a finished job can still be read back later. Each launch prunes what has aged out, which needs no timer in this otherwise stateless server; the prune only ever matches the `.log`, `.pid` and `.status` files a job creates, so pointing `PROXMOX_SSH_JOB_DIR` at a shared directory cannot make it delete anything else. A job that runs for longer than the retention window without writing any output would have its files pruned by a later launch — give such jobs a heartbeat (`echo` on a loop) or set the window wider.

### Two endpoints: `/mcp` and `/mcp/read`

`/mcp` exposes every tool. `/mcp/read` exposes the same services and the same
auth, minus `proxmox_lxc_exec` and `proxmox_node_exec`, and it refuses every
service call that is not a plain read: `*_request` only accepts `GET`,
`*_operation` only runs catalog entries that are `GET` and not marked
`destructive`, and `*_api_reference` / `vmhq_find_operation` list only those.
The Proxmox REST API can create and destroy guests on its own, so leaving out
the shell tools was never enough for "read" to mean read.

The split exists because everything this server reads — SearXNG results,
Miniflux articles, Karakeep bookmarks — is text
written by someone else, and it lands in the same model context as the tool
list. An instruction smuggled into a fetched page is read by the agent along
with the rest, so a session that only needs to read should not also be holding a
root shell. On `/mcp/read` those tools are never registered, so there is nothing
for such an instruction to call.

Point your day-to-day client at `/mcp/read`, and add a second connector on
`/mcp` for the sessions where you actually maintain the node. Every token is
bound to one endpoint (RFC 8707 `resource`): one bound to `/mcp/read` is
accepted there and nowhere else, so a token that leaks from the day-to-day
client does not open the admin tier; one bound to `/mcp` works on both. A client
that sends no `resource` gets a `/mcp/read` token, a `resource` naming another
server is refused, and tokens issued before this binding existed count as
`/mcp/read` tokens. With `MCP_ADMIN_CLIENT_IDS` set, only the listed clients can
obtain or use a `/mcp` token. `vmhq_status` reports which tier it is running
under.

The read tier forwards only `Accept`, `Accept-Language`, `If-None-Match`,
`If-Modified-Since` and `Range` from the caller's headers, and uses
`PROXMOX_READ_TOKEN_ID` / `PROXMOX_READ_TOKEN_SECRET` for Proxmox or
`TELLTALEDNS_READ_TOKEN` for TelltaleDNS when they are set, so a read-only
upstream credential backs the tier as well.

**These tools are a real shell on the hypervisor.** Anyone who can call `/mcp` can run anything the SSH user can run — that is the point when the agent is the node's maintainer, but it means the SSH credential, not the tool surface, is the security boundary. Recommended setup:

- Give the MCP its own SSH key, used by nothing else, and mount it read-only (`PROXMOX_SSH_KEY_PATH`).
- `PROXMOX_SSH_SUDO=true` lets a non-root SSH user run these tools as root. It does **not** restrict *what* they run: every command goes through `sudo -n /bin/sh -c '<command>'`, so the only sudoers rule that makes the feature work is `NOPASSWD: /bin/sh`, which is root without a seatbelt. A per-binary sudoers rule cannot narrow these tools — they exist to run arbitrary shell.
- To genuinely narrow access, restrict the credential rather than the tool: give the node a dedicated user that only owns what the agent should touch, or force a wrapper of your own with `command="…"` in `authorized_keys`. `PROXMOX_SSH_ALLOWED_VMIDS` remains the one built-in limit, and it applies to containers.
- Set `PROXMOX_SSH_ALLOWED_VMIDS` when the agent only maintains some containers. With this filter enabled, `proxmox_lxc_list` returns only matching rows and omits raw command output, even when no containers match.
- Pin the node's host key with `PROXMOX_SSH_HOST_FINGERPRINT`. It is required when the node is not on a private network, and the server refuses to start without it there. On a private network the first connection pins whatever key answers and records it in `PROXMOX_SSH_KNOWN_HOSTS_PATH` (default `./data/proxmox-known-hosts.json`); a later key change is then refused. If the node's key changed for a reason you know about, delete its entry from that file.
- Every command is logged as a structured `ssh_exec_started` / `ssh_exec_finished` event naming the person who ran it, so `MCP_LOG_LEVEL=info` gives you an audit trail. Commands are truncated and common secret shapes (`password=`, `-p<value>`, `Authorization:`, `Bearer …`) are redacted first. That is a reduction in exposure, not a guarantee — pass secrets on **stdin**, which is never logged, rather than on the command line.

A foreground command that hits its timeout closes the SSH connection, so the remote process may keep running on the target. Use `background: true` for anything that might run long — `proxmox_job_status` tracks those properly because the job records its pid.

Each command opens its own SSH connection; nothing is kept between requests, matching the stateless design of the rest of the server.

## Free-form requests

The `*_request` tools accept:

- `method`: `GET`, `POST`, `PUT`, `PATCH`, or `DELETE`.
- `path`: relative path within the service, e.g. `/api/v1/entries`.
- `query`: optional query parameters.
- `body`: optional JSON body.
- `headers`: optional additional headers. Credentials, method overrides (`X-HTTP-Method-Override`) and forwarding headers (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`) are dropped; on `/mcp/read` only content negotiation and caching headers pass.

The response returns the status code, useful response headers, and the body as text or JSON.

## Verified API sources

The local catalogue was built from the official documentation reviewed on 2026-05-13:

- Miniflux API: https://miniflux.app/docs/api.html
- Karakeep API: https://docs.karakeep.app/api/karakeep-api/
- SearXNG Search API: https://docs.searxng.org/dev/search_api.html
- Proxmox VE API viewer/docs: https://pve.proxmox.com/pve-docs/api-viewer/index.html
- AdGuard Home API (OpenAPI spec): https://github.com/AdguardTeam/AdGuardHome/tree/master/openapi
- TelltaleDNS API (OpenAPI spec, reviewed 2026-12-05): https://github.com/paimonsoror/telltaledns/blob/main/docs/api/openapi.json
- NextDNS API (reviewed 2026-12-08): https://nextdns.github.io/api/

## Security changes (2026-09-27)

Every OAuth token is bound to `/mcp` or `/mcp/read`; unbound tokens (older ones, or clients that send no `resource`) only open `/mcp/read`, so connectors on `/mcp` must reconnect once. `MCP_PUBLIC_URL` is required with PocketID. `MCP_ADMIN_CLIENT_IDS` pins which clients may use the admin tier. The static token defaults to `/mcp/read` (`MCP_STATIC_TOKEN_TIER`). Pending sign-ins live in memory and are capped, so a restart mid-login means signing in again. Allowlisted emails only match when verified; prefer the subject. See [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md).

## Security changes (2026-09-04)

See [SECURITY_REMEDIATION.md](SECURITY_REMEDIATION.md) for the implementation plan, completed checks and rollout notes. OAuth now requires browser-bound POST consent; pending older logins must restart. Read tools accept only catalogued safe GET routes and validate redirect targets; Miniflux `update_content=true` is refused. SSH connections fail when the known-hosts store cannot be verified or written. The GitHub Docker workflow runs `govulncheck` before tests and the static build.
