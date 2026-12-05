---
name: vmhq-mcp
description: Use when the user asks to work with their personal VMHQ MCP services, including Miniflux, Karakeep, SearXNG, Proxmox, AdGuard Home, and TelltaleDNS.
---

# VMHQ MCP

Use the `vmhq` MCP server for personal infrastructure and self-hosted service tasks.

## Services

- Miniflux: RSS feed and article workflows.
- Karakeep: saved links and knowledge capture.
- SearXNG: private metasearch.
- Proxmox: VM and node operations.
- AdGuard Home: DNS filtering, query log, stats, and DHCP operations.
- TelltaleDNS: DNS resolver, query log, explain/analytics, per-device rules, blocking, cache, local records, and cluster operations.

## Workflow

1. Start with `vmhq_status` to confirm which services are enabled.
2. Use each service's `*_api_reference` tool before calling `*_operation`.
3. Prefer `*_operation` with a documented `operationId`.
4. Use `*_request` only when a needed endpoint is not yet in the local API catalog.

The plugin does not include secrets. Codex reads the bearer token from `VMHQ_MCP_API_KEY`.
