# Model Context Protocol (MCP) Services (`willitscale/mcp-services`)

> **Visibility:** Private Skill Silk package (`"visibility": "private"`)

Canonical Model Context Protocol (MCP) server standard required for every service: zero-dependency stateless Streamable HTTP (/mcp) JSON-RPC 2.0 on ARM64 Lambda, AWS Cognito RS256 / scoped PAT auth, RFC 9728 discovery, multi-tenant isolation, tool safety annotations, zero key exposure, and compact LLM-friendly outputs. Use when designing, adding, or updating MCP endpoints, tools, or resources for any service.

## Contents

- `skill.json` — Skill Silk package manifest
- `SKILL.md` — Primary agent instruction entrypoint
- `references/08-mcp-services.md`
- `assets/backend/mcp-server.mjs`
- `assets/backend/cognito-auth.mjs`

## Using with Skill Silk

Requires a `SILK_TOKEN` belonging to the owning Skill Silk account:

```bash
SILK_TOKEN=<your-token> silk add willitscale/mcp-services
```

## Publishing / Syncing

1. Push this repository to a **private** GitHub repository at `https://github.com/willitscale/mcp-services`.
2. In your Skill Silk dashboard, link the repository with `skillPath: "."`.
3. Trigger **Sync Now** or push/release to publish immutable private archives.
