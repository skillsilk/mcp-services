---
name: mcp-services
description: >-
  Canonical Model Context Protocol (MCP) server standard required for every
  service: zero-dependency stateless Streamable HTTP (/mcp) JSON-RPC 2.0 on
  ARM64 Lambda, AWS Cognito RS256 / scoped PAT auth, RFC 9728 discovery,
  multi-tenant isolation, tool safety annotations, zero key exposure, and
  compact LLM-friendly outputs. Use when designing, adding, or updating MCP
  endpoints, tools, or resources for any service.
---

# MCP Services Skill

## Universal Service Mandate
Every service MUST offer a **Model Context Protocol (MCP)** interface (default: stateless Streamable HTTP JSON-RPC 2.0 at `/mcp` or `/api/mcp` behind CloudFront) so AI agents and workflows can interact with the service natively at near-`$0.00/month` idle cost.

## Implementation Rules
1. **Transport & Routing**:
   - Serve stateless JSON-RPC 2.0 (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`) via `POST /mcp` (or `/api/mcp`) inside the service's ARM64 Node.js 22 Lambda using [`templates/backend/mcp-server.mjs`](../../../templates/backend/mcp-server.mjs).
   - Route `/mcp` and `/api/mcp` in CloudFront with `CachingDisabled` and `AllViewerExceptHostHeader`.
   - Return `202 Accepted` for JSON-RPC notifications (no response body).
   - If a local `stdio` wrapper is needed under `mcp/`, keep it a thin zero-dep bridge to the remote `/mcp` API (never duplicate backend logic).
2. **Authentication (AWS Cognito First)**:
   - Protect `/mcp` on every authenticated service with **AWS Cognito `RS256` JWTs** (verified via `templates/backend/cognito-auth.mjs`; interactive sessions inherit pool 2FA and privileged tools can require `assertMfaVerified()`) or **Cognito-bound write-only scoped PATs** (minted in a 2FA-authenticated web session, SHA-256 hashed, bound to `accountId` + `userSub`, revocable, expiring).
   - Expose `GET /.well-known/oauth-protected-resource` (RFC 9728) pointing to the service's Cognito issuer for OAuth client discovery, and advertise `/mcp` plus `/.well-known/oauth-protected-resource` in the public site's `/llms.txt` (see `search-and-llm-optimization`).
   - Public read-only services with no user accounts may expose unauthenticated read-only MCP tools behind rate limiting.
   - Admin MCP tools MUST authenticate against the separate invite-only `aws_cognito_user_pool.admins` pool and record entries in `state/platform/admin-audit.json`.
   - Unauthenticated requests to protected MCP endpoints MUST return `401 Unauthorized` with `WWW-Authenticate: Bearer`.
3. **Tenant Isolation & RBAC**:
   - Every tenant-scoped tool MUST invoke `assertAccountMembership(store, accountId, userSub)` and check role permissions before accessing state — never trust a client-supplied `accountId` alone.
   - Enforce scope filtering on both `tools/list` and `tools/call`.
4. **Tool Safety & Zero Key Exposure**:
   - Name tools concisely as `<domain>_<action>` with strict JSON Schema `inputSchema` and explicit MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
   - Always include `NO_KEY_EXPOSURE_PROMPT_GUARD` in server `instructions`.
   - Sanitize every tool output, resource payload, and error message through `redactServiceKeys()`. Never return write-only secrets (masked hints via `maskSecret()` only).
5. **Token Efficiency & Rate Limiting**:
   - Bound list outputs with pagination (`limit <= 50`), compact pipe-delimited serialization (`compressRecordsForLlm()`), and `maxOutputChars` caps.
   - Apply bounded sliding-window rate limiting (`createRateLimiter()`) returning `429 Too Many Requests`.
6. **Mandatory Tests**:
   - Add native `node:test` coverage verifying `initialize`, `tools/list` schemas/annotations, `401` on missing auth, cross-tenant denial, secret redaction in outputs/errors, and `429` rate limiting.
