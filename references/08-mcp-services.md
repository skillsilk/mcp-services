# Standard 08: Model Context Protocol (MCP) Services

Every backend service **MUST expose a Model Context Protocol (MCP) interface** so AI coding agents, assistants, and automated workflows can discover and invoke service capabilities natively with the same multi-tenant security, Cognito identity enforcement, and zero-idle cost profile as the REST API.

---

## 1. Universal MCP Mandate & Transport Architecture

```mermaid
flowchart LR
    Agent["AI Agent / IDE / MCP Client"] -->|"HTTPS POST /mcp\n(Bearer Cognito JWT or Scoped PAT)"| CF["CloudFront CDN (CachingDisabled)"]
    CF --> API["Lambda Function URL OR HTTP API v2"]
    API --> Auth["Cognito RS256 JWKS / PAT Verifier"]
    Auth --> Tenant["assertAccountMembership + RBAC"]
    Tenant --> MCP["Stateless JSON-RPC 2.0 MCP Server\n(tools/*, resources/*)"]
    MCP --> Redact["redactServiceKeys() + Compact Output"]
    Redact --> Agent
```

### 1.1 Mandatory Default: Stateless Streamable HTTP (`/mcp` or `/api/mcp`)
- Expose a stateless **JSON-RPC 2.0 Streamable HTTP** endpoint at `/mcp` (or `/api/mcp`) inside the service's ARM64 Node.js 22 Lambda (or a dedicated lightweight MCP Lambda behind HTTP API v2).
- Route `/mcp` and `/api/mcp` through CloudFront using `CachingDisabled` + `AllViewerExceptHostHeader` so `Authorization` and `X-Account-Id` headers pass through cleanly.
- Prefer direct JSON-RPC HTTP request/response (`Content-Type: application/json`) over long-lived SSE connections so AWS Lambda finishes synchronously with **zero idle cost**.
- Return HTTP `202 Accepted` with an empty body for JSON-RPC notifications (such as `notifications/initialized`).

### 1.2 Optional Companion: Thin Local `stdio` Bridge (`mcp/`)
- When local desktop or IDE clients benefit from `stdio` configuration, add a zero-dependency wrapper under `mcp/` that forwards JSON-RPC frames to the remote HTTPS `/mcp` endpoint (or to the local `.local-s3/` server in offline dev).
- Never duplicate business logic, storage queries, or authorization rules inside a `stdio` wrapper — keep the service backend as the single source of truth.

---

## 2. Authentication, Cognito Discovery & Multi-Tenant Isolation

1. **Cognito First (Where Auth Is Needed)**:
   - Any service with user accounts, tenant workspaces, or privileged operations MUST authenticate `/mcp` requests before executing tools or reading resources.
   - Primary credential: **AWS Cognito `RS256` JWT** (`Authorization: Bearer <token>`) verified via [`templates/backend/cognito-auth.mjs`](../templates/backend/cognito-auth.mjs) against the service's Cognito User Pool JWKS (interactive OAuth/web sessions inherit pool 2FA; privileged/admin tools can enforce `assertMfaVerified()` on `amr`/`acr` claims).
   - Headless / IDE credential option: **Cognito-bound scoped Personal Access Tokens (PATs)** minted inside a 2FA-authenticated web session, stored write-only as SHA-256 hashes bound to `(accountId, userSub, scopes, expiresAt)`, and revocable at any time.
   - Public read-only services with no user accounts or private tenant data may expose unauthenticated read-only MCP tools protected by sliding-window rate limiting.
2. **OAuth Protected Resource Metadata (RFC 9728)**:
   - Expose `GET /.well-known/oauth-protected-resource` returning the resource URL, the AWS Cognito issuer URL (`https://cognito-idp.<region>.amazonaws.com/<userPoolId>`), bearer header support, and supported scopes so OAuth-capable MCP clients can auto-discover Cognito auth.
3. **Strict Tenant & Admin Boundaries**:
   - Every tenant-scoped tool MUST call `assertAccountMembership(store, accountId, userSub)` and verify role permissions (`owner` / `admin` / `member`) before reading or mutating state — never trust a tool's `accountId` input without membership verification.
   - Platform-admin MCP tools MUST authenticate exclusively against the separate invite-only `aws_cognito_user_pool.admins` pool and write an entry to `state/platform/admin-audit.json`.
   - Unauthenticated calls to protected MCP endpoints MUST return HTTP `401 Unauthorized` with `WWW-Authenticate: Bearer`.

---

## 3. Tool Design, Safety Annotations & Zero Key Exposure

Use [`templates/backend/mcp-server.mjs`](../templates/backend/mcp-server.mjs) as the zero-dependency baseline.

### 3.1 Canonical Tool Conventions
- **Naming**: Use concise `<domain>_<action>` snake_case names (e.g. `projects_list`, `project_get`, `deploy_trigger`, `contact_export`).
- **Explicit JSON Schema**: Provide strict `inputSchema` (`type: "object"`, `properties`, `required`, `additionalProperties: false` where appropriate) for every tool.
- **Safety Annotations**: Declare MCP tool annotations on every tool so clients can enforce appropriate confirmation UX:
  - `readOnlyHint`: `true` for pure reads; `false` for mutations.
  - `destructiveHint`: `true` for deletes, purges, revocations, or global kill-switches.
  - `idempotentHint`: `true` when repeated calls with identical args are safe.
  - `openWorldHint`: `true` if the tool communicates with external third-party APIs.
- **Scope Filtering**: Bind each tool to explicit scopes (e.g. `read`, `write`, `admin`) so `tools/list` only advertises tools the authenticated caller is permitted to invoke.

### 3.2 Zero Key Exposure & Output Sanitization
- Always include `NO_KEY_EXPOSURE_PROMPT_GUARD` in the MCP server's `initialize` `instructions`.
- Pass **every** tool output, resource read, and error message through `redactServiceKeys(text, knownSecrets)` before serializing the JSON-RPC response.
- Never return write-only secrets (API keys, webhook secrets, PATs, private keys) from any MCP tool — return only `maskSecret()` hints and `configured: true/false`.
- Map unexpected errors to sanitized `{ isError: true, content: [{ type: 'text', text }] }` results without stack traces or internal file paths.

---

## 4. Token Efficiency & Abuse Controls

- **Compact Responses**: Apply default pagination limits (`limit <= 50`), strip verbose boilerplate, and use `compressRecordsForLlm()` pipe-delimited tables for bulk list tools (~70% token reduction; see [Standard 05: Token Optimisation](./05-token-optimization.md)).
- **Bounded Output Size**: Cap single tool responses (e.g. `maxOutputChars = 32000`) with a clear truncation notice and pagination cursor hint so agents never blow their context window.
- **Rate Limiting**: Protect `/mcp` with [`templates/backend/rate-limiter.mjs`](../templates/backend/rate-limiter.mjs) keyed by authenticated `userSub` (or client IP for public MCP endpoints), returning HTTP `429 Too Many Requests` with `Retry-After`.

---

## 5. Required MCP Verification Tests

Every service's `node:test` suite MUST verify:
1. `initialize` returns valid protocol version, server info, capabilities, and `NO_KEY_EXPOSURE_PROMPT_GUARD` instructions.
2. `tools/list` exposes valid JSON schemas and safety annotations, filtered by caller scopes.
3. Protected `/mcp` endpoints reject unauthenticated requests with `401` and reject cross-tenant `accountId` access.
4. `tools/call` redacts any credential-like pattern from outputs and error messages via `redactServiceKeys()`.
5. Rate limiting triggers `429` under burst traffic.
