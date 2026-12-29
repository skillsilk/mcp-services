/**
 * Zero-dependency stateless Model Context Protocol (MCP) server (Node.js >= 20).
 *
 * Designed for AWS Lambda (Function URL / HTTP API v2) & optional local stdio bridges:
 * - JSON-RPC 2.0 Streamable HTTP (`POST /mcp` or `/api/mcp`) with zero idle cost
 * - Built-in `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`,
 *   `resources/list`, and `resources/read`
 * - Mandatory `NO_KEY_EXPOSURE_PROMPT_GUARD` instructions & `redactServiceKeys()` output sanitization
 * - Scope filtering, bounded output size, rate limiting, and RFC 9728 Cognito discovery metadata
 */
import { NO_KEY_EXPOSURE_PROMPT_GUARD, redactServiceKeys } from './crypto.mjs';
import { buildCognitoIssuer } from './cognito-auth.mjs';

export const DEFAULT_MCP_PROTOCOL_VERSION = '2025-03-26';
const DEFAULT_MAX_OUTPUT_CHARS = 32000;

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const err = { code, message: redactServiceKeys(String(message || 'Internal error')) };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id: id ?? null, error: err };
}

function hasRequiredScopes(requiredScopes, grantedScopes) {
  if (!Array.isArray(requiredScopes) || requiredScopes.length === 0) return true;
  if (!Array.isArray(grantedScopes) || grantedScopes.length === 0) return false;
  if (grantedScopes.includes('*')) return true;
  return requiredScopes.every((scope) => grantedScopes.includes(scope));
}

function sanitizeText(text, knownSecrets, maxChars) {
  let clean = redactServiceKeys(String(text ?? ''), knownSecrets);
  if (clean.length > maxChars) {
    clean = `${clean.slice(0, maxChars)}\n...[truncated to ${maxChars} chars; narrow query or paginate]`;
  }
  return clean;
}

function normalizeToolResult(raw, { knownSecrets = [], maxOutputChars = DEFAULT_MAX_OUTPUT_CHARS } = {}) {
  if (raw && typeof raw === 'object' && Array.isArray(raw.content)) {
    return {
      ...raw,
      content: raw.content.map((item) => {
        if (item && item.type === 'text') {
          return { ...item, text: sanitizeText(item.text, knownSecrets, maxOutputChars) };
        }
        return item;
      })
    };
  }
  const serialized = typeof raw === 'string' ? raw : JSON.stringify(raw ?? {});
  return {
    content: [{ type: 'text', text: sanitizeText(serialized, knownSecrets, maxOutputChars) }]
  };
}

/**
 * Creates a stateless JSON-RPC 2.0 MCP server instance.
 */
export function createMcpServer({
  name,
  version = '1.0.0',
  instructions = '',
  protocolVersion = DEFAULT_MCP_PROTOCOL_VERSION,
  tools = [],
  resources = [],
  maxOutputChars = DEFAULT_MAX_OUTPUT_CHARS
} = {}) {
  if (!name || typeof name !== 'string') {
    throw new Error('createMcpServer requires a non-empty server name.');
  }

  const toolMap = new Map();
  for (const tool of tools) {
    if (!tool || typeof tool.name !== 'string' || typeof tool.handler !== 'function') {
      throw new Error('Each MCP tool must define a string `name` and function `handler`.');
    }
    toolMap.set(tool.name, {
      name: tool.name,
      description: tool.description || '',
      inputSchema: tool.inputSchema || { type: 'object', properties: {} },
      annotations: tool.annotations || { readOnlyHint: false },
      scopes: Array.isArray(tool.scopes) ? tool.scopes : [],
      handler: tool.handler
    });
  }

  const resourceMap = new Map();
  for (const res of resources) {
    if (!res || typeof res.uri !== 'string' || typeof res.read !== 'function') {
      throw new Error('Each MCP resource must define a string `uri` and function `read`.');
    }
    resourceMap.set(res.uri, {
      uri: res.uri,
      name: res.name || res.uri,
      description: res.description || '',
      mimeType: res.mimeType || 'application/json',
      scopes: Array.isArray(res.scopes) ? res.scopes : [],
      read: res.read
    });
  }

  const safeInstructions = instructions
    ? `${instructions.trim()}\n\n${NO_KEY_EXPOSURE_PROMPT_GUARD}`
    : NO_KEY_EXPOSURE_PROMPT_GUARD;

  async function dispatchSingle(msg, context = {}) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request.');
    }

    const isNotification = msg.id === undefined || msg.id === null;
    const { id, method, params = {} } = msg;
    const grantedScopes = context.scopes;
    const knownSecrets = context.knownSecrets || [];

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return null;
    }

    if (method === 'initialize') {
      return jsonRpcResult(id, {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
          ...(resourceMap.size > 0 ? { resources: { listChanged: false } } : {})
        },
        serverInfo: { name, version },
        instructions: safeInstructions
      });
    }

    if (method === 'ping') {
      return jsonRpcResult(id, {});
    }

    if (method === 'tools/list') {
      const visibleTools = [];
      for (const tool of toolMap.values()) {
        if (hasRequiredScopes(tool.scopes, grantedScopes)) {
          visibleTools.push({
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
            annotations: tool.annotations
          });
        }
      }
      return jsonRpcResult(id, { tools: visibleTools });
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      const tool = toolMap.get(toolName);
      if (!tool) {
        return jsonRpcError(id, -32602, `Unknown tool: ${String(toolName || '')}`);
      }
      if (!hasRequiredScopes(tool.scopes, grantedScopes)) {
        return jsonRpcError(id, -32003, `Insufficient scope for tool: ${tool.name}`);
      }

      const required = Array.isArray(tool.inputSchema?.required) ? tool.inputSchema.required : [];
      for (const field of required) {
        if (args[field] === undefined || args[field] === null || args[field] === '') {
          return jsonRpcError(id, -32602, `Missing required argument: ${field}`);
        }
      }

      try {
        const result = await tool.handler(args, context);
        return jsonRpcResult(id, normalizeToolResult(result, { knownSecrets, maxOutputChars }));
      } catch (err) {
        const safeMessage = sanitizeText(err?.message || 'Tool execution failed.', knownSecrets, 2000);
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: 'text', text: safeMessage }]
        });
      }
    }

    if (method === 'resources/list') {
      const visibleResources = [];
      for (const res of resourceMap.values()) {
        if (hasRequiredScopes(res.scopes, grantedScopes)) {
          visibleResources.push({
            uri: res.uri,
            name: res.name,
            description: res.description,
            mimeType: res.mimeType
          });
        }
      }
      return jsonRpcResult(id, { resources: visibleResources });
    }

    if (method === 'resources/read') {
      const uri = params?.uri;
      const res = resourceMap.get(uri);
      if (!res) {
        return jsonRpcError(id, -32602, `Unknown resource: ${String(uri || '')}`);
      }
      if (!hasRequiredScopes(res.scopes, grantedScopes)) {
        return jsonRpcError(id, -32003, `Insufficient scope for resource: ${res.uri}`);
      }
      try {
        const raw = await res.read(context);
        const text = typeof raw === 'string' ? raw : JSON.stringify(raw ?? {});
        return jsonRpcResult(id, {
          contents: [
            {
              uri: res.uri,
              mimeType: res.mimeType,
              text: sanitizeText(text, knownSecrets, maxOutputChars)
            }
          ]
        });
      } catch (err) {
        return jsonRpcError(id, -32603, err?.message || 'Failed to read resource.');
      }
    }

    if (isNotification) return null;
    return jsonRpcError(id, -32601, `Method not found: ${method}`);
  }

  async function handleJsonRpc(payload, context = {}) {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return jsonRpcError(null, -32600, 'Empty JSON-RPC batch.');
      }
      const responses = [];
      for (const item of payload) {
        const res = await dispatchSingle(item, context);
        if (res !== null) responses.push(res);
      }
      return responses.length > 0 ? responses : null;
    }
    return dispatchSingle(payload, context);
  }

  return {
    name,
    version,
    instructions: safeInstructions,
    handleJsonRpc
  };
}

/**
 * Builds RFC 9728 OAuth 2.0 Protected Resource Metadata pointing to AWS Cognito
 * for `GET /.well-known/oauth-protected-resource`.
 */
export function createProtectedResourceMetadata({
  resourceUrl,
  cognitoUserPoolId,
  cognitoRegion,
  scopesSupported = ['openid', 'email', 'profile']
} = {}) {
  const issuer = buildCognitoIssuer(cognitoUserPoolId, cognitoRegion);
  return {
    resource: resourceUrl,
    authorization_servers: [issuer],
    bearer_methods_supported: ['header'],
    scopes_supported: scopesSupported
  };
}

/**
 * Creates a framework-agnostic HTTP handler compatible with AWS Lambda Function URL /
 * HTTP API v2 payloads (`{ method, headers, body, ip }`) enforcing auth & rate limiting.
 */
export function createMcpHttpHandler({
  server,
  authenticate = null,
  rateLimiter = null,
  rateLimit = { limit: 60, windowMs: 60_000 },
  resourceMetadataUrl = ''
} = {}) {
  if (!server || typeof server.handleJsonRpc !== 'function') {
    throw new Error('createMcpHttpHandler requires an MCP server created by createMcpServer().');
  }

  return async function handleMcpHttp({ method = 'POST', headers = {}, body = '', ip = 'unknown' } = {}) {
    const normalizedMethod = String(method).toUpperCase();
    if (normalizedMethod !== 'POST') {
      return {
        statusCode: 405,
        headers: { 'content-type': 'application/json', allow: 'POST' },
        body: JSON.stringify({ error: 'Method Not Allowed. Use POST for MCP JSON-RPC requests.' })
      };
    }

    let authContext = {};
    if (typeof authenticate === 'function') {
      try {
        authContext = (await authenticate({ headers, ip })) || {};
      } catch (err) {
        const statusCode = err?.statusCode === 403 ? 403 : 401;
        const wwwAuth = resourceMetadataUrl
          ? `Bearer resource_metadata="${resourceMetadataUrl}"`
          : 'Bearer';
        return {
          statusCode,
          headers: {
            'content-type': 'application/json',
            ...(statusCode === 401 ? { 'www-authenticate': wwwAuth } : {})
          },
          body: JSON.stringify({
            error: redactServiceKeys(err?.message || 'Unauthorized'),
            code: err?.code || 'UNAUTHORIZED'
          })
        };
      }
    }

    if (rateLimiter && typeof rateLimiter.consume === 'function') {
      const rateKey = authContext.sub ? `mcp:user:${authContext.sub}` : `mcp:ip:${ip}`;
      const decision = rateLimiter.consume(rateKey, rateLimit);
      if (!decision.allowed) {
        return {
          statusCode: 429,
          headers: {
            'content-type': 'application/json',
            'retry-after': String(decision.retryAfterSec)
          },
          body: JSON.stringify({ error: 'Rate limit exceeded for MCP endpoint.', code: 'RATE_LIMITED' })
        };
      }
    }

    let parsed;
    try {
      parsed = typeof body === 'string' ? JSON.parse(body || 'null') : body;
    } catch {
      return {
        statusCode: 400,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(jsonRpcError(null, -32700, 'Parse error: invalid JSON payload.'))
      };
    }

    const rpcResponse = await server.handleJsonRpc(parsed, authContext);
    if (rpcResponse === null) {
      return { statusCode: 202, headers: {}, body: '' };
    }

    return {
      statusCode: 200,
      headers: {
        'content-type': 'application/json',
        'cache-control': 'no-store'
      },
      body: JSON.stringify(rpcResponse)
    };
  };
}
