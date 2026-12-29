/**
 * Zero-dependency AWS Cognito RS256 JWKS JWT verifier & fail-closed guard (Node.js >= 20).
 *
 * Enforces:
 * - Explicit RS256 algorithm allowlist (rejects `none`, `HS256`, etc.)
 * - Cached JWKS lookup (`/.well-known/jwks.json`) with bounded unknown-kid refresh
 * - Strict `iss`, `token_use`, `aud` / `client_id`, `exp`, `nbf`, and `email_verified` validation
 * - Dual-pool support (tenant `users` pool + separate invite-only `admins` pool)
 * - 2FA / MFA claim extraction & enforcement (TOTP, SMS, Email OTP via `amr`/`acr`)
 * - Fail-closed production check (`assertCognitoConfiguredInProd`) & non-obvious admin path validation (`assertNonObviousAdminPath`)
 */
import crypto from 'node:crypto';
import { httpErr } from './crypto.mjs';

const DEFAULT_JWKS_TTL_MS = 60 * 60 * 1000; // 1 hour
const MIN_REFRESH_INTERVAL_MS = 30 * 1000; // Prevent JWKS refresh flooding on unknown kids
const DEFAULT_CLOCK_SKEW_SEC = 30;

export const SUPPORTED_MFA_METHODS = Object.freeze(['totp', 'sms', 'email']);

export const COGNITO_MFA_CHALLENGES = Object.freeze({
  totp: 'SOFTWARE_TOKEN_MFA',
  sms: 'SMS_MFA',
  email: 'EMAIL_OTP',
  setup: 'MFA_SETUP',
  selectMfa: 'SELECT_MFA_TYPE',
  selectChallenge: 'SELECT_CHALLENGE'
});

const AMR_TO_MFA_METHOD = Object.freeze({
  otp: 'totp',
  totp: 'totp',
  software_token_mfa: 'totp',
  sms: 'sms',
  sms_mfa: 'sms',
  email_otp: 'email',
  email_mfa: 'email'
});

const FORBIDDEN_ADMIN_ROOT_SEGMENTS = new Set([
  'admin',
  'admins',
  'administrator',
  'administrators',
  'wp-admin',
  'wp-login',
  'wp-login.php',
  'panel',
  'cpanel',
  'manage',
  'management',
  'manager',
  'backoffice',
  'back-office',
  'console',
  'ops',
  'operations',
  'internal',
  'staff',
  'superuser',
  'sysadmin',
  'root',
  'control',
  'control-panel',
  'portal',
  'cms',
  'moderator',
  'mod',
  'secret',
  'private',
  'dashboard',
  'login'
]);

function decodeBase64UrlJson(segment, label) {
  try {
    const raw = Buffer.from(segment, 'base64url').toString('utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Not a JSON object');
    }
    return parsed;
  } catch {
    throw httpErr(401, `Malformed JWT ${label}.`, 'INVALID_TOKEN');
  }
}

export function extractBearerToken(headersOrReq) {
  const headers = headersOrReq?.headers ?? headersOrReq ?? {};
  const raw = headers.authorization ?? headers.Authorization ?? '';
  if (typeof raw !== 'string') return '';
  const match = raw.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : '';
}

export function resolveCognitoRegion(userPoolId, explicitRegion) {
  if (explicitRegion && typeof explicitRegion === 'string') return explicitRegion.trim();
  if (typeof userPoolId === 'string' && userPoolId.includes('_')) {
    return userPoolId.split('_')[0];
  }
  return process.env.AWS_REGION || 'eu-west-2';
}

export function buildCognitoIssuer(userPoolId, explicitRegion) {
  const region = resolveCognitoRegion(userPoolId, explicitRegion);
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
}

/**
 * Validates that an admin UI/portal mount path is non-obvious.
 * - Always rejects obvious/predictable paths (e.g. `/admin`, `/admin/*`, `/dashboard/admin`,
 *   `/wp-admin`, `/console`, `/ops`, `/panel`, `/manage`, `/backoffice`).
 * - Allows non-obvious internal paths (e.g. `/_cp/console`) as well as high-entropy slugs
 *   (e.g. `/x7k9m2p4q8r1w5n3`). Pass `{ requireHighEntropy: true }` to enforce >= 16-char
 *   mixed alphanumeric entropy for newly provisioned opaque paths.
 * Returns the normalized path (leading `/`, no trailing `/`).
 */
export function assertNonObviousAdminPath(
  adminPath,
  { minLength = 8, minUniqueChars = 6, requireHighEntropy = false } = {}
) {
  if (typeof adminPath !== 'string' || !adminPath.trim()) {
    throw httpErr(
      500,
      'ADMIN_PATH must be configured to a non-obvious path.',
      'INVALID_ADMIN_PATH'
    );
  }
  const trimmed = adminPath.trim();
  if (!trimmed.startsWith('/') || trimmed.includes('?') || trimmed.includes('#') || trimmed.includes('//')) {
    throw httpErr(
      500,
      'ADMIN_PATH must start with "/" and contain only clean URL path segments.',
      'INVALID_ADMIN_PATH'
    );
  }
  const normalized = trimmed.length > 1 ? trimmed.replace(/\/+$/, '') : trimmed;
  if (!/^\/[A-Za-z0-9._~/-]+$/.test(normalized)) {
    throw httpErr(
      500,
      'ADMIN_PATH contains disallowed characters.',
      'INVALID_ADMIN_PATH'
    );
  }
  const segments = normalized.slice(1).split('/');
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const lower = seg.toLowerCase();
    if (!seg || seg === '.' || seg === '..') {
      throw httpErr(500, 'ADMIN_PATH must not contain dot segments.', 'INVALID_ADMIN_PATH');
    }
    if (
      (i === 0 && FORBIDDEN_ADMIN_ROOT_SEGMENTS.has(lower)) ||
      lower.startsWith('admin') ||
      lower.startsWith('wp-admin') ||
      lower.startsWith('wp-login')
    ) {
      throw httpErr(
        500,
        `ADMIN_PATH segment "${seg}" is too obvious/predictable; use a non-obvious path (e.g. "/_cp/console" or a high-entropy opaque slug).`,
        'OBVIOUS_ADMIN_PATH'
      );
    }
  }
  const slugBody = segments.join('');
  const effectiveMinLength = requireHighEntropy ? Math.max(minLength, 16) : minLength;
  const effectiveMinUnique = requireHighEntropy ? Math.max(minUniqueChars, 8) : minUniqueChars;
  if (slugBody.length < effectiveMinLength) {
    throw httpErr(
      500,
      `ADMIN_PATH must be at least ${effectiveMinLength} non-slash characters long.`,
      'WEAK_ADMIN_PATH'
    );
  }
  const uniqueChars = new Set(slugBody.toLowerCase()).size;
  if (uniqueChars < effectiveMinUnique) {
    throw httpErr(
      500,
      'ADMIN_PATH has insufficient character diversity.',
      'WEAK_ADMIN_PATH'
    );
  }
  if (requireHighEntropy && !(/[A-Za-z]/.test(slugBody) && /[0-9]/.test(slugBody))) {
    throw httpErr(
      500,
      'ADMIN_PATH must include mixed alphanumeric characters when requireHighEntropy is enabled.',
      'WEAK_ADMIN_PATH'
    );
  }
  return normalized;
}

/**
 * Fails closed in production (`STATE_BUCKET` or `NODE_ENV === 'production'`) if a service
 * requiring authentication is deployed without AWS Cognito configured.
 */
export function assertCognitoConfiguredInProd(
  env = process.env,
  { requireAdminPool = false, requireAdminPath = false } = {}
) {
  const isProd = Boolean(env.STATE_BUCKET) || env.NODE_ENV === 'production';
  if (!isProd) return false;

  if (!env.COGNITO_USER_POOL_ID || !env.COGNITO_CLIENT_ID) {
    throw httpErr(
      500,
      'AWS Cognito is required in production (COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID must be set).',
      'COGNITO_NOT_CONFIGURED'
    );
  }
  if (requireAdminPool && (!env.COGNITO_ADMIN_USER_POOL_ID || !env.COGNITO_ADMIN_CLIENT_ID)) {
    throw httpErr(
      500,
      'Invite-only admin Cognito pool is required in production (COGNITO_ADMIN_USER_POOL_ID and COGNITO_ADMIN_CLIENT_ID must be set).',
      'COGNITO_ADMIN_NOT_CONFIGURED'
    );
  }
  if (requireAdminPath) {
    assertNonObviousAdminPath(env.ADMIN_PATH);
  }
  return true;
}

/**
 * Extracts normalized 2FA/MFA factors from Cognito JWT `amr` / `cognito:amr` and `acr` claims.
 */
export function extractMfaFactors(claims) {
  const rawAmr = Array.isArray(claims?.amr)
    ? claims.amr
    : Array.isArray(claims?.['cognito:amr'])
      ? claims['cognito:amr']
      : [];
  const amr = [];
  for (const entry of rawAmr) {
    if (typeof entry !== 'string') continue;
    const normalized = entry.trim().toLowerCase();
    if (normalized && !amr.includes(normalized)) {
      amr.push(normalized);
    }
  }

  const acr = typeof claims?.acr === 'string' && claims.acr.trim() ? claims.acr.trim() : null;
  const mfaMethods = [];
  for (const factor of amr) {
    const mapped = AMR_TO_MFA_METHOD[factor];
    if (mapped && !mfaMethods.includes(mapped)) {
      mfaMethods.push(mapped);
    }
  }

  let mfaVerified = false;
  if (
    amr.includes('mfa') ||
    amr.includes('hwk') ||
    amr.includes('fido') ||
    amr.includes('webauthn')
  ) {
    mfaVerified = true;
  } else if (mfaMethods.length > 0) {
    mfaVerified = !(acr === 'urn:cognito:loa:2' && !amr.includes('pwd'));
  }

  return {
    mfaVerified,
    mfaMethods,
    amr,
    acr
  };
}

/**
 * Verifies that a Cognito identity or JWT claims payload completed 2FA/MFA
 * (and optionally restricts to specific MFA methods: `'totp'`, `'sms'`, `'email'`).
 */
export function assertMfaVerified(identityOrClaims, { allowedMethods = null } = {}) {
  const { mfaVerified, mfaMethods } =
    identityOrClaims &&
    typeof identityOrClaims === 'object' &&
    typeof identityOrClaims.mfaVerified === 'boolean' &&
    Array.isArray(identityOrClaims.mfaMethods)
      ? { mfaVerified: identityOrClaims.mfaVerified, mfaMethods: identityOrClaims.mfaMethods }
      : extractMfaFactors(identityOrClaims);

  if (!mfaVerified) {
    throw httpErr(403, 'Multi-factor authentication (2FA) is required.', 'MFA_REQUIRED');
  }

  if (Array.isArray(allowedMethods) && allowedMethods.length > 0) {
    const allowed = allowedMethods.map((m) => String(m).trim().toLowerCase()).filter(Boolean);
    if (allowed.length > 0 && !mfaMethods.some((m) => allowed.includes(m))) {
      throw httpErr(
        403,
        `MFA method not permitted; allowed methods: ${allowed.join(', ')}.`,
        'MFA_METHOD_NOT_ALLOWED'
      );
    }
  }

  return { mfaVerified: true, mfaMethods };
}

/**
 * Builds an RFC-compliant `otpauth://totp/...` enrollment URI for authenticator apps
 * from a Cognito `AssociateSoftwareToken` Base32 secret.
 */
export function buildTotpOtpAuthUri({ issuer, accountName, secret, digits = 6, period = 30 } = {}) {
  const cleanIssuer = typeof issuer === 'string' ? issuer.trim() : '';
  const cleanAccount = typeof accountName === 'string' ? accountName.trim() : '';
  if (!cleanIssuer || cleanIssuer.includes(':') || !cleanAccount) {
    throw httpErr(
      400,
      'TOTP URI requires a non-empty issuer (without ":") and accountName.',
      'INVALID_TOTP_PARAMS'
    );
  }
  if (digits !== 6 && digits !== 8) {
    throw httpErr(400, 'TOTP digits must be 6 or 8.', 'INVALID_TOTP_PARAMS');
  }
  if (!Number.isInteger(period) || period <= 0) {
    throw httpErr(400, 'TOTP period must be a positive integer.', 'INVALID_TOTP_PARAMS');
  }

  const cleanSecret = typeof secret === 'string' ? secret.replace(/\s+/g, '').toUpperCase() : '';
  if (!/^[A-Z2-7]{16,}=*$/.test(cleanSecret)) {
    throw httpErr(400, 'TOTP secret must be a valid Base32 string.', 'INVALID_TOTP_SECRET');
  }

  const label = `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAccount)}`;
  return (
    `otpauth://totp/${label}` +
    `?secret=${cleanSecret}` +
    `&issuer=${encodeURIComponent(cleanIssuer)}` +
    `&algorithm=SHA1` +
    `&digits=${digits}` +
    `&period=${period}`
  );
}

/**
 * Creates a strict RS256 AWS Cognito JWT verifier backed by in-memory JWKS caching.
 */
export function createCognitoVerifier({
  userPoolId,
  clientId,
  region,
  tokenUse = 'id',
  requireEmailVerified = true,
  requireMfa = false,
  allowedMfaMethods = null,
  clockSkewSec = DEFAULT_CLOCK_SKEW_SEC,
  jwksTtlMs = DEFAULT_JWKS_TTL_MS,
  jwksFetcher = null
} = {}) {
  if (!userPoolId || !clientId) {
    throw new Error('createCognitoVerifier requires both userPoolId and clientId.');
  }
  const allowedTokenUses = Array.isArray(tokenUse) ? tokenUse : [tokenUse];
  const issuer = buildCognitoIssuer(userPoolId, region);
  const jwksUrl = `${issuer}/.well-known/jwks.json`;

  let cachedKeys = new Map();
  let cacheExpiresAt = 0;
  let lastFetchAt = 0;
  let inFlightFetch = null;

  async function loadJwks(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && cachedKeys.size > 0 && now < cacheExpiresAt) {
      return cachedKeys;
    }
    if (forceRefresh && now - lastFetchAt < MIN_REFRESH_INTERVAL_MS && cachedKeys.size > 0) {
      return cachedKeys;
    }
    if (inFlightFetch) return inFlightFetch;

    inFlightFetch = (async () => {
      let body;
      if (typeof jwksFetcher === 'function') {
        body = await jwksFetcher(jwksUrl);
      } else {
        const res = await fetch(jwksUrl, {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(5000)
        });
        if (!res.ok) {
          throw httpErr(503, 'Unable to fetch Cognito JWKS.', 'JWKS_FETCH_FAILED');
        }
        body = await res.json();
      }

      if (!body || !Array.isArray(body.keys)) {
        throw httpErr(503, 'Invalid Cognito JWKS payload.', 'JWKS_INVALID');
      }

      const nextMap = new Map();
      for (const jwk of body.keys) {
        if (jwk && typeof jwk.kid === 'string' && jwk.kty === 'RSA') {
          nextMap.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: 'jwk' }));
        }
      }
      cachedKeys = nextMap;
      lastFetchAt = Date.now();
      cacheExpiresAt = lastFetchAt + jwksTtlMs;
      return cachedKeys;
    })();

    try {
      return await inFlightFetch;
    } finally {
      inFlightFetch = null;
    }
  }

  async function verifyToken(token, { nowSec = Math.floor(Date.now() / 1000) } = {}) {
    if (!token || typeof token !== 'string') {
      throw httpErr(401, 'Missing bearer token.', 'MISSING_TOKEN');
    }

    const parts = token.split('.');
    if (parts.length !== 3) {
      throw httpErr(401, 'Malformed JWT format.', 'INVALID_TOKEN');
    }

    const [encodedHeader, encodedPayload, encodedSig] = parts;
    const header = decodeBase64UrlJson(encodedHeader, 'header');

    // Explicit RS256 allowlist — strictly rejects `none`, `HS256`, etc.
    if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
      throw httpErr(401, 'Unsupported JWT algorithm or missing key ID.', 'INVALID_TOKEN_ALG');
    }

    const payload = decodeBase64UrlJson(encodedPayload, 'payload');

    if (payload.iss !== issuer) {
      throw httpErr(401, 'Invalid token issuer.', 'INVALID_TOKEN_ISS');
    }

    if (!allowedTokenUses.includes(payload.token_use)) {
      throw httpErr(401, 'Invalid token_use claim.', 'INVALID_TOKEN_USE');
    }

    if (payload.token_use === 'id') {
      const audOk = Array.isArray(payload.aud)
        ? payload.aud.includes(clientId)
        : payload.aud === clientId;
      if (!audOk) {
        throw httpErr(401, 'Invalid token audience.', 'INVALID_TOKEN_AUD');
      }
      if (requireEmailVerified && payload.email_verified !== true) {
        throw httpErr(403, 'Verified email address is required.', 'EMAIL_NOT_VERIFIED');
      }
    } else if (payload.token_use === 'access') {
      if (payload.client_id !== clientId) {
        throw httpErr(401, 'Invalid access token client_id.', 'INVALID_TOKEN_CLIENT');
      }
    }

    if (typeof payload.exp !== 'number' || nowSec > payload.exp + clockSkewSec) {
      throw httpErr(401, 'Token has expired.', 'TOKEN_EXPIRED');
    }
    if (typeof payload.nbf === 'number' && nowSec + clockSkewSec < payload.nbf) {
      throw httpErr(401, 'Token is not yet valid.', 'TOKEN_NOT_ACTIVE');
    }
    if (typeof payload.sub !== 'string' || !payload.sub) {
      throw httpErr(401, 'Token is missing subject claim.', 'INVALID_TOKEN_SUB');
    }

    let keys = await loadJwks(false);
    let publicKey = keys.get(header.kid);
    if (!publicKey) {
      keys = await loadJwks(true);
      publicKey = keys.get(header.kid);
    }
    if (!publicKey) {
      throw httpErr(401, 'Unknown Cognito signing key.', 'UNKNOWN_KID');
    }

    const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'utf8');
    const signature = Buffer.from(encodedSig, 'base64url');
    const valid = crypto.verify('RSA-SHA256', signingInput, publicKey, signature);
    if (!valid) {
      throw httpErr(401, 'Invalid JWT signature.', 'INVALID_SIGNATURE');
    }

    const mfa = extractMfaFactors(payload);
    if (requireMfa) {
      assertMfaVerified(mfa, { allowedMethods: allowedMfaMethods });
    }

    const scopes =
      typeof payload.scope === 'string'
        ? payload.scope.split(/\s+/).filter(Boolean)
        : [];
    const groups = Array.isArray(payload['cognito:groups']) ? payload['cognito:groups'] : [];

    return {
      sub: payload.sub,
      email: typeof payload.email === 'string' ? payload.email : null,
      emailVerified: payload.email_verified === true,
      tokenUse: payload.token_use,
      groups,
      scopes,
      mfaVerified: mfa.mfaVerified,
      mfaMethods: mfa.mfaMethods,
      amr: mfa.amr,
      acr: mfa.acr,
      claims: payload
    };
  }

  return {
    issuer,
    jwksUrl,
    verifyToken,
    clearCache() {
      cachedKeys = new Map();
      cacheExpiresAt = 0;
    }
  };
}

/**
 * Convenience helper to create separate User and Admin pool verifiers from environment variables.
 */
export function createDualPoolCognitoVerifiers(env = process.env, options = {}) {
  const userVerifier =
    env.COGNITO_USER_POOL_ID && env.COGNITO_CLIENT_ID
      ? createCognitoVerifier({
          userPoolId: env.COGNITO_USER_POOL_ID,
          clientId: env.COGNITO_CLIENT_ID,
          region: env.AWS_REGION,
          tokenUse: options.userTokenUse ?? ['id', 'access'],
          requireEmailVerified: options.requireEmailVerified ?? true,
          requireMfa: options.requireUserMfa ?? false,
          allowedMfaMethods: options.allowedUserMfaMethods ?? null,
          jwksFetcher: options.userJwksFetcher
        })
      : null;

  const adminVerifier =
    env.COGNITO_ADMIN_USER_POOL_ID && env.COGNITO_ADMIN_CLIENT_ID
      ? createCognitoVerifier({
          userPoolId: env.COGNITO_ADMIN_USER_POOL_ID,
          clientId: env.COGNITO_ADMIN_CLIENT_ID,
          region: env.AWS_REGION,
          tokenUse: options.adminTokenUse ?? 'id',
          requireEmailVerified: options.requireAdminEmailVerified ?? true,
          requireMfa: options.requireAdminMfa ?? false,
          allowedMfaMethods: options.allowedAdminMfaMethods ?? null,
          jwksFetcher: options.adminJwksFetcher
        })
      : null;

  return { userVerifier, adminVerifier };
}
