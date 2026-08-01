const crypto = require('crypto');
const { parseCookie, stringifySetCookie } = require('cookie');

const STATE_COOKIE = 'sap_cdc_oidc_state';
const NONCE_COOKIE = 'sap_cdc_oidc_nonce';
const PKCE_COOKIE = 'sap_cdc_oidc_pkce';
const SESSION_COOKIE = 'sap_cdc_oidc_session';
const EXPECTED_ID_TOKEN_ALG = 'RS256';
const CLOCK_TOLERANCE_SECONDS = 60;
const remoteJwksByUrl = new Map();

let joseModulePromise;

exports.handler = async (event) => {
  try {
    const params = event.queryStringParameters || {};
    if (params.error) {
      throw new Error(params.error_description || params.error);
    }

    if (!params.code || !params.state) {
      throw new Error('Missing authorization code or state.');
    }

    const cookies = parseCookie(event.headers.cookie || '');
    if (!cookies[STATE_COOKIE] || !safeEqual(cookies[STATE_COOKIE], params.state)) {
      throw new Error('Invalid OIDC state.');
    }

    if (!cookies[NONCE_COOKIE]) {
      throw new Error('Missing OIDC nonce.');
    }

    if (!cookies[PKCE_COOKIE]) {
      throw new Error('Missing PKCE verifier.');
    }

    const config = await getConfig();
    const callbackUrl = getRedirectUri(event);
    const tokenResponse = await fetch(config.tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json'
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code: params.code,
        redirect_uri: callbackUrl,
        client_id: config.clientId,
        client_secret: config.clientSecret,
        code_verifier: cookies[PKCE_COOKIE]
      }).toString()
    });

    const tokens = await tokenResponse.json().catch(() => ({}));
    if (!tokenResponse.ok) {
      throw new Error(tokens.error_description || tokens.error || 'Token exchange failed.');
    }

    if (!tokens.id_token) {
      throw new Error('Token response did not include an ID token.');
    }

    const idTokenClaims = await validateIdToken(tokens.id_token, config, cookies[NONCE_COOKIE]);
    const user = await loadUser(config.userInfoEndpoint, tokens.access_token);
    const session = encryptSession({
      user: Object.keys(user).length ? user : idTokenClaims,
      issuedAt: Date.now()
    });

    return {
      statusCode: 302,
      headers: {
        Location: '/account.html',
        'Cache-Control': 'no-store'
      },
      multiValueHeaders: {
        'Set-Cookie': [
          clearCookie(STATE_COOKIE),
          clearCookie(NONCE_COOKIE),
          clearCookie(PKCE_COOKIE),
          serializeCookie(SESSION_COOKIE, session, { maxAge: config.sessionMaxAge })
        ]
      },
      body: ''
    };
  } catch (error) {
    return json(400, { error: error.message });
  }
};

async function loadUser(userInfoEndpoint, accessToken) {
  if (!userInfoEndpoint || !accessToken) {
    return {};
  }

  const response = await fetch(userInfoEndpoint, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json'
    }
  });

  if (!response.ok) {
    throw new Error('Unable to load user info.');
  }

  return response.json();
}

async function getConfig() {
  return {
    issuer: env('SAP_CDC_ISSUER'),
    tokenEndpoint: env('SAP_CDC_TOKEN_URL'),
    userInfoEndpoint: env('SAP_CDC_USERINFO_URL', false),
    clientId: env('SAP_CDC_CLIENT_ID'),
    clientSecret: env('SAP_CDC_CLIENT_SECRET'),
    sessionMaxAge: Number(env('SESSION_MAX_AGE_SECONDS', false) || 3600)
  };
}

async function validateIdToken(idToken, config, expectedNonce) {
  const { createRemoteJWKSet, jwtVerify } = await loadJose();
  const jwks = getRemoteJwks(createRemoteJWKSet);
  const { payload: claims } = await jwtVerify(idToken, jwks, {
    algorithms: [EXPECTED_ID_TOKEN_ALG],
    issuer: config.issuer,
    audience: config.clientId,
    clockTolerance: CLOCK_TOLERANCE_SECONDS,
    requiredClaims: ['exp', 'iat', 'nonce']
  });

  const now = Math.floor(Date.now() / 1000);
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if ((audience.length > 1 && claims.azp !== config.clientId) || (claims.azp && claims.azp !== config.clientId)) {
    throw new Error('Invalid ID token authorized party.');
  }
  if (!Number.isInteger(claims.iat) || claims.iat > now + CLOCK_TOLERANCE_SECONDS || claims.iat >= claims.exp) {
    throw new Error('ID token has an invalid issued-at time.');
  }
  if (claims.nbf !== undefined && (!Number.isInteger(claims.nbf) || claims.nbf > now + CLOCK_TOLERANCE_SECONDS)) {
    throw new Error('ID token is not yet valid.');
  }
  if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, expectedNonce)) {
    throw new Error('Invalid ID token nonce.');
  }
  return claims;
}

function loadJose() {
  if (!joseModulePromise) {
    joseModulePromise = import('jose');
  }
  return joseModulePromise;
}

function getRemoteJwks(createRemoteJWKSet) {
  const jwksUrl = process.env.SAP_CDC_JWKS_URL;
  if (!jwksUrl) {
    throw new Error('Missing environment variable: SAP_CDC_JWKS_URL');
  }
  if (!remoteJwksByUrl.has(jwksUrl)) {
    remoteJwksByUrl.set(jwksUrl, createRemoteJWKSet(new URL(jwksUrl)));
  }
  return remoteJwksByUrl.get(jwksUrl);
}

function getRedirectUri(event) {
  return env('SAP_CDC_REDIRECT_URI');
}

function encryptSession(payload) {
  const key = sessionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag();
  return base64Url(Buffer.concat([iv, tag, encrypted]));
}

function sessionKey() {
  return crypto.createHash('sha256').update(env('SESSION_SECRET')).digest();
}

function serializeCookie(name, value, options = {}) {
  return stringifySetCookie({
    name,
    value,
    path: '/',
    httpOnly: true,
    secure: useSecureCookies(),
    sameSite: 'lax',
    ...options
  });
}

function useSecureCookies() {
  return env('BASE_URL').startsWith('https://');
}

function clearCookie(name) {
  return serializeCookie(name, '', { maxAge: 0 });
}

function base64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function safeEqual(left, right) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function env(name, required = true) {
  const value = process.env[name];
  if (required && !value) {
    throw new Error(`Missing environment variable: ${name}`);
  }
  return value;
}

function json(statusCode, body) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    },
    body: JSON.stringify(body)
  };
}
