const crypto = require('crypto');

const STATE_COOKIE = 'sap_cdc_oidc_state';
const PKCE_COOKIE = 'sap_cdc_oidc_pkce';
const SESSION_COOKIE = 'sap_cdc_oidc_session';

exports.handler = async (event) => {
  try {
    const params = event.queryStringParameters || {};
    if (params.error) {
      throw new Error(params.error_description || params.error);
    }

    if (!params.code || !params.state) {
      throw new Error('Missing authorization code or state.');
    }

    const cookies = parseCookies(event.headers.cookie || '');
    if (!cookies[STATE_COOKIE] || cookies[STATE_COOKIE] !== params.state) {
      throw new Error('Invalid OIDC state.');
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

    const user = await loadUser(config.userInfoEndpoint, tokens.access_token);
    const session = encryptSession({
      user,
      idToken: tokens.id_token,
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
          clearCookie(PKCE_COOKIE),
          cookie(SESSION_COOKIE, session, { maxAge: config.sessionMaxAge })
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
  const issuer = env('SAP_CDC_OIDC_ISSUER', false);
  const discovery = issuer ? await discover(issuer) : {};
  const tokenEndpoint = env('SAP_CDC_OIDC_TOKEN_ENDPOINT', false) || discovery.token_endpoint;
  const userInfoEndpoint = env('SAP_CDC_OIDC_USERINFO_ENDPOINT', false) || discovery.userinfo_endpoint;

  if (!tokenEndpoint) {
    throw new Error('Set SAP_CDC_OIDC_TOKEN_ENDPOINT or SAP_CDC_OIDC_ISSUER.');
  }

  return {
    tokenEndpoint,
    userInfoEndpoint,
    clientId: env('SAP_CDC_OIDC_CLIENT_ID'),
    clientSecret: env('SAP_CDC_OIDC_CLIENT_SECRET'),
    sessionMaxAge: Number(env('SESSION_MAX_AGE_SECONDS', false) || 3600)
  };
}

async function discover(issuer) {
  const response = await fetch(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
  if (!response.ok) {
    throw new Error('Unable to load OIDC discovery document.');
  }
  return response.json();
}

function getRedirectUri(event) {
  if (process.env.SAP_CDC_OIDC_REDIRECT_URI) {
    return process.env.SAP_CDC_OIDC_REDIRECT_URI;
  }

  const proto = event.headers['x-forwarded-proto'] || 'https';
  const host = event.headers.host;
  return `${proto}://${host}/.netlify/functions/callback`;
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

function parseCookies(header) {
  return header.split(';').reduce((cookies, part) => {
    const [name, ...valueParts] = part.trim().split('=');
    if (!name) return cookies;
    cookies[name] = decodeURIComponent(valueParts.join('=') || '');
    return cookies;
  }, {});
}

function cookie(name, value, options = {}) {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Lax'
  ];

  if (options.maxAge !== undefined) {
    parts.push(`Max-Age=${options.maxAge}`);
  }

  return parts.join('; ');
}

function clearCookie(name) {
  return cookie(name, '', { maxAge: 0 });
}

function base64Url(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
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
