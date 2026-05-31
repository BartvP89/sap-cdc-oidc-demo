const crypto = require('crypto');

const STATE_COOKIE = 'sap_cdc_oidc_state';
const PKCE_COOKIE = 'sap_cdc_oidc_pkce';

exports.handler = async (event) => {
  try {
    const config = await getConfig();
    const state = randomUrlSafe(32);
    const codeVerifier = randomUrlSafe(64);
    const codeChallenge = base64Url(crypto.createHash('sha256').update(codeVerifier).digest());
    const callbackUrl = getRedirectUri(event);
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: config.clientId,
      redirect_uri: callbackUrl,
      scope: config.scope,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256'
    });

    const screen = event.queryStringParameters && event.queryStringParameters.screen;
    if (screen) {
      params.set('screen', screen);
    }

    return {
      statusCode: 302,
      headers: {
        Location: `${config.authorizationEndpoint}?${params.toString()}`,
        'Cache-Control': 'no-store'
      },
      multiValueHeaders: {
        'Set-Cookie': [
          cookie(STATE_COOKIE, state, { maxAge: 600 }),
          cookie(PKCE_COOKIE, codeVerifier, { maxAge: 600 })
        ]
      },
      body: ''
    };
  } catch (error) {
    return json(500, { error: error.message });
  }
};

async function getConfig() {
  const issuer = env('SAP_CDC_OIDC_ISSUER', false);
  const discovery = issuer ? await discover(issuer) : {};
  const authorizationEndpoint = env('SAP_CDC_OIDC_AUTHORIZATION_ENDPOINT', false) || discovery.authorization_endpoint;

  if (!authorizationEndpoint) {
    throw new Error('Set SAP_CDC_OIDC_AUTHORIZATION_ENDPOINT or SAP_CDC_OIDC_ISSUER.');
  }

  return {
    authorizationEndpoint,
    clientId: env('SAP_CDC_OIDC_CLIENT_ID'),
    scope: env('SAP_CDC_OIDC_SCOPE', false) || 'openid profile email'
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

function randomUrlSafe(size) {
  return base64Url(crypto.randomBytes(size));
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
