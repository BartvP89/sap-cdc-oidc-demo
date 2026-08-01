const crypto = require('crypto');
const { stringifySetCookie } = require('cookie');

const STATE_COOKIE = 'sap_cdc_oidc_state';
const NONCE_COOKIE = 'sap_cdc_oidc_nonce';
const PKCE_COOKIE = 'sap_cdc_oidc_pkce';

exports.handler = async (event) => {
  try {
    const config = await getConfig();
    const state = randomUrlSafe(32);
    const nonce = randomUrlSafe(32);
    const codeVerifier = randomUrlSafe(64);
    const codeChallenge = base64Url(crypto.createHash('sha256').update(codeVerifier).digest());
    const callbackUrl = getRedirectUri(event);
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: config.clientId,
      redirect_uri: callbackUrl,
      scope: config.scope,
      state,
      nonce,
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
          serializeCookie(STATE_COOKIE, state, { maxAge: 600 }),
          serializeCookie(NONCE_COOKIE, nonce, { maxAge: 600 }),
          serializeCookie(PKCE_COOKIE, codeVerifier, { maxAge: 600 })
        ]
      },
      body: ''
    };
  } catch (error) {
    return json(500, { error: error.message });
  }
};

async function getConfig() {
  return {
    authorizationEndpoint: env('SAP_CDC_AUTHORIZE_URL'),
    clientId: env('SAP_CDC_CLIENT_ID'),
    scope: 'openid profile email'
  };
}

function getRedirectUri(event) {
  return env('SAP_CDC_REDIRECT_URI');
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
