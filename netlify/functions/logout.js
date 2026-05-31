const crypto = require('crypto');

const SESSION_COOKIE = 'sap_cdc_oidc_session';

exports.handler = async (event) => {
  const cookies = parseCookies(event.headers.cookie || '');
  const session = cookies[SESSION_COOKIE] ? readSession(cookies[SESSION_COOKIE]) : null;
  const logoutUrl = getLogoutUrl(session && session.idToken);

  return {
    statusCode: 302,
    headers: {
      Location: logoutUrl,
      'Cache-Control': 'no-store',
      'Set-Cookie': clearCookie(SESSION_COOKIE)
    },
    body: ''
  };
};

function getLogoutUrl(idToken) {
  const endpoint = process.env.SAP_CDC_OIDC_END_SESSION_ENDPOINT;
  if (!endpoint) {
    return '/';
  }

  const url = new URL(endpoint);
  const redirectUri = process.env.SAP_CDC_OIDC_POST_LOGOUT_REDIRECT_URI || '/';
  url.searchParams.set('post_logout_redirect_uri', redirectUri);

  if (idToken) {
    url.searchParams.set('id_token_hint', idToken);
  }

  return url.toString();
}

function readSession(value) {
  try {
    return decryptSession(value);
  } catch (error) {
    return null;
  }
}

function decryptSession(value) {
  const buffer = fromBase64Url(value);
  const iv = buffer.subarray(0, 12);
  const tag = buffer.subarray(12, 28);
  const encrypted = buffer.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', sessionKey(), iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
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

function clearCookie(name) {
  return [
    `${name}=`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Lax',
    'Max-Age=0'
  ].join('; ');
}

function fromBase64Url(value) {
  const padded = value + '='.repeat((4 - (value.length % 4)) % 4);
  return Buffer.from(padded.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

function env(name, required = true) {
  const value = process.env[name];
  if (required && !value) {
    throw new Error(`Missing environment variable: ${name}`);
  }
  return value;
}
