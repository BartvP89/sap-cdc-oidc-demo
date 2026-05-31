const crypto = require('crypto');

const SESSION_COOKIE = 'sap_cdc_oidc_session';

exports.handler = async (event) => {
  try {
    const cookies = parseCookies(event.headers.cookie || '');
    if (!cookies[SESSION_COOKIE]) {
      return json(401, { error: 'Not logged in.' });
    }

    const session = decryptSession(cookies[SESSION_COOKIE]);
    return json(200, {
      user: session.user || {},
      issuedAt: session.issuedAt
    });
  } catch (error) {
    return json(401, { error: 'Invalid or expired session.' });
  }
};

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
