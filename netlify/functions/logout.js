const { stringifySetCookie } = require('cookie');

const SESSION_COOKIE = 'sap_cdc_oidc_session';

exports.handler = async (event) => {
  return {
    statusCode: 302,
    headers: {
      Location: '/',
      'Cache-Control': 'no-store',
      'Set-Cookie': clearCookie(SESSION_COOKIE)
    },
    body: ''
  };
};

function clearCookie(name) {
  return stringifySetCookie({
    name,
    value: '',
    path: '/',
    httpOnly: true,
    secure: useSecureCookies(),
    sameSite: 'lax',
    maxAge: 0
  });
}

function useSecureCookies() {
  const baseUrl = process.env.BASE_URL;
  if (!baseUrl) {
    throw new Error('Missing environment variable: BASE_URL');
  }
  return baseUrl.startsWith('https://');
}
