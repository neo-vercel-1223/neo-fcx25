// Tiny Vercel preview app for fork-collision tests. WHO constant differs per branch.
const crypto = require('crypto');
const WHO = 'FORK-O2-1223FEATONE';
const SECRET = 'fcx25-app-secret-v1';

function b64(s) { return Buffer.from(s).toString('base64url'); }
function sig(s) { return crypto.createHmac('sha256', SECRET).update(s).digest('base64url'); }

module.exports = (req, res) => {
  const u = new URL(req.url, 'https://x.invalid');
  const op = u.searchParams.get('op') || 'info';
  const emit = (code, obj, extraHeaders) => {
    res.statusCode = code;
    res.setHeader('content-type', 'application/json');
    res.setHeader('cache-control', 'no-store');
    if (extraHeaders) for (const k of Object.keys(extraHeaders)) res.setHeader(k, extraHeaders[k]);
    res.end(JSON.stringify(obj));
  };
  const cookie = (name) => {
    const h = req.headers.cookie || '';
    for (const part of h.split(';')) {
      const i = part.indexOf('=');
      if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
    }
    return null;
  };

  if (op === 'info' || op === 'env') {
    return emit(200, {
      served_by: WHO,
      host: req.headers.host,
      method: req.method,
      url: req.url,
      VERCEL_ENV: process.env.VERCEL_ENV,
      VERCEL_URL: process.env.VERCEL_URL,
      VERCEL_BRANCH_URL: process.env.VERCEL_BRANCH_URL,
      VERCEL_PROJECT_PRODUCTION_URL: process.env.VERCEL_PROJECT_PRODUCTION_URL,
      VERCEL_GIT_COMMIT_REF: process.env.VERCEL_GIT_COMMIT_REF,
      VERCEL_GIT_COMMIT_SHA: process.env.VERCEL_GIT_COMMIT_SHA,
      VERCEL_GIT_REPO_OWNER: process.env.VERCEL_GIT_REPO_OWNER,
      VERCEL_GIT_REPO_SLUG: process.env.VERCEL_GIT_REPO_SLUG,
      cookie: cookie('sid')
    });
  }
  if (op === 'magic-create') {
    const email = u.searchParams.get('email') || '';
    const token = b64(email) + '.' + sig(b64(email));
    const base = 'https://' + process.env.VERCEL_BRANCH_URL;
    return emit(200, {
      served_by: WHO, email, token,
      base_from_VERCEL_BRANCH_URL: base,
      link: base + '/api/app?op=magic-verify&token=' + encodeURIComponent(token)
    });
  }
  if (op === 'magic-verify') {
    const token = u.searchParams.get('token') || '';
    const i = token.lastIndexOf('.');
    if (i < 1) return emit(400, { error: 'invalid_token' });
    const p = token.slice(0, i), s = token.slice(i + 1);
    if (sig(p) !== s) return emit(400, { error: 'invalid_token' });
    const email = Buffer.from(p, 'base64url').toString();
    const sid = p + '.' + sig('sid:' + p);
    return emit(200, { ok: true, signed_in: true, account: email, served_by: WHO, host: req.headers.host }, { 'set-cookie': 'sid=' + sid + '; Path=/; HttpOnly' });
  }
  if (op === 'account') {
    const sid = cookie('sid');
    if (!sid) return emit(401, { error: 'no_session' });
    const i = sid.lastIndexOf('.');
    if (i < 1) return emit(401, { error: 'no_session' });
    const p = sid.slice(0, i), s = sid.slice(i + 1);
    if (sig('sid:' + p) !== s) return emit(401, { error: 'no_session' });
    return emit(200, { account: Buffer.from(p, 'base64url').toString(), signed_in: true, served_by: WHO, host: req.headers.host });
  }
  if (op === 'capture') {
    // Echo endpoint: records whatever query/cookie reaches this host in its response.
    return emit(200, { served_by: WHO, host: req.headers.host, request_url: req.url, cookie: cookie('sid') });
  }
  return emit(400, { error: 'unknown_op', op });
};
