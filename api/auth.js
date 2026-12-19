// POST /api/auth  {action: 'signup'|'login'|'logout', name?, email?, password?}
// GET  /api/auth  -> the signed-in user, or 401
const { redis, hashPassword, checkPassword, newSession, currentUser, cookie, body, send } = require('./_lib');

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/;

module.exports = async (req, res) => {
  try {
    if (req.method === 'GET') {
      const u = await currentUser(req);
      return u ? send(res, 200, { name: u.name, email: u.email }) : send(res, 401, { error: 'Not signed in' });
    }
    if (req.method !== 'POST') return send(res, 405, { error: 'Method not allowed' });

    const b = await body(req);
    const action = b.action;

    if (action === 'logout') {
      const u = await currentUser(req);
      if (u) await redis('DEL', `sess:${u.token}`);
      res.setHeader('Set-Cookie', cookie('pe_session', '', 0));
      return send(res, 200, { ok: true });
    }

    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (!EMAIL.test(email)) return send(res, 400, { error: 'Enter a valid email address.' });

    // basic brute-force protection: 10 tries per email per 15 minutes
    const tries = await redis('INCR', `tries:${email}`);
    if (tries === 1) await redis('EXPIRE', `tries:${email}`, 900);
    if (tries > 10) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });

    if (action === 'signup') {
      const name = String(b.name || '').trim().slice(0, 60);
      if (!name) return send(res, 400, { error: 'Enter your name.' });
      if (password.length < 8) return send(res, 400, { error: 'Use at least 8 characters for your password.' });
      const { salt, hash } = hashPassword(password);
      const created = await redis('SET', `user:${email}`, JSON.stringify({ name, salt, hash, created: Date.now() }), 'NX');
      if (created !== 'OK') return send(res, 409, { error: 'An account with this email already exists. Sign in instead.' });
      await redis('SET', `data:${email}`, JSON.stringify({ faves: [], done: {} }));
      await newSession(res, email);
      await redis('DEL', `tries:${email}`);
      return send(res, 200, { name, email });
    }

    if (action === 'login') {
      const raw = await redis('GET', `user:${email}`);
      const u = raw && JSON.parse(raw);
      if (!u || !checkPassword(password, u.salt, u.hash)) return send(res, 401, { error: 'That email and password don’t match.' });
      await newSession(res, email);
      await redis('DEL', `tries:${email}`);
      return send(res, 200, { name: u.name, email });
    }

    return send(res, 400, { error: 'Unknown action' });
  } catch (e) {
    return send(res, 500, { error: 'Something went wrong. Please try again.' });
  }
};
