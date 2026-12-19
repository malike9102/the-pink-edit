// Shared helpers: Redis (Upstash REST), password hashing, sessions.
const crypto = require('node:crypto');

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

async function redis(...cmd) {
  if (!URL_ || !TOKEN) throw new Error('Database is not connected');
  const r = await fetch(URL_, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

function hashPassword(pw, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return { salt, hash };
}

function checkPassword(pw, salt, hash) {
  const h = crypto.scryptSync(pw, salt, 64);
  const want = Buffer.from(hash, 'hex');
  return want.length === h.length && crypto.timingSafeEqual(h, want);
}

const DAY = 86400;
const SESSION_DAYS = 30;

function cookie(name, value, maxAge) {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

function readCookie(req, name) {
  const c = req.headers.cookie || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}

async function newSession(res, email) {
  const token = crypto.randomBytes(32).toString('hex');
  await redis('SET', `sess:${token}`, email, 'EX', SESSION_DAYS * DAY);
  res.setHeader('Set-Cookie', cookie('pe_session', token, SESSION_DAYS * DAY));
}

async function currentUser(req) {
  const token = readCookie(req, 'pe_session');
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const email = await redis('GET', `sess:${token}`);
  if (!email) return null;
  const raw = await redis('GET', `user:${email}`);
  if (!raw) return null;
  return { email, token, ...JSON.parse(raw) };
}

async function body(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = '';
  for await (const c of req) s += c;
  try { return JSON.parse(s || '{}'); } catch { return {}; }
}

function send(res, status, obj) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
}

module.exports = { redis, hashPassword, checkPassword, newSession, currentUser, cookie, body, send };
