// GET /api/data -> {faves, done, look}
// PUT /api/data  {faves, done, look} -> saves the signed-in user's stuff
const { redis, currentUser, body, send } = require('./_lib');

const ID = /^[a-z0-9-]{1,40}$/;

module.exports = async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return send(res, 401, { error: 'Not signed in' });
    const key = `data:${u.email}`;

    if (req.method === 'GET') {
      const raw = await redis('GET', key);
      return send(res, 200, raw ? JSON.parse(raw) : { faves: [], done: {} });
    }
    if (req.method === 'PUT') {
      const b = await body(req);
      const faves = Array.isArray(b.faves) ? b.faves.filter(x => typeof x === 'string' && ID.test(x)).slice(0, 200) : [];
      const done = {};
      if (b.done && typeof b.done === 'object') {
        for (const [look, steps] of Object.entries(b.done).slice(0, 30)) {
          if (ID.test(look) && Array.isArray(steps)) done[look] = steps.filter(n => Number.isInteger(n) && n >= 0 && n < 50).slice(0, 50);
        }
      }
      const look = typeof b.look === 'string' && ID.test(b.look) ? b.look : undefined;
      await redis('SET', key, JSON.stringify({ faves, done, look }));
      return send(res, 200, { ok: true });
    }
    return send(res, 405, { error: 'Method not allowed' });
  } catch (e) {
    return send(res, 500, { error: 'Could not save. Please try again.' });
  }
};
