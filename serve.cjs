// Tiny server for Paperline. Run: node sportsbook/serve.cjs  then open http://localhost:5180
// Serves the app, relays ESPN's public JSON, and stores accounts (username + password) with each account's saved state.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = __dirname, port = +process.env.PORT || 5180;
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml' };

/* ---------- account store: data/accounts.json (never served to the browser) ---------- */
const DATA_DIR = path.join(root, 'data'), DB_FILE = path.join(DATA_DIR, 'accounts.json');
let db = { users: {}, sessions: {} };
try { const d = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); db.users = d.users || {}; db.sessions = d.sessions || {}; } catch (e) {}
let writeTimer = null;
function writeNow() {
  clearTimeout(writeTimer); writeTimer = null;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DB_FILE);
}
function persist() { if (!writeTimer) writeTimer = setTimeout(writeNow, 150); }
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { if (writeTimer) writeNow(); process.exit(0); });

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hashPw = (pw, salt) => new Promise((ok, no) => crypto.scrypt(pw, salt, 64, (e, k) => e ? no(e) : ok(k.toString('hex'))));
const USER_RE = /^[A-Za-z0-9_.-]{3,20}$/;
const SESSION_DAYS = 90;
const fails = new Map(); // username -> {n, t}: slows down password guessing

function readBody(req, limit) {
  return new Promise((ok, no) => {
    let n = 0; const parts = [];
    req.on('data', c => { n += c.length; if (n > limit) { no(Object.assign(new Error('Too much data'), { code: 413 })); req.destroy(); } else parts.push(c); });
    req.on('end', () => { try { ok(parts.length ? JSON.parse(Buffer.concat(parts).toString('utf8')) : {}); } catch (e) { no(Object.assign(new Error('Bad request'), { code: 400 })); } });
    req.on('error', no);
  });
}
function send(res, code, obj) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); }
function newSession(key) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[sha(token)] = { u: key, t: Date.now(), seen: Date.now() }; // only the token's hash is stored
  persist(); return token;
}
function whoIs(req) {
  const m = (req.headers.authorization || '').match(/^Bearer ([a-f0-9]{64})$/); if (!m) return null;
  const sid = sha(m[1]), s = db.sessions[sid]; if (!s) return null;
  if (Date.now() - s.seen > SESSION_DAYS * 864e5) { delete db.sessions[sid]; persist(); return null; }
  const user = db.users[s.u]; if (!user) return null;
  s.seen = Date.now(); return { sid, key: s.u, user };
}

async function api(req, res, p) {
  try {
    if (p === '/api/ping') return send(res, 200, { ok: true });
    if (req.method === 'POST' && (p === '/api/signup' || p === '/api/login')) {
      const b = await readBody(req, 4096);
      const name = String(b.username || '').trim(), pw = String(b.password || ''), key = name.toLowerCase();
      if (p === '/api/signup') {
        if (!USER_RE.test(name)) return send(res, 400, { error: 'Usernames are 3–20 letters, numbers, dots, dashes or underscores.' });
        if (pw.length < 6 || pw.length > 100) return send(res, 400, { error: 'Passwords need at least 6 characters.' });
        if (db.users[key]) return send(res, 409, { error: 'That username is taken.' });
        const salt = crypto.randomBytes(16).toString('hex'), hash = await hashPw(pw, salt);
        if (db.users[key]) return send(res, 409, { error: 'That username is taken.' });
        db.users[key] = { u: name, salt, hash, created: Date.now(), rev: 0, state: null };
        return send(res, 200, { token: newSession(key), username: name, rev: 0, state: null });
      }
      const f = fails.get(key);
      if (f && f.n >= 5 && Date.now() - f.t < 60000) return send(res, 429, { error: 'Too many tries. Wait a minute, then try again.' });
      const rec = db.users[key];
      const hash = await hashPw(pw, rec ? rec.salt : '00000000000000000000000000000000');
      if (!rec || !crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(rec.hash, 'hex'))) {
        const g = f && Date.now() - f.t < 60000 ? f : { n: 0 }; g.n++; g.t = Date.now(); fails.set(key, g);
        return send(res, 401, { error: 'Wrong username or password.' });
      }
      fails.delete(key);
      return send(res, 200, { token: newSession(key), username: rec.u, rev: rec.rev, state: rec.state });
    }
    const who = whoIs(req);
    if (!who) return send(res, 401, { error: 'Please log in again.' });
    if (p === '/api/logout' && req.method === 'POST') { delete db.sessions[who.sid]; persist(); return send(res, 200, { ok: true }); }
    if (p === '/api/state' && req.method === 'GET') {
      const have = +new URL(req.url, 'http://x').searchParams.get('rev');
      return send(res, 200, have === who.user.rev ? { rev: who.user.rev } : { rev: who.user.rev, state: who.user.state });
    }
    if (p === '/api/state' && req.method === 'PUT') {
      const b = await readBody(req, 4e6);
      if (!b.state || typeof b.state !== 'object' || Array.isArray(b.state)) return send(res, 400, { error: 'Nothing to save.' });
      // Saves must build on the latest copy; otherwise send the latest back so the other device's changes aren't lost.
      if (+b.base !== who.user.rev) return send(res, 409, { error: 'Changed on another device.', rev: who.user.rev, state: who.user.state });
      who.user.state = b.state; who.user.rev++; who.user.saved = Date.now(); persist();
      return send(res, 200, { rev: who.user.rev });
    }
    send(res, 404, { error: 'Not found' });
  } catch (e) { send(res, e.code || 500, { error: e.code ? e.message : 'Server error' }); }
}

http.createServer((req, res) => {
  // Relay ESPN's public JSON feeds so the app works even where the browser blocks cross-site requests.
  const m = req.url.match(/^\/espn\/(site\.api\.espn\.com|site\.web\.api\.espn\.com)(\/.*)$/);
  if (m) {
    fetch('https://' + m[1] + m[2]).then(async r => {
      res.writeHead(r.status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(Buffer.from(await r.arrayBuffer()));
    }).catch(() => { res.writeHead(502); res.end('{}'); });
    return;
  }
  let p;
  try { p = decodeURIComponent(req.url.split('?')[0]); } catch (e) { res.writeHead(400); return res.end(); }
  if (p.startsWith('/api/')) return api(req, res, p);
  if (p === '/') p = '/index.html';
  const file = path.join(root, path.normalize(p));
  const rel = path.relative(root, file);
  if (rel.startsWith('..') || path.isAbsolute(rel) || rel.split(path.sep)[0].toLowerCase() === 'data') { res.writeHead(404); return res.end('Not found'); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(data);
  });
}).listen(port, () => console.log('Paperline running at http://localhost:' + port));
