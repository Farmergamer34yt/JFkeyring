'use strict';
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { execFileSync } = require('node:child_process');
const zlib = require('node:zlib');
const { isIP } = require('node:net');

const PORT = Number(process.env.LISTEN_PORT || 8443);

if (process.argv[2] === 'healthcheck') {
  https.get({ host: '127.0.0.1', port: PORT, path: '/api/status', rejectUnauthorized: false },
    (r) => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1));
  return;
}

const { DatabaseSync } = require('node:sqlite');
const DATA = process.env.DATA_DIR || '/data';
const SETUP_CODE = process.env.SETUP_CODE || '';
if (SETUP_CODE.length < 16) { console.error('SETUP_CODE is missing or too short.'); process.exit(1); }
process.umask(0o077);

const db = new DatabaseSync(path.join(DATA, 'vault.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = FULL;
  PRAGMA foreign_keys = ON;
  PRAGMA secure_delete = ON;
  CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    is_admin INTEGER NOT NULL DEFAULT 0,
    kdf_salt TEXT NOT NULL, kdf_iterations INTEGER NOT NULL,
    auth_hash TEXT NOT NULL, wrapped_key TEXT NOT NULL,
    recovery_hash TEXT NOT NULL, recovery_wrapped_key TEXT NOT NULL,
    created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS items (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    id TEXT NOT NULL, rev INTEGER NOT NULL, data TEXT NOT NULL, updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, id));
  CREATE TABLE IF NOT EXISTS files (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    id TEXT NOT NULL, item_id TEXT NOT NULL, size INTEGER NOT NULL, data BLOB NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, id));
  CREATE INDEX IF NOT EXISTS files_by_item ON files(user_id, item_id);
  CREATE TABLE IF NOT EXISTS invites (code_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
`);
const q = (sql) => db.prepare(sql);
q('INSERT OR IGNORE INTO meta VALUES (?, ?)').run('pepper', crypto.randomBytes(32).toString('base64'));
const PEPPER = Buffer.from(q('SELECT v FROM meta WHERE k = ?').get('pepper').v, 'base64');

function transaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

function certificate() {
  const key = path.join(DATA, 'tls.key');
  const crt = path.join(DATA, 'tls.crt');
  const names = [...new Set(['localhost', '127.0.0.1', ...(process.env.HOSTNAMES || '').split(',')])]
    .map((s) => s.trim()).filter((s) => /^[A-Za-z0-9.:-]+$/.test(s));
  const san = names.map((n) => (isIP(n) ? 'IP:' : 'DNS:') + n).join(',');
  const row = q('SELECT v FROM meta WHERE k = ?').get('tls_names');
  let ok = false;
  try {
    const c = new crypto.X509Certificate(fs.readFileSync(crt));
    ok = fs.existsSync(key) && row?.v === san && Date.parse(c.validTo) - Date.now() > 30 * 864e5;
  } catch { }
  if (!ok) {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-days', '820', '-keyout', key, '-out', crt, '-subj', '/CN=JFkeyring',
      '-addext', `subjectAltName=${san}`, '-addext', 'extendedKeyUsage=serverAuth'], { stdio: 'pipe' });
    q('INSERT OR REPLACE INTO meta VALUES (?, ?)').run('tls_names', san);
  }
  return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
}

class Fail extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const scrypt = promisify(crypto.scrypt);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const same = (a, b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest());

async function hashProof(proof) {
  const salt = crypto.randomBytes(16);
  return salt.toString('base64') + '$' + (await scrypt(proof, salt, 32)).toString('base64');
}
async function checkProof(proof, stored) {
  const [s, h] = stored.split('$');
  return crypto.timingSafeEqual(await scrypt(proof, Buffer.from(s, 'base64'), 32), Buffer.from(h, 'base64'));
}
const DUMMY = `${Buffer.alloc(16).toString('base64')}$${Buffer.alloc(32).toString('base64')}`;

function str(v, max, re) {
  if (typeof v !== 'string' || !v || v.length > max || (re && !re.test(v))) throw new Fail(400, 'That request was not valid.');
  return v;
}
const MAX_FILE = 25 * 1024 * 1024;
const USER_FILES = 500 * 1024 * 1024;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const SEALED = /^[A-Za-z0-9+/]+={0,2}\.[A-Za-z0-9+/]+={0,2}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function username(v) {
  const u = typeof v === 'string' ? v.trim().toLowerCase() : '';
  if (!/^[a-z0-9][a-z0-9._@-]{1,63}$/.test(u)) {
    throw new Fail(400, 'Usernames need 2 to 64 letters, numbers, dots, dashes, underscores or @.');
  }
  return u;
}

async function credentials(c) {
  if (!c || typeof c !== 'object') throw new Fail(400, 'That request was not valid.');
  if (!Number.isInteger(c.iterations) || c.iterations < 600000 || c.iterations > 5000000) throw new Fail(400, 'That request was not valid.');
  return {
    salt: str(c.salt, 64, B64), iterations: c.iterations,
    auth: await hashProof(str(c.auth, 64, B64)), wrapped: str(c.wrappedKey, 256, SEALED),
    recovery: await hashProof(str(c.recoveryAuth, 64, B64)), recoveryWrapped: str(c.recoveryWrappedKey, 256, SEALED),
  };
}
function setCredentials(id, c) {
  q(`UPDATE users SET kdf_salt=?, kdf_iterations=?, auth_hash=?, wrapped_key=?, recovery_hash=?, recovery_wrapped_key=? WHERE id=?`)
    .run(c.salt, c.iterations, c.auth, c.wrapped, c.recovery, c.recoveryWrapped, id);
}

const attempts = new Map();
const WINDOW = 15 * 60e3;
function throttle(key, limit) {
  const now = Date.now();
  let a = attempts.get(key);
  if (!a || a.until < now) attempts.set(key, a = { n: 0, until: now + WINDOW });
  if (++a.n > limit) throw new Fail(429, `Too many attempts. Try again in ${Math.ceil((a.until - now) / 60e3)} minutes.`);
}

const sessions = new Map();
const IDLE = 30 * 60e3;
const MAX_AGE = 12 * 3600e3;
function startSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  sessions.set(sha(token), { userId, seen: Date.now(), born: Date.now() });
  return token;
}
function endSessions(userId) { for (const [k, s] of sessions) if (s.userId === userId) sessions.delete(k); }
const expired = (s) => Date.now() - s.seen > IDLE || Date.now() - s.born > MAX_AGE;
setInterval(() => {
  for (const [k, s] of sessions) if (expired(s)) sessions.delete(k);
  for (const [k, a] of attempts) if (a.until < Date.now()) attempts.delete(k);
}, 60e3).unref();

function requireUser(req) {
  const m = /^Bearer ([\w-]{43})$/.exec(req.headers.authorization || '');
  const key = m && sha(m[1]);
  const s = key && sessions.get(key);
  if (!s || expired(s)) throw new Fail(401, 'Your session ended. Sign in again.');
  const user = q('SELECT * FROM users WHERE id = ?').get(s.userId);
  if (!user) throw new Fail(401, 'Your session ended. Sign in again.');
  s.seen = Date.now();
  return { user, key };
}
function requireAdmin(req) {
  const s = requireUser(req);
  if (!s.user.is_admin) throw new Fail(403, 'Only the admin can do that.');
  return s;
}
const signedIn = (u) => ({ token: startSession(u.id), user: { id: u.id, username: u.username, isAdmin: !!u.is_admin }, wrappedKey: u.wrapped_key });
const needsSetup = () => q('SELECT COUNT(*) AS n FROM users').get().n === 0;
const signupsOpen = () => q('SELECT v FROM meta WHERE k = ?').get('signups')?.v !== 'off';
const MAX_OPEN_ACCOUNTS = 100;
const byName = (n) => q('SELECT * FROM users WHERE username = ?').get(n);

// An upload that was cut off can leave a file that no entry points to. Nobody can reach it, but it still uses up space.
function sweepFiles() {
  q('DELETE FROM files WHERE created_at < ? AND NOT EXISTS (SELECT 1 FROM items i WHERE i.user_id = files.user_id AND i.id = files.item_id)').run(Date.now() - 864e5);
}
sweepFiles();
setInterval(sweepFiles, 3600e3).unref();

const routes = {
  'GET /api/status': () => ({ needsSetup: needsSetup(), signups: signupsOpen() }),

  'POST /api/register': async (req, b, ip) => {
    throttle('register:' + ip, 60);
    const name = username(b.username);
    const id = str(b.id, 36, UUID);
    const code = b.code ? str(b.code, 128) : '';
    const c = await credentials(b.credentials);
    transaction(() => {
      const first = needsSetup();
      if (first) {
        if (!same(code, SETUP_CODE)) throw new Fail(403, 'That setup code is not right. Use the link the installer printed.');
      } else if (!code) {
        if (!signupsOpen()) throw new Fail(403, 'New accounts are by invite only. Ask the admin for a link.');
        if (q('SELECT COUNT(*) AS n FROM users').get().n >= MAX_OPEN_ACCOUNTS) throw new Fail(403, 'This server has reached its limit of 100 accounts. Ask the admin for a link.');
      } else {
        const inv = q('SELECT * FROM invites WHERE code_hash = ?').get(sha(code));
        if (!inv || inv.expires_at < Date.now()) throw new Fail(403, 'That invite was already used or has expired. Ask the admin for a new one.');
      }
      if (byName(name) || q('SELECT 1 FROM users WHERE id = ?').get(id)) throw new Fail(409, 'That username is taken.');
      if (!first) q('DELETE FROM invites WHERE code_hash = ?').run(sha(code));
      q('INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?,?)').run(id, name, first ? 1 : 0, c.salt, c.iterations, c.auth, c.wrapped, c.recovery, c.recoveryWrapped, Date.now());
    });
    return signedIn(byName(name));
  },

  'POST /api/prelogin': (req, b, ip) => {
    throttle('prelogin:' + ip, 600);
    const name = username(b.username);
    const u = byName(name);
    return u ? { salt: u.kdf_salt, iterations: u.kdf_iterations }
      : { salt: crypto.createHmac('sha256', PEPPER).update(name).digest().subarray(0, 16).toString('base64'), iterations: 600000 };
  },

  'POST /api/login': async (req, b, ip) => {
    const name = username(b.username);
    throttle('ip:' + ip, 200);
    throttle('login:' + name, 10);
    const u = byName(name);
    const ok = await checkProof(str(b.auth, 64, B64), u ? u.auth_hash : DUMMY);
    if (!u || !ok) throw new Fail(401, 'That username and password do not match.');
    attempts.delete('login:' + name);
    return signedIn(u);
  },

  'POST /api/recover': async (req, b, ip) => {
    const name = username(b.username);
    throttle('ip:' + ip, 200);
    throttle('recover:' + name, 10);
    const u = byName(name);
    const ok = await checkProof(str(b.recoveryAuth, 64, B64), u ? u.recovery_hash : DUMMY);
    if (!u || !ok) throw new Fail(401, 'That username and vault recovery code do not match.');
    if (!b.credentials) return { id: u.id, recoveryWrappedKey: u.recovery_wrapped_key };
    setCredentials(u.id, await credentials(b.credentials));
    endSessions(u.id);
    attempts.delete('recover:' + name); attempts.delete('login:' + name);
    return signedIn(byName(name));
  },

  'POST /api/password': async (req, b) => {
    const { user } = requireUser(req);
    throttle('password:' + user.id, 10);
    if (!await checkProof(str(b.auth, 64, B64), user.auth_hash)) throw new Fail(403, 'Your current password is not right.');
    setCredentials(user.id, await credentials(b.credentials));
    endSessions(user.id);
    attempts.delete('password:' + user.id);
    return signedIn(byName(user.username));
  },

  'POST /api/logout': (req) => { sessions.delete(requireUser(req).key); return {}; },

  'POST /api/logout-all': (req) => { endSessions(requireUser(req).user.id); return {}; },
  'GET /api/ping': (req) => { requireUser(req); return {}; },

  'GET /api/items': (req) => {
    const { user } = requireUser(req);
    return { now: Date.now(), limit: USER_FILES, used: q('SELECT COALESCE(SUM(size), 0) AS n FROM files WHERE user_id = ?').get(user.id).n,
      items: q('SELECT id, rev, data FROM items WHERE user_id = ?').all(user.id) };
  },
  'PUT /api/items': (req, b) => {
    const { user } = requireUser(req);
    const id = str(b.id, 36, UUID);
    const data = str(b.data, 400000, SEALED);
    if (!Number.isInteger(b.rev) || b.rev < 0) throw new Fail(400, 'That request was not valid.');
    return transaction(() => {
      const cur = q('SELECT rev FROM items WHERE user_id = ? AND id = ?').get(user.id, id);
      if ((cur?.rev || 0) !== b.rev) throw new Fail(409, 'This entry was changed somewhere else. Lock and unlock to load the latest version.');
      if (!cur && q('SELECT COUNT(*) AS n FROM items WHERE user_id = ?').get(user.id).n >= 5000) throw new Fail(400, 'This vault is full (5,000 entries).');
      q('INSERT OR REPLACE INTO items VALUES (?,?,?,?,?)').run(user.id, id, b.rev + 1, data, Date.now());
      return { rev: b.rev + 1 };
    });
  },
  'DELETE /api/items': (req, b) => {
    const { user } = requireUser(req);
    const id = str(b.id, 36, UUID);
    transaction(() => {
      q('DELETE FROM items WHERE user_id = ? AND id = ?').run(user.id, id);
      q('DELETE FROM files WHERE user_id = ? AND item_id = ?').run(user.id, id);
    });
    return {};
  },

  'PUT /api/files': (req, body) => {
    const { user } = requireUser(req);
    const id = str(req.headers['x-file-id'], 36, UUID);
    const item = str(req.headers['x-item-id'], 36, UUID);
    if (body.length < 28) throw new Fail(400, 'That request was not valid.');
    return transaction(() => {
      if (q('SELECT 1 FROM files WHERE user_id = ? AND id = ?').get(user.id, id)) throw new Fail(409, 'That file is already saved.');
      const used = q('SELECT COALESCE(SUM(size), 0) AS n FROM files WHERE user_id = ?').get(user.id).n;
      if (used + body.length > USER_FILES) throw new Fail(413, 'Your vault can hold 500 MB of files. Delete some to make room.');
      q('INSERT INTO files VALUES (?,?,?,?,?,?)').run(user.id, id, item, body.length, body, Date.now());
      return {};
    });
  },
  'GET /api/files': (req) => {
    const { user } = requireUser(req);
    const row = q('SELECT data FROM files WHERE user_id = ? AND id = ?').get(user.id, str(req.headers['x-file-id'], 36, UUID));
    if (!row) throw new Fail(404, 'That file is no longer in your vault.');
    return Buffer.from(row.data.buffer, row.data.byteOffset, row.data.byteLength);
  },
  'DELETE /api/files': (req, b) => {
    const { user } = requireUser(req);
    q('DELETE FROM files WHERE user_id = ? AND id = ?').run(user.id, str(b.id, 36, UUID));
    return {};
  },

  'GET /api/users': (req) => {
    requireAdmin(req);
    return { users: q(`SELECT u.id, u.username, u.is_admin AS isAdmin, u.created_at AS createdAt, COUNT(i.id) AS entries
      FROM users u LEFT JOIN items i ON i.user_id = u.id GROUP BY u.id ORDER BY u.username`).all(), signups: signupsOpen() };
  },
  'PUT /api/signups': (req, b) => {
    requireAdmin(req);
    if (typeof b.open !== 'boolean') throw new Fail(400, 'That request was not valid.');
    q('INSERT OR REPLACE INTO meta VALUES (?, ?)').run('signups', b.open ? 'on' : 'off');
    return { open: b.open };
  },
  'POST /api/invites': (req) => {
    requireAdmin(req);
    const code = crypto.randomBytes(24).toString('base64url');
    q('DELETE FROM invites WHERE expires_at < ?').run(Date.now());
    q('INSERT INTO invites VALUES (?, ?)').run(sha(code), Date.now() + 7 * 864e5);
    return { code };
  },
  'DELETE /api/users': (req, b) => {
    const { user } = requireAdmin(req);
    const id = str(b.id, 36, UUID);
    if (id === user.id) throw new Fail(400, 'You cannot delete your own admin account.');
    q('DELETE FROM users WHERE id = ?').run(id);
    endSessions(id);
    return {};
  },
};

const FILES = Object.fromEntries([['/', 'index.html', 'text/html; charset=utf-8'], ['/app.js', 'app.js', 'text/javascript; charset=utf-8'],
  ['/crypto.js', 'crypto.js', 'text/javascript; charset=utf-8'], ['/style.css', 'style.css', 'text/css; charset=utf-8'],
  ['/totp.js', 'totp.js', 'text/javascript; charset=utf-8'], ['/icon.svg', 'icon.svg', 'image/svg+xml'], ['/icon.png', 'icon.png', 'image/png'], ['/manifest.json', 'manifest.json', 'application/manifest+json']]
  .map(([url, f, type]) => {
    const body = fs.readFileSync(path.join(__dirname, 'public', f));
    return [url, { type, body, etag: `"${sha(body).slice(0, 24)}"`, br: type === 'image/png' ? null : zlib.brotliCompressSync(body) }];
  }));

function sendFile(req, res, f) {
  const headers = { ...HEADERS, 'Content-Type': f.type, 'Cache-Control': 'no-cache', ETag: f.etag, Vary: 'Accept-Encoding' };
  if (req.headers['if-none-match'] === f.etag) { res.writeHead(304, headers); return res.end(); }
  const br = f.br && /\bbr\b/.test(req.headers['accept-encoding'] || '');
  if (br) headers['Content-Encoding'] = 'br';
  const body = br ? f.br : f.body;
  res.writeHead(200, { ...headers, 'Content-Length': body.length });
  res.end(body);
}

const HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cache-Control': 'no-store',
};

function readBody(req, limit, raw) {
  return new Promise((resolve, reject) => {
    const parts = []; let size = 0;
    req.on('data', (d) => {
      size += d.length;
      if (size > limit) { reject(new Fail(413, raw ? 'Files can be up to 25 MB each.' : 'That entry is too large.')); req.removeAllListeners('data'); req.resume(); } else parts.push(d);
    });
    req.on('error', reject);
    req.on('end', () => {
      if (raw) return resolve(Buffer.concat(parts));
      try {
        const b = parts.length ? JSON.parse(Buffer.concat(parts).toString('utf8')) : {};
        if (!b || typeof b !== 'object') throw new Error();
        resolve(b);
      } catch { reject(new Fail(400, 'That request was not valid.')); }
    });
  });
}

const server = https.createServer({ ...certificate(), minVersion: 'TLSv1.2', keepAliveTimeout: 65000, noDelay: true }, async (req, res) => {
  const send = (status, type, body) => { res.writeHead(status, { ...HEADERS, 'Content-Type': type }); res.end(body); };
  const json = (status, o) => send(status, 'application/json; charset=utf-8', JSON.stringify(o));
  try {
    const url = req.url.split('?')[0];
    const route = Object.hasOwn(routes, `${req.method} ${url}`) && routes[`${req.method} ${url}`];
    if (route) {
      const raw = req.method === 'PUT' && url === '/api/files';
      if (raw) requireUser(req);
      const body = req.method === 'GET' ? {} : await readBody(req, raw ? MAX_FILE + 64 : 512 * 1024, raw);
      const answer = await route(req, body, req.socket.remoteAddress);
      return Buffer.isBuffer(answer) ? send(200, 'application/octet-stream', answer) : json(200, answer);
    }
    if (req.method === 'GET' && Object.hasOwn(FILES, url)) return sendFile(req, res, FILES[url]);
    json(404, { error: 'Not found.' });
  } catch (e) {
    if (!(e instanceof Fail)) console.error(e);
    json(e.status || 500, { error: e instanceof Fail ? e.message : 'Something went wrong on the server.' });
  }
});
server.listen(PORT, () => console.log(`JFkeyring is listening on port ${PORT}`));
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { server.close(); server.closeAllConnections(); db.close(); process.exit(0); });
