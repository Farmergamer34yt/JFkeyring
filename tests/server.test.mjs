import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import * as vault from '../public/crypto.js';

const PORT = 18443;
const SETUP = 'only-used-by-this-test';
const data = mkdtempSync(path.join(tmpdir(), 'jfkeyring-'));
const password = 'correct horse battery';
let server;

function call(method, url, { token, body, headers = {} } = {}) {
  const raw = Buffer.isBuffer(body);
  return new Promise((resolve, reject) => {
    const req = https.request({ host: '127.0.0.1', port: PORT, path: url, method, rejectUnauthorized: false,
      headers: { ...(token && { Authorization: `Bearer ${token}` }), ...headers } }, (r) => {
      const parts = [];
      r.on('data', (d) => parts.push(d));
      r.on('end', () => {
        const buf = Buffer.concat(parts);
        resolve({ status: r.statusCode, body: /json/.test(r.headers['content-type']) ? JSON.parse(buf) : buf });
      });
    });
    req.on('error', reject);
    req.end(raw ? body : body && JSON.stringify(body));
  });
}
async function start() {
  server = spawn(process.execPath, ['server.js'], { cwd: path.join(import.meta.dirname, '..'), stdio: 'inherit',
    env: { ...process.env, DATA_DIR: data, LISTEN_PORT: PORT, SETUP_CODE: SETUP } });
  for (let i = 0; i < 100; i++) {
    if (await call('GET', '/api/status').catch(() => null)) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('The server did not start.');
}
const stop = () => new Promise((r) => { server.once('exit', r); server.kill(); });
async function join(username, code) {
  const id = crypto.randomUUID();
  const raw = vault.newVaultKey();
  const made = await vault.makeCredentials(password, raw, id);
  return { id, raw, ...made, res: await call('POST', '/api/register', { body: { id, username, code, credentials: made.credentials } }) };
}

before(start);
after(async () => { await stop(); rmSync(data, { recursive: true, force: true }); });
let admin, other;

test('the first account needs the setup code', async () => {
  assert.equal((await join('mallory', 'wrong')).res.status, 403);
  admin = await join('admin', SETUP);
  assert.equal(admin.res.body.user.isAdmin, true);
  other = await join('dana');
  assert.equal(other.res.body.user.isAdmin, false);
});

test('a password unlocks the vault key, and a wrong one does not', async () => {
  const pre = (await call('POST', '/api/prelogin', { body: { username: 'dana' } })).body;
  const good = await vault.fromPassword(password, pre.salt, pre.iterations);
  const res = await call('POST', '/api/login', { body: { username: 'dana', auth: good.auth } });
  assert.deepEqual(await vault.open(good.key, res.body.wrappedKey, `key:${other.id}`), other.raw);
  const bad = await vault.fromPassword('something else entirely', pre.salt, pre.iterations);
  assert.equal((await call('POST', '/api/login', { body: { username: 'dana', auth: bad.auth } })).status, 401);
});

test('entries and files stay with the person who saved them', async () => {
  const a = admin.res.body.token, b = other.res.body.token;
  const key = await vault.vaultKey(admin.raw);
  const id = crypto.randomUUID(), file = crypto.randomUUID();
  const sealed = await vault.sealEntry(key, id, { name: 'GitHub' });
  assert.equal((await call('PUT', '/api/items', { token: a, body: { id, rev: 0, data: sealed } })).body.rev, 1);
  assert.equal((await call('PUT', '/api/items', { token: a, body: { id, rev: 0, data: sealed } })).status, 409);
  const bytes = crypto.getRandomValues(new Uint8Array(1000));
  const body = Buffer.from(await (await vault.sealFile(key, file, bytes)).arrayBuffer());
  assert.equal((await call('PUT', '/api/files', { token: a, body, headers: { 'X-File-Id': file, 'X-Item-Id': id } })).status, 200);

  const mine = (await call('GET', '/api/items', { token: a })).body;
  assert.equal((await vault.openEntry(key, id, mine.items[0].data)).name, 'GitHub');
  assert.equal(mine.used, body.length);
  const back = (await call('GET', '/api/files', { token: a, headers: { 'X-File-Id': file } })).body;
  assert.deepEqual(await vault.openFile(key, file, back), bytes);

  assert.deepEqual((await call('GET', '/api/items', { token: b })).body.items, []);
  assert.equal((await call('GET', '/api/files', { token: b, headers: { 'X-File-Id': file } })).status, 404);
  assert.equal((await call('GET', '/api/users', { token: b })).status, 403);
});

test('signing out everywhere ends every session for that person only', async () => {
  const b = other.res.body.token;
  assert.equal((await call('GET', '/api/ping', { token: b })).status, 200);
  await call('POST', '/api/logout-all', { token: b, body: {} });
  assert.equal((await call('GET', '/api/ping', { token: b })).status, 401);
  assert.equal((await call('GET', '/api/ping', { token: admin.res.body.token })).status, 200);
});

test('files left by a cut-off upload are cleared, and real ones are kept', async () => {
  await stop();
  const db = new DatabaseSync(path.join(data, 'vault.db'));
  const add = db.prepare('INSERT INTO files VALUES (?,?,?,?,?,?)');
  const old = Date.now() - 2 * 864e5;
  add.run(admin.id, 'old-orphan', 'no-such-entry', 1, Buffer.alloc(1), old);
  add.run(admin.id, 'new-orphan', 'no-such-entry', 1, Buffer.alloc(1), Date.now());
  db.prepare("UPDATE files SET created_at = ? WHERE id NOT LIKE '%orphan'").run(old);
  db.close();
  await start();
  await stop();
  const after = new DatabaseSync(path.join(data, 'vault.db'));
  const ids = after.prepare('SELECT id FROM files').all().map((r) => r.id);
  after.close();
  assert.equal(ids.length, 2);
  assert.ok(ids.includes('new-orphan') && !ids.includes('old-orphan'));
  await start();
});
