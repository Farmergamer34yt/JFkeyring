import * as vault from '/crypto.js';
import * as totp from '/totp.js';

const root = document.getElementById('app');
const TRASH_DAYS = 30;
const DAY = 864e5;
const pref = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { } },
};
const LOCK_CHOICES = [1, 5, 10, 30];
const lockMinutes = () => (LOCK_CHOICES.includes(Number(pref.get('lock'))) ? Number(pref.get('lock')) : 10);
const lockAfter = () => lockMinutes() * 60e3;

let S = null;
let signupsOpen = false;
let selected = null;
let search = '';
let lastActive = Date.now();
let lastPing = Date.now();
let dirty = false;

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat().filter((x) => x != null && x !== false));
  return el;
}
let toastTimer;
function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.textContent = ''; }, 5000);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); } catch { toast('Your browser blocked copying. Select the text and copy it yourself.'); }
}
function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  h('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
async function api(method, url, body) {
  let r;
  try {
    r = await fetch(url, { method, headers: { 'Content-Type': 'application/json', ...(S ? { Authorization: `Bearer ${S.token}` } : {}) }, body: body && JSON.stringify(body) });
  } catch { throw new Error('Could not reach the server. Check that it is running.'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && S) lock('Your session ended. Sign in again.');
    throw new Error(data.error || 'Something went wrong.');
  }
  return data;
}
async function putFile(itemId, id, sealed) {
  const r = await fetch('/api/files', { method: 'PUT', headers: { Authorization: `Bearer ${S.token}`, 'X-File-Id': id, 'X-Item-Id': itemId, 'Content-Type': 'application/octet-stream' }, body: sealed })
    .catch(() => { throw new Error('Could not reach the server. Check that it is running.'); });
  if (!r.ok) {
    const { error } = await r.json().catch(() => ({}));
    if (r.status === 401 && S) lock('Your session ended. Sign in again.');
    throw new Error(error || 'The file could not be saved.');
  }
}
async function getFile(f) {
  const r = await fetch('/api/files', { headers: { Authorization: `Bearer ${S.token}`, 'X-File-Id': f.id } }).catch(() => { throw new Error('Could not reach the server. Check that it is running.'); });
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || 'The file could not be opened.');
  let bytes;
  try { bytes = await vault.openFile(S.key, f.id, await r.arrayBuffer()); } catch { throw new Error(`${f.name} is damaged and could not be decrypted.`); }
  if (await vault.fingerprint(bytes) !== f.sha256) throw new Error(`${f.name} does not match the file you saved.`);
  return bytes;
}
// Encrypts and stores files byte for byte. Returns what the entry needs to remember about them.
async function storeFiles(itemId, files) {
  const saved = [];
  try {
    for (const { name, bytes } of files) {
      const id = crypto.randomUUID();
      await putFile(itemId, id, await vault.sealFile(S.key, id, bytes));
      saved.push({ id, name, size: bytes.length, sha256: await vault.fingerprint(bytes) });
      S.used += bytes.length;
    }
  } catch (e) { await dropFiles(saved); if (S) S.used -= saved.reduce((n, f) => n + f.size, 0); throw e; }
  return saved;
}
const dropFiles = (files) => Promise.all(files.map((f) => api('DELETE', '/api/files', { id: f.id }).catch(() => {})));
async function readFiles(list) {
  const files = [...list];
  const big = files.find((f) => f.size > vault.MAX_FILE);
  if (big) throw new Error(`${big.name} is too large. Files can be up to 25 MB each.`);
  return Promise.all(files.map(async (f) => {
    try { return { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) }; } catch { throw new Error(`${f.name} could not be read. Choose files, not folders.`); }
  }));
}
const fileSize = (n) => (n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

const field = (label, input, hint) => h('label', {}, label, hint && h('span', { class: 'soft small' }, hint), input);

async function busy(btn, err, work, label = 'Working…') {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = label; err.textContent = '';
  try { return await work(); } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; btn.textContent = old; }
}
const errorLine = () => h('p', { class: 'bad', role: 'alert' });
function form(button, onsubmit, ...kids) {
  const err = errorLine();
  const btn = h('button', { class: 'main', type: 'submit' }, button);
  return h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); if (!btn.disabled) busy(btn, err, onsubmit); } }, ...kids, err, btn);
}
function checkNewPassword(a, b) {
  if (a.length < 12) throw new Error('Use at least 12 characters. A few random words work well.');
  if (a !== b) throw new Error('Those two passwords do not match.');
}
const newPasswordFields = () => {
  const a = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const b = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  return { a, b, els: [field('New password', a, 'At least 12 characters. Nobody can look it up for you.'), field('Type it again', b)] };
};

function gate(title, intro, ...kids) {
  root.replaceChildren(h('div', { class: 'gate' }, h('div', { class: 'stack' },
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'JFkeyring'),
    h('div', {}, h('h1', {}, title), intro && h('p', { class: 'soft' }, intro)), ...kids)));
  root.querySelector('input')?.focus();
}

function signIn(message) {
  const name = h('input', { autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  gate('Unlock your vault', message, form('Unlock', async () => {
    const pre = await api('POST', '/api/prelogin', { username: name.value });
    const p = await vault.fromPassword(pass.value, pre.salt, pre.iterations);
    const res = await api('POST', '/api/login', { username: name.value, auth: p.auth });
    await enter(res, await vault.open(p.key, res.wrappedKey, `key:${res.user.id}`));
  }, field('Username', name), field('Password', pass)),
  signupsOpen && h('button', { onclick: () => register('', false) }, 'Create an account'),
  h('button', { class: 'link', onclick: recover }, 'Forgot your password?'));
}

function register(code, first) {
  const name = h('input', { autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
  const codeInput = h('input', { value: code, required: true, autocomplete: 'off' });
  const pw = newPasswordFields();
  gate(first ? 'Create the admin account' : 'Create your account',
    first ? 'The admin can invite and remove people, but cannot open their vaults.' : 'You get a private vault. Nobody else can open it, not even the admin.',
    form(first ? 'Create vault' : 'Create account', async () => {
      checkNewPassword(pw.a.value, pw.b.value);
      const id = crypto.randomUUID();
      const raw = vault.newVaultKey();
      const { credentials, recoveryCode } = await vault.makeCredentials(pw.a.value, raw, id);
      const res = await api('POST', '/api/register', { id, username: name.value, code: codeInput.value.trim(), credentials });
      history.replaceState(null, '', '/');
      showRecoveryCode(recoveryCode, () => enter(res, raw));
    }, first && !code && field('Setup code', codeInput, 'The installer printed this.'), field('Username', name), ...pw.els),
    !first && h('button', { class: 'link', onclick: () => { history.replaceState(null, '', '/'); signIn(); } }, 'I already have an account'));
}

function recover() {
  const name = h('input', { autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
  const code = h('input', { class: 'mono', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false', required: true });
  const pw = newPasswordFields();
  gate('Reset your password', 'Use the vault recovery code you saved when you created your account.', form('Set new password', async () => {
    checkNewPassword(pw.a.value, pw.b.value);
    const r = await vault.fromRecoveryCode(code.value);
    const found = await api('POST', '/api/recover', { username: name.value, recoveryAuth: r.auth });
    const raw = await vault.open(r.key, found.recoveryWrappedKey, `recovery:${found.id}`);
    const { credentials, recoveryCode } = await vault.makeCredentials(pw.a.value, raw, found.id);
    const res = await api('POST', '/api/recover', { username: name.value, recoveryAuth: r.auth, credentials });
    showRecoveryCode(recoveryCode, () => enter(res, raw));
  }, field('Username', name), field('Vault recovery code', code), ...pw.els), h('button', { class: 'link', onclick: () => signIn() }, 'Back to sign in'));
}

function showRecoveryCode(code, done) {
  const err = errorLine();
  const next = h('button', { class: 'main', disabled: true, onclick: () => busy(next, err, done) }, 'Open my vault');
  const box = h('input', { type: 'checkbox', onchange: () => { next.disabled = !box.checked; } });
  gate('Save your vault recovery code', 'If you forget your password, this code is the only way back in. It is shown once, and it replaces any earlier code.',
    h('div', { class: 'code' }, code),
    h('div', { class: 'row' }, h('button', { onclick: () => copy(code) }, 'Copy'),
      h('button', { onclick: () => download('jfkeyring-recovery-code.txt', `JFkeyring vault recovery code\n${location.origin}\n\n${code}\n`, 'text/plain') }, 'Download')),
    h('p', { class: 'small soft' }, 'Print it or write it down, and keep it somewhere other than this vault.'),
    h('label', { class: 'check' }, box, 'I have saved this code somewhere safe'), err, next);
}

async function enter(res, raw) {
  const key = await vault.vaultKey(raw);
  S = { token: res.token, user: res.user, raw, key, items: new Map(), skew: 0, used: 0, limit: 0 };
  const session = S;
  const { items, now, used, limit } = await api('GET', '/api/items');
  Object.assign(session, { skew: now - Date.now(), used, limit });
  let broken = 0;
  await Promise.all(items.map(async (i) => {
    try { session.items.set(i.id, { rev: i.rev, entry: await vault.openEntry(key, i.id, i.data) }); } catch { broken++; }
  }));
  selected = null; search = ''; dirty = false; lastActive = lastPing = Date.now();
  shell();
  emptyOldTrash();
  if (broken) toast(`${broken} ${broken === 1 ? 'entry' : 'entries'} could not be decrypted and may be damaged.`);
}
function lock(message) {
  if (S) {
    fetch('/api/logout', { method: 'POST', headers: { Authorization: `Bearer ${S.token}` } }).catch(() => {});
    S.raw.fill(0);
  }
  S = null; selected = null; dirty = false;
  document.querySelectorAll('dialog').forEach((d) => d.remove());
  document.title = 'JFkeyring';
  signIn(message);
}
for (const e of ['pointerdown', 'keydown', 'scroll']) addEventListener(e, () => { if (Date.now() - lastActive < lockAfter()) lastActive = Date.now(); }, { capture: true, passive: true });
const checkIdle = () => {
  if (!S) return;
  const minutes = lockMinutes();
  if (Date.now() - lastActive >= minutes * 60e3) return lock(`Locked after ${minutes} ${minutes === 1 ? 'minute' : 'minutes'} without activity.`);
  // The server ends quiet sessions, so tell it when someone is still here, for example writing a long note.
  if (lastActive > lastPing && Date.now() - lastPing > 5 * 60e3) { lastPing = Date.now(); api('GET', '/api/ping').catch(() => {}); }
};
addEventListener('beforeunload', (e) => { if (dirty) e.preventDefault(); });
addEventListener('keydown', (e) => {
  if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || document.querySelector('dialog')) return;
  const find = root.querySelector('input[type=search]');
  if (find) { e.preventDefault(); find.focus(); }
});
const leaveEdit = () => !dirty || confirm('Leave without saving your changes?');
setInterval(checkIdle, 5000);
document.addEventListener('visibilitychange', checkIdle);

async function save(id, entry) {
  const old = S.items.get(id);
  const { rev } = await api('PUT', '/api/items', { id, rev: old?.rev || 0, data: await vault.sealEntry(S.key, id, entry) });
  S.items.set(id, { rev, entry });
}

let listEl; let mainEl; let panes; let trashBtn;
function shell() {
  listEl = h('ul');
  mainEl = h('main');
  trashBtn = h('button', { class: 'link trash', onclick: () => leaveEdit() && showTrash() });
  const find = h('input', { type: 'search', placeholder: 'Search', 'aria-label': 'Search entries', oninput: () => { search = find.value; drawList(); } });
  panes = h('div', { class: 'panes' },
    h('nav', { class: 'list', 'aria-label': 'Entries' }, h('div', { class: 'tools' }, find, h('button', { class: 'main', onclick: () => leaveEdit() && edit(null) }, 'Add key'), importButton()), listEl, trashBtn), mainEl);
  root.replaceChildren(h('div', { class: 'shell' }, h('header', {},
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'JFkeyring'),
    S.user.isAdmin && h('button', { onclick: people }, 'People'),
    h('button', { onclick: account }, 'Account'),
    h('button', { onclick: () => lock() }, 'Lock')), panes));
  acceptDrops(); drawList(); show(null);
}
async function importFiles(list) {
  if (dirty) return toast('Save or cancel your changes before importing files.');
  const err = [];
  let done = 0, last = null;
  try {
    for (const file of await readFiles(list)) {
      toast(`Encrypting ${file.name}`);
      const id = crypto.randomUUID();
      const files = await storeFiles(id, [file]);
      try { await save(id, { name: file.name, account: '', kind: 'file', codes: [], secret: '', notes: '', files }); } catch (e) { await dropFiles(files); throw e; }
      done += 1; last = id;
    }
  } catch (e) { err.push(e.message); }
  if (!S) return;
  if (last) show(done === 1 ? last : null);
  toast([done ? `Imported ${done} ${done === 1 ? 'file' : 'files'} exactly as ${done === 1 ? 'it was' : 'they were'}.` : '', ...err].filter(Boolean).join(' '));
}
function importButton() {
  const input = h('input', { type: 'file', multiple: true, hidden: true, 'aria-label': 'Files to import', onchange: () => { importFiles(input.files).finally(() => { input.value = ''; }); } });
  return [h('button', { onclick: () => input.click() }, 'Import files'), input];
}
function acceptDrops() {
  const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
  const shellEl = root.firstChild;
  shellEl.addEventListener('dragover', (e) => { if (hasFiles(e)) { e.preventDefault(); shellEl.classList.add('drop'); } });
  shellEl.addEventListener('dragleave', (e) => { if (!shellEl.contains(e.relatedTarget)) shellEl.classList.remove('drop'); });
  shellEl.addEventListener('drop', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault(); shellEl.classList.remove('drop');
    if (e.dataTransfer.files.length) importFiles(e.dataTransfer.files);
  });
}

const attached = (e) => e.files || [];
const live = () => [...S.items].filter(([, { entry }]) => !entry.deletedAt);
const trashed = () => [...S.items].filter(([, { entry }]) => entry.deletedAt);
const serverNow = () => Date.now() + S.skew;
const trashDaysLeft = (e) => Math.max(0, Math.ceil(TRASH_DAYS - (serverNow() - e.deletedAt) / DAY));
async function destroy(id) { await api('DELETE', '/api/items', { id }); S?.items.delete(id); }
async function emptyOldTrash() {
  for (const [id, { entry }] of trashed()) if (trashDaysLeft(entry) === 0) await destroy(id).catch(() => {});
  if (S) drawList();
}
const left = (e) => e.codes.filter((c) => !c.used).length;
function summary(e) {
  if (e.kind === 'file') return [e.account, attached(e).length === 1 ? fileSize(attached(e)[0].size) : `${attached(e).length} files`].filter(Boolean).join(' · ');
  if (e.kind === 'key') return e.account || 'Recovery key';
  if (e.kind === 'totp') return ['Sign-in code', e.account].filter(Boolean).join(' · ');
  return `${left(e)} of ${e.codes.length} codes left${e.account ? ` · ${e.account}` : ''}`;
}
function drawList() {
  const words = search.trim().toLowerCase();
  const rows = live().filter(([, { entry: e }]) => `${e.name} ${e.account} ${e.notes} ${attached(e).map((f) => f.name).join(' ')}`.toLowerCase().includes(words))
    .sort((a, b) => !!b[1].entry.pinned - !!a[1].entry.pinned || a[1].entry.name.localeCompare(b[1].entry.name));
  listEl.replaceChildren(...rows.map(([id, { entry: e }]) => h('li', {}, h('button', { 'aria-current': String(id === selected), onclick: () => leaveEdit() && show(id) },
    h('strong', {}, e.pinned ? `★ ${e.name}` : e.name), h('span', { class: 'small ' + (e.kind === 'codes' && left(e) <= 2 ? 'low' : 'soft') }, summary(e))))));
  if (!rows.length) listEl.append(h('li', { class: 'soft small tools' }, live().length ? 'Nothing matches that search.' : 'No keys saved yet.'));
  const bin = trashed().length;
  trashBtn.hidden = !bin;
  trashBtn.textContent = `Trash (${bin})`;
}
const back = () => h('button', { class: 'back link', onclick: () => show(null) }, 'All keys');

function overview() {
  const items = live();
  if (!items.length) return h('div', { class: 'stack' }, h('h1', {}, 'Your vault is empty'), h('p', { class: 'soft' }, 'Add backup codes, a sign-in code or a recovery key, or drop the files you were given anywhere on this page.'));
  const low = items.filter(([, { entry: e }]) => e.kind === 'codes' && left(e) <= 2);
  const saved = Number(pref.get(`backup:${S.user.id}`));
  const age = saved ? Math.floor((Date.now() - saved) / DAY) : null;
  const stale = age === null || age >= 90;
  return h('div', { class: 'stack' }, h('div', {}, h('h1', {}, 'Your vault'), h('p', { class: 'soft' }, `${items.length} ${items.length === 1 ? 'entry' : 'entries'} · ${fileSize(S.used)} of ${fileSize(S.limit)} used for files`)),
    low.length > 0 && h('section', { class: 'stack' }, h('h2', {}, 'Running low on codes'), h('p', { class: 'soft small' }, 'Get new backup codes from these accounts before you run out.'),
      h('ul', { class: 'codes' }, low.map(([id, { entry: e }]) => h('li', {}, h('div', { class: 'grow' }, h('strong', {}, e.name), h('div', { class: 'small low' }, summary(e))), h('button', { onclick: () => show(id) }, 'Open'))))),
    h('section', { class: 'stack' }, h('h2', {}, 'Backup'), h('p', { class: stale ? 'low' : 'soft' }, age === null ? 'You have not downloaded a backup in this browser.' : age === 0 ? 'You downloaded a backup today.' : `Your last backup from this browser was ${age} ${age === 1 ? 'day' : 'days'} ago.`),
      h('div', {}, h('button', { class: stale && 'main', onclick: account }, 'Back up now'))));
}

function showTrash() {
  selected = null; dirty = false;
  panes.classList.add('detail');
  drawList();
  const err = errorLine();
  const rows = trashed().sort((a, b) => b[1].entry.deletedAt - a[1].entry.deletedAt);
  mainEl.replaceChildren(h('div', { class: 'stack' }, back(), h('div', {}, h('h1', {}, 'Trash'), h('p', { class: 'soft' }, rows.length ? `Entries are deleted for good after ${TRASH_DAYS} days.` : 'The trash is empty.')),
    rows.length > 0 && h('ul', { class: 'codes files' }, rows.map(([id, { entry: e }]) => {
      const restore = h('button', { onclick: () => busy(restore, err, async () => { const { deletedAt, ...rest } = e; await save(id, rest); show(id); toast('Restored'); }) }, 'Restore');
      const gone = h('button', { class: 'danger', onclick: () => {
        if (confirm(`Delete "${e.name}" for good? This cannot be undone.`)) busy(gone, err, async () => { await destroy(id); S.used -= attached(e).reduce((n, f) => n + f.size, 0); showTrash(); });
      } }, 'Delete for good');
      const days = trashDaysLeft(e);
      return h('li', {}, h('div', { class: 'grow' }, h('strong', {}, e.name), h('div', { class: 'soft small' }, `${days} ${days === 1 ? 'day' : 'days'} left`)), restore, gone);
    })), err));
}

// A live sign-in code. The timer stops by itself once the entry is no longer on the page.
function otpView(e, err) {
  let p;
  try { p = totp.parse(e.secret); } catch (x) { err.textContent = x.message; return null; }
  const code = h('output', { class: 'otp', 'aria-label': 'Sign-in code' });
  const wait = h('span', { class: 'soft small' });
  const bar = h('progress', { max: p.period, 'aria-hidden': 'true' });
  let shown = null;
  const tick = async () => {
    const now = serverNow(), step = Math.floor(now / 1000 / p.period), secs = totp.secondsLeft(p, now);
    wait.textContent = `New code in ${secs} ${secs === 1 ? 'second' : 'seconds'}`;
    bar.value = secs;
    if (step === shown) return;
    shown = step;
    const text = await totp.code(p, now);
    code.textContent = text.length === 6 ? `${text.slice(0, 3)} ${text.slice(3)}` : text;
  };
  tick();
  const timer = setInterval(() => { if (code.isConnected && S) tick(); else clearInterval(timer); }, 500);
  return h('div', { class: 'secret stack' }, h('div', { class: 'row' }, h('div', { class: 'grow' }, code), h('button', { class: 'main', onclick: async () => copy(await totp.code(p, serverNow())) }, 'Copy code')), bar, wait);
}

function show(id, revealed = false) {
  selected = id; dirty = false;
  panes.classList.toggle('detail', !!id);
  drawList();
  if (!id) {
    mainEl.replaceChildren(overview());
    return;
  }
  const { entry: e } = S.items.get(id);
  const err = errorLine();
  const pin = h('button', { 'aria-pressed': String(!!e.pinned), onclick: () => busy(pin, err, async () => { await save(id, { ...e, pinned: !e.pinned }); if (selected === id) show(id, revealed); }) }, e.pinned ? 'Unpin' : 'Pin');
  const hide = (v) => (revealed ? v : '•'.repeat(Math.min(v.length, 16)));
  const secret = e.kind === 'file' || (e.kind === 'totp' && !revealed) ? null : e.kind !== 'codes'
    ? h('pre', { class: 'secret' }, hide(e.secret))
    : h('ul', { class: 'codes' }, e.codes.map((c, i) => h('li', { class: c.used && 'used' }, h('code', {}, hide(c.v)),
      h('button', { class: 'link', onclick: () => copy(c.v), 'aria-label': `Copy code ${i + 1}` }, 'Copy'),
      h('label', {}, h('input', { type: 'checkbox', ...(c.used ? { checked: true } : {}), 'aria-label': `Code ${i + 1} used`, onchange: async (ev) => {
        ev.target.disabled = true;
        try {
          await save(id, { ...e, codes: e.codes.map((x, j) => (j === i ? { ...x, used: !x.used } : x)) });
          if (selected === id) show(id, revealed);
        } catch (x) { ev.target.checked = c.used; ev.target.disabled = false; err.textContent = x.message; }
      } }), 'Used'))));
  mainEl.replaceChildren(h('div', { class: 'stack' }, back(),
    h('div', {}, h('h1', {}, e.name), h('p', { class: 'soft' }, summary(e))),
    e.kind === 'totp' && otpView(e, err),
    h('div', { class: 'row' }, e.kind !== 'file' && h('button', { class: e.kind !== 'totp' && 'main', onclick: () => show(id, !revealed) }, `${revealed ? 'Hide' : 'Reveal'}${e.kind === 'totp' ? ' setup key' : ''}`),
      e.kind === 'key' && h('button', { onclick: () => copy(e.secret) }, 'Copy key'),
      pin, h('button', { onclick: () => edit(id) }, 'Edit')),
    secret, fileList(e, err), err,
    e.notes && h('div', {}, h('h2', {}, 'Notes'), h('p', { class: 'notes' }, e.notes))));
}

function fileList(e, err) {
  if (!attached(e).length) return null;
  return h('ul', { class: 'codes files' }, attached(e).map((f) => {
    const view = h('pre', { class: 'secret', hidden: true });
    const get = h('button', { onclick: () => busy(get, err, async () => download(f.name, await getFile(f), 'application/octet-stream'), 'Opening…') }, 'Download');
    const peek = h('button', { class: 'link', onclick: () => {
      if (!view.hidden) { view.hidden = true; view.textContent = ''; peek.textContent = 'Show text'; return; }
      busy(peek, err, async () => {
        try { view.textContent = new TextDecoder('utf-8', { fatal: true }).decode(await getFile(f)); } catch (x) { throw x instanceof TypeError ? new Error('This is not a text file. Download it instead.') : x; }
        view.hidden = false;
      }, 'Opening…').then(() => { if (!view.hidden) peek.textContent = 'Hide text'; });
    } }, 'Show text');
    return h('li', {}, h('div', { class: 'grow' }, h('strong', {}, f.name), h('div', { class: 'soft small' }, fileSize(f.size))), f.size <= 200000 && peek, get, view);
  }));
}

function edit(id) {
  const e = id ? S.items.get(id).entry : { name: '', account: '', kind: 'codes', codes: [], secret: '', notes: '' };
  selected = id; dirty = false; panes.classList.add('detail'); drawList();
  const name = h('input', { value: e.name, required: true, maxlength: 200, autocomplete: 'off' });
  const acct = h('input', { value: e.account, maxlength: 200, autocomplete: 'off', autocapitalize: 'none' });
  const kind = h('select', { onchange: () => swap() }, h('option', { value: 'codes' }, 'One-time backup codes'), h('option', { value: 'totp' }, 'Sign-in codes from an authenticator'), h('option', { value: 'key' }, 'A single recovery key or phrase'), h('option', { value: 'file' }, 'A file, kept exactly as it is'));
  kind.value = e.kind;
  const secret = h('textarea', { class: 'mono', rows: 10, required: true, maxlength: 50000, autocomplete: 'off', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false',
    value: e.kind !== 'codes' ? e.secret : e.codes.map((c) => c.v).join('\n') });
  const hint = h('span', { class: 'soft small' });
  const title = h('span');
  let keep = [...attached(e)];
  const picker = h('input', { type: 'file', multiple: true });
  const kept = h('div', { class: 'stack' });
  const drawKept = () => kept.replaceChildren(...keep.map((f) => h('div', { class: 'row' }, h('span', { class: 'grow' }, `${f.name} (${fileSize(f.size)})`),
    h('button', { type: 'button', class: 'danger', onclick: () => { keep = keep.filter((x) => x !== f); dirty = true; drawKept(); } }, 'Remove'))));
  drawKept();
  const secretLabel = h('label', {}, title, hint, secret);
  const swap = () => {
    secretLabel.hidden = kind.value === 'file';
    secret.required = kind.value !== 'file';
    title.textContent = { codes: 'Codes', totp: 'Setup key' }[kind.value] || 'Key';
    hint.textContent = { codes: 'One per line. You can tick each one off as you use it.', totp: 'Paste the setup key, or the otpauth:// link from the QR code.' }[kind.value] || 'Saved exactly as you type it.';
  };
  swap();
  secret.addEventListener('input', () => {
    if (!/^\s*otpauth:/i.test(secret.value)) return;
    try {
      const p = totp.parse(secret.value);
      kind.value = 'totp'; swap();
      name.value ||= p.issuer || p.account; acct.value ||= p.account;
    } catch { }
  });
  const notes = h('textarea', { value: e.notes, maxlength: 10000 });
  const f = form('Save', async () => {
    const target = id || crypto.randomUUID();
    const used = new Set(e.codes.filter((c) => c.used).map((c) => c.v));
    const lines = [...new Set(secret.value.split('\n').map((l) => l.trim()).filter(Boolean))];
    if (!name.value.trim()) throw new Error('Give this entry a name.');
    const codes = kind.value === 'codes';
    const added = await readFiles(picker.files);
    if (kind.value === 'file' ? !keep.length && !added.length : !lines.length) throw new Error(kind.value === 'file' ? 'Choose at least one file.' : 'Paste at least one code or key.');
    if (kind.value === 'totp') totp.parse(secret.value);
    const stored = await storeFiles(target, added);
    const entry = { ...(e.pinned ? { pinned: true } : {}), name: name.value.trim(), account: acct.value.trim(), kind: kind.value, notes: notes.value.trim(),
      codes: codes ? lines.map((v) => ({ v, used: used.has(v) })) : [], secret: kind.value === 'key' ? secret.value : kind.value === 'totp' ? secret.value.trim() : '', files: [...keep, ...stored] };
    try { await save(target, entry); } catch (x) { await dropFiles(stored); throw x; }
    const gone = attached(e).filter((f) => !keep.includes(f));
    await dropFiles(gone);
    S.used -= gone.reduce((n, f) => n + f.size, 0);
    show(target); toast('Saved');
  }, field('Name', name, 'For example GitHub or FileVault'), field('Account (optional)', acct), field('What are you saving?', kind),
  secretLabel, h('div', { class: 'stack' }, kept, field('Files (optional)', picker, 'Stored exactly as they are, up to 25 MB each.')), field('Notes (optional)', notes));
  f.addEventListener('input', () => { dirty = true; });
  const cancel = h('button', { type: 'button', onclick: () => show(id) }, 'Cancel');
  const saveBtn = f.lastChild;
  f.append(h('div', { class: 'row' }, saveBtn, cancel));
  if (id) {
    const err = errorLine();
    const del = h('button', { type: 'button', class: 'danger', onclick: () => {
      busy(del, err, async () => { await save(id, { ...e, deletedAt: serverNow() }); show(null); toast(`Moved to the trash for ${TRASH_DAYS} days.`); });
    } }, 'Move to trash');
    f.append(err, h('div', {}, del));
  }
  mainEl.replaceChildren(h('div', { class: 'stack' }, h('h1', {}, id ? `Edit ${e.name}` : 'Add a key'), f));
  name.focus();
}

function dialog(title, ...kids) {
  const d = h('dialog', { 'aria-label': title, onclose: () => d.remove() },
    h('div', { class: 'stack' }, h('div', { class: 'row' }, h('h1', { class: 'grow' }, title), h('button', { onclick: () => d.close() }, 'Close')), ...kids));
  document.body.append(d); d.showModal();
  return d;
}

function account() {
  const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const pw = newPasswordFields();
  const proof = async (password) => {
    const pre = await api('POST', '/api/prelogin', { username: S.user.username });
    return (await vault.fromPassword(password, pre.salt, pre.iterations)).auth;
  };
  const change = form('Change password', async () => {
    checkNewPassword(pw.a.value, pw.b.value);
    const raw = S.raw.slice();
    const auth = await proof(cur.value);
    const { credentials, recoveryCode } = await vault.makeCredentials(pw.a.value, raw, S.user.id);
    const res = await api('POST', '/api/password', { auth, credentials });
    d.close(); S = null;
    showRecoveryCode(recoveryCode, () => enter(res, raw));
  }, field('Current password', cur), ...pw.els);

  const bp = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const bp2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const backup = form('Download backup', async () => {
    checkNewPassword(bp.value, bp2.value);
    const all = [];
    for (const [, { entry }] of live()) {
      const files = [];
      for (const f of attached(entry)) files.push({ name: f.name, size: f.size, sha256: f.sha256, data: vault.toB64(await getFile(f)) });
      all.push({ ...entry, files });
    }
    const text = await vault.sealBackup(bp.value, all);
    download(`jfkeyring-backup-${new Date().toISOString().slice(0, 10)}.json`, text, 'application/json');
    bp.value = bp2.value = '';
    pref.set(`backup:${S.user.id}`, Date.now());
    if (!selected && !dirty && !mainEl.querySelector('form')) show(null);
    toast('Backup downloaded');
  }, field('Backup password', bp, 'Needed to open the file. It can differ from your vault password.'), field('Type it again', bp2));

  const file = h('input', { type: 'file', accept: '.json,application/json', required: true });
  const rp = h('input', { type: 'password', autocomplete: 'off', required: true });
  const restore = form('Restore entries', async () => {
    const entries = await vault.openBackup(rp.value, await file.files[0].text());
    const print = (e) => JSON.stringify([e.name, e.account, e.kind, e.codes, e.secret, e.notes, attached(e).map((f) => [f.name, f.sha256])]);
    const have = new Set(live().map(([, i]) => print(i.entry)));
    let added = 0;
    for (const e of entries) {
      if (have.has(print(e))) continue;
      const id = crypto.randomUUID();
      const files = await storeFiles(id, attached(e).map((f) => ({ name: f.name, bytes: vault.fromB64(f.data) })));
      try { await save(id, { ...e, files }); } catch (x) { await dropFiles(files); throw x; }
      added++;
    }
    d.close(); show(null);
    toast(`Restored ${added} ${added === 1 ? 'entry' : 'entries'}. Skipped ${entries.length - added} already here.`);
  }, field('Backup file', file), field('Backup password', rp));

  const wait = h('select', { onchange: () => { pref.set('lock', wait.value); toast('Saved for this browser'); } }, LOCK_CHOICES.map((n) => h('option', { value: n }, `${n} ${n === 1 ? 'minute' : 'minutes'}`)));
  wait.value = String(lockMinutes());
  const outErr = errorLine();
  const everywhere = h('button', { onclick: () => busy(everywhere, outErr, async () => { await api('POST', '/api/logout-all', {}); lock('You are signed out on every device.'); }) }, 'Sign out everywhere');

  const d = dialog(`Account: ${S.user.username}`,
    h('section', { class: 'stack' }, h('h2', {}, 'Back up your keys'), h('p', { class: 'soft small' }, 'Downloads an encrypted copy of every entry and file. Keep it on another device.'), backup),
    h('section', { class: 'stack' }, h('h2', {}, 'Restore a backup'), restore),
    h('section', { class: 'stack' }, h('h2', {}, 'Change password'), h('p', { class: 'soft small' }, 'You will get a new vault recovery code. The old one stops working.'), change),
    h('section', { class: 'stack' }, h('h2', {}, 'Locking'), field('Lock this browser after', wait), h('div', {}, everywhere), outErr));
}

async function people() {
  const list = h('div', { class: 'stack' });
  const err = errorLine();
  const out = h('div', { class: 'stack' });
  const invite = h('button', { class: 'main', onclick: () => busy(invite, err, async () => {
    const { code } = await api('POST', '/api/invites', {});
    const link = `${location.origin}/#invite=${code}`;
    out.replaceChildren(h('p', { class: 'small' }, 'Send this link to one person. It works once and expires in 7 days.'), h('div', { class: 'code small' }, link), h('div', {}, h('button', { onclick: () => copy(link) }, 'Copy link')));
  }) }, 'Create invite link');
  const open = h('input', { type: 'checkbox', onchange: async () => {
    const want = open.checked;
    open.disabled = true; err.textContent = '';
    try { signupsOpen = (await api('PUT', '/api/signups', { open: want })).open; toast(want ? 'People can now create their own accounts.' : 'New accounts now need an invite link.'); } catch (e) { open.checked = !want; err.textContent = e.message; }
    open.disabled = false;
  } });
  const load = async () => {
    const { users, signups } = await api('GET', '/api/users');
    open.checked = signupsOpen = signups;
    list.replaceChildren(...users.map((u) => {
      const del = h('button', { class: 'danger', onclick: () => {
        if (!confirm(`Delete ${u.username} and all ${u.entries} of their entries? This cannot be undone.`)) return;
        busy(del, err, async () => { await api('DELETE', '/api/users', { id: u.id }); await load(); });
      } }, 'Delete');
      return h('div', { class: 'person' }, h('div', {}, h('strong', {}, u.username), h('div', { class: 'soft small' }, `${u.isAdmin ? 'Admin · ' : ''}${u.entries} ${u.entries === 1 ? 'entry' : 'entries'} · Joined ${new Date(u.createdAt).toLocaleDateString()}`)), u.id !== S.user.id && del);
    }));
  };
  dialog('People', h('p', { class: 'soft small' }, 'Each person has a private vault. You can see how many entries they have, but not what is in them.'), list, h('section', { class: 'stack' }, h('h2', {}, 'New people'),
    h('label', { class: 'check' }, open, h('span', {}, 'Let people create their own accounts', h('span', { class: 'soft small block' }, 'Anyone who can open this page can join. They never see anyone else\'s vault.'))),
    h('div', {}, invite), out, err));
  load().catch((e) => { err.textContent = e.message; });
}

async function start() {
  if (!globalThis.isSecureContext || !crypto.subtle) return gate('Open this page over https', 'Your browser only allows encryption on a secure address. Use the https:// link the installer printed.');
  const hash = new URLSearchParams(location.hash.slice(1));
  try {
    const { needsSetup, signups } = await api('GET', '/api/status');
    signupsOpen = signups;
    if (needsSetup) register(hash.get('setup') || '', true);
    else if (hash.get('invite')) register(hash.get('invite'), false);
    else signIn();
  } catch (e) { gate('Cannot reach the vault', e.message, h('button', { class: 'main', onclick: start }, 'Try again')); }
}
addEventListener('hashchange', () => { if (!S) start(); });
start();
