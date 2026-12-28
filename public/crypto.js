const enc = new TextEncoder();
const dec = new TextDecoder();
const ITERATIONS = 600000;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export const toB64 = (buf) => {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
};
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

async function split(bits, label) {
  const base = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const params = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(`jfkeyring/${label}/${info}`) });
  return {
    auth: toB64(await crypto.subtle.deriveBits(params('auth'), base, 256)),
    key: await crypto.subtle.deriveKey(params('wrap'), base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
  };
}

export async function fromPassword(password, salt, iterations) {
  if (!(iterations >= ITERATIONS)) throw new Error('The server asked for weak password protection, so sign-in was stopped.');
  const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return split(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(salt), iterations }, base, 256), 'password');
}

export function newRecoveryCode() {
  return [...random(32)].map((b) => ALPHABET[b & 31]).join('').match(/.{4}/g).join('-');
}
export async function fromRecoveryCode(code) {
  const clean = code.toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, '');
  if (clean.length !== 32) throw new Error('A vault recovery code has 32 letters and numbers.');
  return split(enc.encode(clean), 'recovery');
}

export async function seal(key, bytes, context) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(context) }, key, bytes);
  return toB64(iv) + '.' + toB64(ct);
}
export async function open(key, sealed, context) {
  const [iv, ct] = sealed.split('.').map(fromB64);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(context) }, key, ct));
}

export const newVaultKey = () => random(32);
export const vaultKey = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

export async function makeCredentials(password, rawVaultKey, userId) {
  const salt = toB64(random(16));
  const p = await fromPassword(password, salt, ITERATIONS);
  const recoveryCode = newRecoveryCode();
  const r = await fromRecoveryCode(recoveryCode);
  return {
    recoveryCode,
    credentials: {
      salt, iterations: ITERATIONS, auth: p.auth, wrappedKey: await seal(p.key, rawVaultKey, `key:${userId}`),
      recoveryAuth: r.auth, recoveryWrappedKey: await seal(r.key, rawVaultKey, `recovery:${userId}`),
    },
  };
}

export const MAX_FILE = 25 * 1024 * 1024;
export const fingerprint = async (bytes) => toB64(await crypto.subtle.digest('SHA-256', bytes));
export async function sealFile(key, id, bytes) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(`file:${id}`) }, key, bytes);
  return new Blob([iv, ct]);
}
export async function openFile(key, id, sealed) {
  const all = new Uint8Array(sealed);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.subarray(0, 12), additionalData: enc.encode(`file:${id}`) }, key, all.subarray(12)));
}

export const sealEntry = (key, id, entry) => seal(key, enc.encode(JSON.stringify(entry)), `entry:${id}`);
export const openEntry = async (key, id, data) => JSON.parse(dec.decode(await open(key, data, `entry:${id}`)));

export async function sealBackup(password, entries) {
  const salt = toB64(random(16));
  const { key } = await fromPassword(password, salt, ITERATIONS);
  return JSON.stringify({ format: 'jfkeyring-backup', version: 1, salt, iterations: ITERATIONS, data: await seal(key, enc.encode(JSON.stringify(entries)), 'backup') });
}
export async function openBackup(password, text) {
  let f;
  try { f = JSON.parse(text); } catch { }
  if (f?.format !== 'jfkeyring-backup' || f.version !== 1 || f.iterations > 5000000) throw new Error('That is not a JFkeyring backup file.');
  const { key } = await fromPassword(password, f.salt, f.iterations);
  try { return JSON.parse(dec.decode(await open(key, f.data, 'backup'))); } catch { throw new Error('That password does not open this backup.'); }
}
