// Time-based one-time passwords (RFC 6238), worked out in the browser.
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function base32(text) {
  const clean = text.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error('That setup key is not valid. It has only the letters A to Z and the numbers 2 to 7.');
  const out = [];
  let bits = 0, value = 0;
  for (const c of clean) {
    value = ((value << 5) | BASE32.indexOf(c)) & 0xfff;
    bits += 5;
    if (bits >= 8) { bits -= 8; out.push((value >>> bits) & 255); }
  }
  if (!out.length) throw new Error('That setup key is too short.');
  return new Uint8Array(out);
}

const decode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

// Accepts a plain setup key, or the otpauth:// link inside a QR code.
export function parse(text) {
  const raw = text.trim();
  if (!/^otpauth:/i.test(raw)) return { secret: base32(raw), algorithm: 'SHA-1', digits: 6, period: 30, issuer: '', account: '' };
  const m = /^otpauth:\/\/totp\/([^?]*)\?(.+)$/i.exec(raw);
  if (!m) throw new Error('Only time-based codes work here. This link is for another kind.');
  const q = new URLSearchParams(m[2]);
  const label = decode(m[1]);
  const at = label.indexOf(':');
  const algorithm = HASHES[(q.get('algorithm') || 'SHA1').toUpperCase().replace('-', '')];
  const digits = Number(q.get('digits') || 6);
  const period = Number(q.get('period') || 30);
  if (!algorithm || ![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 10 || period > 300) throw new Error('That link uses settings JFkeyring does not support.');
  return { secret: base32(q.get('secret') || ''), algorithm, digits, period,
    issuer: q.get('issuer') || (at > 0 ? label.slice(0, at).trim() : ''), account: label.slice(at + 1).trim() };
}

export async function code(p, now = Date.now()) {
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(now / 1000 / p.period)));
  const key = await crypto.subtle.importKey('raw', p.secret, { name: 'HMAC', hash: p.algorithm }, false, ['sign']);
  const mac = new DataView(await crypto.subtle.sign('HMAC', key, counter.buffer));
  const n = mac.getUint32(mac.getUint8(mac.byteLength - 1) & 15) & 0x7fffffff;
  return String(n % 10 ** p.digits).padStart(p.digits, '0');
}
export const secondsLeft = (p, now = Date.now()) => p.period - (Math.floor(now / 1000) % p.period);
