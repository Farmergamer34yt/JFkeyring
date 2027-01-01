import test from 'node:test';
import assert from 'node:assert/strict';
import { base32, code, parse, secondsLeft } from '../public/totp.js';

const KEYS = {
  'SHA-1': '12345678901234567890',
  'SHA-256': '12345678901234567890123456789012',
  'SHA-512': '1234567890123456789012345678901234567890123456789012345678901234',
};
// The table in RFC 6238, appendix B.
const TABLE = [
  [59, '94287082', '46119246', '90693936'], [1111111109, '07081804', '68084774', '25091201'],
  [1234567890, '89005924', '91819424', '93441116'], [20000000000, '65353130', '77737706', '47863826'],
];

test('matches the RFC 6238 test vectors', async () => {
  for (const [time, ...want] of TABLE) {
    for (const [i, algorithm] of Object.keys(KEYS).entries()) {
      const p = { secret: new TextEncoder().encode(KEYS[algorithm]), algorithm, digits: 8, period: 30 };
      assert.equal(await code(p, time * 1000), want[i]);
    }
  }
});

test('reads setup keys however they are typed', () => {
  assert.equal(new TextDecoder().decode(base32('gezd gnbv-gy3t qojq GEZDGNBVGY3TQOJQ==')), KEYS['SHA-1']);
  assert.throws(() => base32('not a key 018'));
  assert.throws(() => base32(''));
});

test('reads otpauth links', () => {
  const p = parse('otpauth://totp/Example%20Co:dana@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60');
  assert.deepEqual([p.issuer, p.account, p.algorithm, p.digits, p.period], ['Example Co', 'dana@example.com', 'SHA-256', 8, 60]);
  assert.throws(() => parse('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1'));
  assert.throws(() => parse('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0'));
});

test('counts down to the next code', () => assert.equal(secondsLeft({ period: 30 }, 59_000), 1));
