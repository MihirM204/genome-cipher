// Shamir secret sharing over GF(2^8) (AES polynomial 0x11b, generator 3).
// Each byte of the secret is the constant term of a random polynomial of
// degree k − 1; share x holds that polynomial evaluated at x (1..255).
// Any k shares rebuild the secret; k − 1 shares reveal nothing about it.

import { randomBytes } from './crypto.js';

const EXP = new Uint8Array(510);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // multiply by the generator 3: x·2 xor x, reduced by 0x11b
    let y = x << 1;
    if (y & 0x100) y ^= 0x11b;
    x = y ^ x;
  }
  for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255];
})();

const mul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
const div = (a, b) => (a === 0 ? 0 : EXP[(LOG[a] - LOG[b] + 255) % 255]);

/** Split `secret` into n shares, any k of which rebuild it. Returns [{x, y}]. */
export function split(secret, k, n) {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 2 || n < k || n > 255) {
    throw new RangeError('Need 2 ≤ threshold ≤ shares ≤ 255.');
  }
  const shares = Array.from({ length: n }, (_, i) => ({ x: i + 1, y: new Uint8Array(secret.length) }));
  const coeffs = new Uint8Array(k);
  for (let b = 0; b < secret.length; b++) {
    coeffs[0] = secret[b];
    coeffs.set(randomBytes(k - 1), 1);
    for (const s of shares) {
      // Horner's rule
      let v = 0;
      for (let c = k - 1; c >= 0; c--) v = mul(v, s.x) ^ coeffs[c];
      s.y[b] = v;
    }
  }
  coeffs.fill(0);
  return shares;
}

/** Rebuild the secret from shares [{x, y}] by Lagrange interpolation at 0. */
export function combine(shares) {
  const len = shares[0].y.length;
  const out = new Uint8Array(len);
  for (let i = 0; i < shares.length; i++) {
    let basis = 1;
    for (let j = 0; j < shares.length; j++) {
      if (i !== j) basis = mul(basis, div(shares[j].x, shares[j].x ^ shares[i].x));
    }
    for (let b = 0; b < len; b++) out[b] ^= mul(shares[i].y[b], basis);
  }
  return out;
}

/** All k-element subsets of [0..n), in order, at most `limit` of them. */
export function* subsets(n, k, limit = 5000) {
  const idx = Array.from({ length: k }, (_, i) => i);
  let count = 0;
  while (count++ < limit) {
    yield idx.slice();
    let i = k - 1;
    while (i >= 0 && idx[i] === n - k + i) i--;
    if (i < 0) return;
    idx[i]++;
    for (let j = i + 1; j < k; j++) idx[j] = idx[j - 1] + 1;
  }
}
