// Reed-Solomon error correction over GF(2^8), primitive polynomial 0x11d.
// Systematic encoding: codeword = message || parity. Corrects up to
// floor(nsym / 2) wrong bytes per codeword. Codewords are at most 255 bytes.
// Port of the well-known "Reed-Solomon codes for coders" algorithms.

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

const mod255 = (n) => ((n % 255) + 255) % 255;
const gfMul = (x, y) => (x === 0 || y === 0 ? 0 : EXP[LOG[x] + LOG[y]]);
const gfDiv = (x, y) => {
  if (y === 0) throw new Error('GF division by zero');
  return x === 0 ? 0 : EXP[mod255(LOG[x] - LOG[y])];
};
const gfPow = (x, p) => EXP[mod255(LOG[x] * p)];
const gfInv = (x) => EXP[255 - LOG[x]];

const polyScale = (p, x) => p.map((c) => gfMul(c, x));
function polyAdd(p, q) {
  const r = new Array(Math.max(p.length, q.length)).fill(0);
  for (let i = 0; i < p.length; i++) r[i + r.length - p.length] = p[i];
  for (let i = 0; i < q.length; i++) r[i + r.length - q.length] ^= q[i];
  return r;
}
function polyMul(p, q) {
  const r = new Array(p.length + q.length - 1).fill(0);
  for (let j = 0; j < q.length; j++)
    for (let i = 0; i < p.length; i++) r[i + j] ^= gfMul(p[i], q[j]);
  return r;
}
function polyEval(p, x) {
  let y = p[0];
  for (let i = 1; i < p.length; i++) y = gfMul(y, x) ^ p[i];
  return y;
}
function polyDiv(dividend, divisor) {
  const out = dividend.slice();
  for (let i = 0; i < dividend.length - (divisor.length - 1); i++) {
    const coef = out[i];
    if (coef !== 0)
      for (let j = 1; j < divisor.length; j++)
        if (divisor[j] !== 0) out[i + j] ^= gfMul(divisor[j], coef);
  }
  const sep = out.length - (divisor.length - 1);
  return [out.slice(0, sep), out.slice(sep)];
}

const genCache = new Map();
function generator(nsym) {
  if (!genCache.has(nsym)) {
    let g = [1];
    for (let i = 0; i < nsym; i++) g = polyMul(g, [1, gfPow(2, i)]);
    genCache.set(nsym, g);
  }
  return genCache.get(nsym);
}

function encodeBlock(msg, nsym) {
  const gen = generator(nsym);
  const [, rem] = polyDiv(msg.concat(new Array(gen.length - 1).fill(0)), gen);
  return msg.concat(rem);
}

function syndromes(msg, nsym) {
  const s = new Array(nsym + 1).fill(0);
  for (let i = 0; i < nsym; i++) s[i + 1] = polyEval(msg, gfPow(2, i));
  return s;
}

function errataLocator(coefPos) {
  let loc = [1];
  for (const i of coefPos) loc = polyMul(loc, polyAdd([1], [gfPow(2, i), 0]));
  return loc;
}

function errorEvaluator(synd, errLoc, nsym) {
  const [, rem] = polyDiv(polyMul(synd, errLoc), [1].concat(new Array(nsym + 1).fill(0)));
  return rem;
}

function correctErrata(msg, synd, errPos) {
  const coefPos = errPos.map((p) => msg.length - 1 - p);
  const errLoc = errataLocator(coefPos);
  const errEval = errorEvaluator(synd.slice().reverse(), errLoc, errLoc.length - 1).reverse();
  const X = coefPos.map((c) => gfPow(2, -(255 - c)));
  const E = new Array(msg.length).fill(0);
  for (let i = 0; i < X.length; i++) {
    const xiInv = gfInv(X[i]);
    let prime = 1;
    for (let j = 0; j < X.length; j++) if (j !== i) prime = gfMul(prime, 1 ^ gfMul(xiInv, X[j]));
    if (prime === 0) throw new Error('Reed-Solomon: could not correct');
    const y = gfMul(X[i], polyEval(errEval.slice().reverse(), xiInv));
    E[errPos[i]] = gfDiv(y, prime);
  }
  return polyAdd(msg, E);
}

function findErrorLocator(synd, nsym) {
  let errLoc = [1];
  let oldLoc = [1];
  const shift = synd.length > nsym ? synd.length - nsym : 0;
  for (let i = 0; i < nsym; i++) {
    const K = i + shift;
    let delta = synd[K];
    for (let j = 1; j < errLoc.length; j++) delta ^= gfMul(errLoc[errLoc.length - 1 - j], synd[K - j]);
    oldLoc = oldLoc.concat([0]);
    if (delta !== 0) {
      if (oldLoc.length > errLoc.length) {
        const newLoc = polyScale(oldLoc, delta);
        oldLoc = polyScale(errLoc, gfInv(delta));
        errLoc = newLoc;
      }
      errLoc = polyAdd(errLoc, polyScale(oldLoc, delta));
    }
  }
  while (errLoc.length && errLoc[0] === 0) errLoc.shift();
  if ((errLoc.length - 1) * 2 > nsym) throw new Error('Reed-Solomon: too many errors');
  return errLoc;
}

function findErrors(errLocRev, n) {
  const errs = errLocRev.length - 1;
  const pos = [];
  for (let i = 0; i < n; i++) if (polyEval(errLocRev, gfPow(2, i)) === 0) pos.push(n - 1 - i);
  if (pos.length !== errs) throw new Error('Reed-Solomon: could not locate errors');
  return pos;
}

function decodeBlock(block, nsym) {
  let msg = Array.from(block);
  let synd = syndromes(msg, nsym);
  if (Math.max(...synd) === 0) return { data: msg.slice(0, -nsym), corrected: 0 };
  const errLoc = findErrorLocator(synd, nsym);
  const errPos = findErrors(errLoc.slice().reverse(), msg.length);
  msg = correctErrata(msg, synd, errPos);
  synd = syndromes(msg, nsym);
  if (Math.max(...synd) !== 0) throw new Error('Reed-Solomon: could not correct');
  return { data: msg.slice(0, -nsym), corrected: errPos.length };
}

/** Encode bytes into a sequence of RS codewords (each ≤ 255 bytes). */
export function rsEncode(bytes, nsym) {
  if (nsym === 0) return Uint8Array.from(bytes);
  if (nsym < 2 || nsym > 128 || nsym % 2) throw new Error('ECC parity must be an even number from 2 to 128, or 0');
  const k = 255 - nsym;
  const out = [];
  for (let i = 0; i < bytes.length; i += k) {
    const cw = encodeBlock(Array.from(bytes.subarray(i, i + k)), nsym);
    for (const b of cw) out.push(b);
  }
  return Uint8Array.from(out);
}

/** Decode codewords produced by rsEncode. Returns { data, corrected }. */
export function rsDecode(bytes, nsym) {
  if (nsym === 0) return { data: Uint8Array.from(bytes), corrected: 0 };
  const out = [];
  let corrected = 0;
  for (let i = 0; i < bytes.length; i += 255) {
    const block = bytes.subarray(i, i + 255);
    if (block.length <= nsym) throw new Error('Reed-Solomon: truncated codeword');
    const r = decodeBlock(block, nsym);
    corrected += r.corrected;
    for (const b of r.data) out.push(b);
  }
  return { data: Uint8Array.from(out), corrected };
}

/** Length of rsEncode output for a message of n bytes. */
export function rsEncodedLength(n, nsym) {
  if (nsym === 0) return n;
  const k = 255 - nsym;
  return n + Math.ceil(n / k) * nsym;
}
