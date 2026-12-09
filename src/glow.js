// "Glowing gene" mode: hide a short encrypted message inside the
// synonymous-codon choices of a real protein's coding sequence. The DNA
// still encodes exactly the same protein, amino acid for amino acid.
//
// Bytes hidden:  salt (8) || AES-256-GCM(frame, nonce = 0, 64-bit tag),
//                key = scrypt(passphrase, salt, N = 2^17, r = 8, p = 1)
// frame:         length (1) || message || random padding
//
// The bytes become one big integer X. With radix k_i = number of synonymous
// codons for amino acid i (positions with k_i = 1 carry nothing), X is
// written as mixed-radix digits, least significant first; digit d_i selects
// the d_i-th synonym in alphabetical (A<C<G<T) order. A random multiple of
// 256^L is added first so the top digits are uniform too.

import { AA_TO_CODONS, CODON_TO_AA } from './code.js';
import { randomBytes, pbkdf2, scrypt, importAes, aesEncrypt, aesDecrypt } from './crypto.js';
import { PROTEINS } from './proteins.js';
import { cleanSequence, gcContent } from './sequence.js';
import { GenomeCipherError, AUTH_MESSAGE } from './errors.js';

export const GLOW_ITERATIONS = 600_000; // PBKDF2, for messages made before scrypt
export const GLOW_SCRYPT_LOGN = 17;
const SALT = 8;
const TAG = 8;
const OVERHEAD = SALT + TAG + 1;
const ZERO_NONCE = new Uint8Array(12);

const SYNONYMS = new Map([...AA_TO_CODONS].map(([aa, list]) => [aa, list.slice().sort()]));

/** Resolve a protein name (EGFP) or a raw amino-acid string. */
export function resolveProtein(protein = 'EGFP') {
  const key = String(protein).trim();
  const named = PROTEINS[key.toUpperCase()];
  const seq = (named ? named.sequence : key).toUpperCase().replace(/[\s\d*]+/g, '');
  const bad = seq.search(/[^ACDEFGHIKLMNPQRSTVWY]/);
  if (bad !== -1) throw new GenomeCipherError('INPUT', `"${seq[bad]}" is not one of the 20 standard amino acids.`);
  if (!seq.length) throw new GenomeCipherError('INPUT', 'Protein sequence is empty.');
  return { name: named ? named.name : 'custom protein', sequence: seq };
}

function radices(protein) {
  return Array.from(protein, (aa) => SYNONYMS.get(aa).length);
}

function capacityOf(radix) {
  let N = 1n;
  for (const k of radix) N *= BigInt(k);
  let L = 0;
  while (256n ** BigInt(L + 1) <= N) L++;
  return { N, L };
}

/** How many message bytes fit in a protein. */
export function glowCapacity(protein = 'EGFP') {
  const p = resolveProtein(protein);
  const { N, L } = capacityOf(radices(p.sequence));
  return {
    protein: p.name,
    aminoAcids: p.sequence.length,
    bits: N.toString(2).length - 1,
    hiddenBytes: L,
    messageBytes: Math.max(0, L - OVERHEAD),
  };
}

function bytesToBig(b) {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

function bigToBytes(x, L) {
  const out = new Uint8Array(L);
  for (let i = L - 1; i >= 0; i--) {
    out[i] = Number(x & 255n);
    x >>= 8n;
  }
  return out;
}

function randomBigBelow(bound) {
  if (bound <= 1n) return 0n;
  const bytes = Math.ceil(bound.toString(16).length / 2) + 8;
  // Rejection-free with negligible bias: 64 extra bits.
  return bytesToBig(randomBytes(bytes)) % bound;
}

async function keyFor(passphrase, salt, k) {
  if (k.kdf === 'pbkdf2') return importAes(await pbkdf2(passphrase, salt, k.iterations, 256));
  return importAes(await scrypt(passphrase, salt, k.scryptLogN, 32));
}

/**
 * Hide a message in a protein's coding sequence.
 * @returns {Promise<{sequence:string, protein:string, stats:object}>}
 */
export async function hideInGene(
  message,
  passphrase,
  { protein = 'EGFP', kdf = 'scrypt', scryptLogN = GLOW_SCRYPT_LOGN, iterations = GLOW_ITERATIONS, stopCodon = 'TAA' } = {}
) {
  if (typeof passphrase !== 'string' || !passphrase) throw new GenomeCipherError('INPUT', 'A non-empty passphrase is required.');
  const p = resolveProtein(protein);
  const radix = radices(p.sequence);
  const { N, L } = capacityOf(radix);
  const data = typeof message === 'string' ? new TextEncoder().encode(message) : message;
  const room = L - OVERHEAD;
  if (room < 0 || data.length > Math.min(room, 255)) {
    throw new GenomeCipherError('CAPACITY', `Message is ${data.length} bytes; ${p.name} can hide at most ${Math.max(0, Math.min(room, 255))}.`);
  }
  const frame = randomBytes(L - SALT - TAG);
  frame[0] = data.length;
  frame.set(data, 1);
  const salt = randomBytes(SALT);
  const ct = await aesEncrypt(await keyFor(passphrase, salt, { kdf, scryptLogN, iterations }), ZERO_NONCE, null, frame, 64);
  const hidden = new Uint8Array(L);
  hidden.set(salt);
  hidden.set(ct, SALT);

  const base = 256n ** BigInt(L);
  let x = bytesToBig(hidden) + base * randomBigBelow(N / base);
  let dna = '';
  for (let i = 0; i < p.sequence.length; i++) {
    const syn = SYNONYMS.get(p.sequence[i]);
    const k = BigInt(syn.length);
    dna += syn[Number(x % k)];
    x /= k;
  }
  dna += stopCodon;
  return {
    sequence: dna,
    protein: p.sequence,
    stats: {
      mode: 'glow',
      protein: p.name,
      aminoAcids: p.sequence.length,
      messageBytes: data.length,
      capacityBytes: room,
      bases: dna.length,
      gcContent: gcContent(dna),
    },
  };
}

/** Translate a coding sequence (stops at the first in-frame stop codon). */
export function translate(dna) {
  const s = cleanSequence(dna).toUpperCase();
  let protein = '';
  for (let i = 0; i + 3 <= s.length; i += 3) {
    const aa = CODON_TO_AA.get(s.slice(i, i + 3));
    if (aa === '*') break;
    protein += aa;
  }
  return protein;
}

/**
 * Recover a message hidden with hideInGene. Works for any carrier protein.
 * Glow mode stores no header, so unless `kdf` is given this tries scrypt
 * first and then PBKDF2 (for messages made before the scrypt upgrade).
 */
export async function revealFromGene(sequence, passphrase, { kdf, scryptLogN = GLOW_SCRYPT_LOGN, iterations = GLOW_ITERATIONS } = {}) {
  if (typeof passphrase !== 'string' || !passphrase) throw new GenomeCipherError('NEEDS_PASSPHRASE', 'This sequence is locked with a passphrase.');
  const s = cleanSequence(sequence).toUpperCase();
  const codons = [];
  for (let i = 0; i + 3 <= s.length; i += 3) {
    const c = s.slice(i, i + 3);
    if (CODON_TO_AA.get(c) === '*') break;
    codons.push(c);
  }
  if (!codons.length) throw new GenomeCipherError('FORMAT', 'No coding sequence found.');
  const protein = codons.map((c) => CODON_TO_AA.get(c)).join('');
  const radix = radices(protein);
  const { L } = capacityOf(radix);
  if (L < OVERHEAD) throw new GenomeCipherError('FORMAT', 'This coding sequence is too short to hold a hidden message.');
  let x = 0n;
  for (let i = codons.length - 1; i >= 0; i--) {
    const syn = SYNONYMS.get(protein[i]);
    x = x * BigInt(syn.length) + BigInt(syn.indexOf(codons[i]));
  }
  const hidden = bigToBytes(x % 256n ** BigInt(L), L);
  const attempts = kdf ? [kdf] : ['scrypt', 'pbkdf2'];
  let frame = null;
  for (const k of attempts) {
    try {
      frame = await aesDecrypt(await keyFor(passphrase, hidden.slice(0, SALT), { kdf: k, scryptLogN, iterations }), ZERO_NONCE, null, hidden.slice(SALT), 64);
      break;
    } catch {
      /* try the next key-stretching method */
    }
  }
  if (!frame) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  if (frame[0] + 1 > frame.length) throw new GenomeCipherError('CORRUPT', 'Hidden payload is malformed.');
  const bytes = frame.slice(1, 1 + frame[0]);
  return { mode: 'glow', kind: 'text', bytes, text: new TextDecoder().decode(bytes), protein, signature: null };
}
