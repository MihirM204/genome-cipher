// The v2 envelope: a byte-level container shared by every DNA renderer
// (gene, oligo pool). It handles passphrase or public-key encryption,
// optional signatures, framing and padding.
//
// header (public, also the AES-GCM associated data):
//   0      version = 2
//   1      mode: 1 = passphrase (PBKDF2), 2 = recipients, 3 = passphrase (scrypt), 4 = quorum
//   2      mode 1: PBKDF2 iterations / 10,000; mode 3: scrypt log2(N); mode 4: threshold k; else 0
//   3      mode 2: stanza count n (real recipients plus decoys), else 0
//   4..19  salt (16)
//   20..31 nonce (12)
//   32..   n × stanza (80): ephemeral X25519 public key (32) || wrapped file key (48)

import {
  randomBytes,
  pbkdf2,
  scrypt,
  deflate,
  inflate,
  hkdf,
  splitKeys,
  importAes,
  aesEncrypt,
  aesDecrypt,
  x25519Generate,
  x25519Shared,
  ed25519Sign,
  ed25519Verify,
  concat,
  utf8,
  sha256,
  equalBytes,
  toBase64Url,
  fromBase64Url,
} from './crypto.js';
import { split, combine, subsets } from './shamir.js';
import { parseIdentity, parsePublicKey, formatPublicKey, fingerprint } from './keys.js';
import { GenomeCipherError, AUTH_MESSAGE } from './errors.js';

export const ENVELOPE_VERSION = 2;
export const MODE = { PASSPHRASE: 1, RECIPIENTS: 2, SCRYPT: 3, QUORUM: 4 };
export const KIND = { BYTES: 0, TEXT: 1, FILE: 2 };
const FIXED = 32;
const STANZA = 80;
const MAX_RECIPIENTS = 32;
const SIG_BLOCK = 128; // xPub 32 || edPub 32 || signature 64
const FLAG_SIGNED = 1;
const FLAG_DEFLATE = 2;
const FLAG_EXPIRY = 4;
const SHARE_PREFIX = 'gcshare1';
export const SCRYPT_DEFAULT = 17; // 128 MB
const SCRYPT_MIN = 10;
const SCRYPT_MAX = 20; // 1 GB: readers refuse more, so a header cannot exhaust memory
export const MAX_INFLATE = 256 * 1024 * 1024;
const ZERO_NONCE = new Uint8Array(12);

export const headerLength = (n) => FIXED + STANZA * n;

async function wrapFor(fileKey, recipient, fixedHeader) {
  const eph = await x25519Generate();
  const shared = await x25519Shared(eph.privatePkcs8, recipient.xPublic);
  const kek = await importAes(await hkdf(shared, concat(eph.publicRaw, recipient.xPublic), 'genome-cipher/v2/wrap', 256));
  const wrapped = await aesEncrypt(kek, ZERO_NONCE, fixedHeader, fileKey);
  return concat(eph.publicRaw, wrapped);
}

async function unwrapWith(stanza, identity, fixedHeader) {
  const ephPub = stanza.slice(0, 32);
  let shared;
  try {
    shared = await x25519Shared(identity.xPrivate, ephPub);
  } catch {
    return null;
  }
  const kek = await importAes(await hkdf(shared, concat(ephPub, identity.xPublic), 'genome-cipher/v2/wrap', 256));
  try {
    return await aesDecrypt(kek, ZERO_NONCE, fixedHeader, stanza.slice(32));
  } catch {
    return null;
  }
}

/** Parse the public header fields. `bytes` must start with a v2 header. */
export function parseHeader(bytes) {
  if (bytes.length < FIXED) throw new GenomeCipherError('FORMAT', 'Envelope header is truncated.');
  const version = bytes[0];
  if (version !== ENVELOPE_VERSION) throw new GenomeCipherError('FORMAT', `Unsupported format version ${version}.`);
  const mode = bytes[1];
  if (![MODE.PASSPHRASE, MODE.RECIPIENTS, MODE.SCRYPT, MODE.QUORUM].includes(mode)) throw new GenomeCipherError('FORMAT', 'Unknown encryption mode.');
  if (mode === MODE.QUORUM && bytes[2] < 2) throw new GenomeCipherError('FORMAT', 'Header has an invalid quorum threshold.');
  if (mode === MODE.SCRYPT && (bytes[2] < SCRYPT_MIN || bytes[2] > SCRYPT_MAX)) throw new GenomeCipherError('FORMAT', 'Header has an unsupported scrypt cost.');
  const n = mode === MODE.RECIPIENTS ? bytes[3] : 0;
  if (n > MAX_RECIPIENTS || (mode === MODE.RECIPIENTS && n === 0)) throw new GenomeCipherError('FORMAT', 'Invalid recipient count.');
  const len = headerLength(n);
  if (bytes.length < len) throw new GenomeCipherError('FORMAT', 'Envelope header is truncated.');
  return {
    version,
    mode: mode === MODE.RECIPIENTS ? 'recipients' : mode === MODE.QUORUM ? 'quorum' : 'passphrase',
    threshold: mode === MODE.QUORUM ? bytes[2] : undefined,
    kdf: mode === MODE.SCRYPT ? 'scrypt' : mode === MODE.PASSPHRASE ? 'pbkdf2' : null,
    iterations: mode === MODE.PASSPHRASE ? bytes[2] * 10_000 : undefined,
    scryptLogN: mode === MODE.SCRYPT ? bytes[2] : undefined,
    recipients: n,
    salt: bytes.slice(4, 20),
    nonce: bytes.slice(20, 32),
    length: len,
    bytes: bytes.slice(0, len),
  };
}

function buildFrame(kind, data, filename, pad, sigLen, compressed, expiresAt) {
  const name = utf8(filename || '');
  if (name.length > 255) throw new GenomeCipherError('INPUT', 'File name is longer than 255 bytes.');
  const ex = expiresAt === undefined ? 0 : 8;
  const body = 7 + name.length + ex + data.length;
  const len = body + sigLen;
  const total = pad > 1 ? Math.ceil(len / pad) * pad : len;
  const buf = randomBytes(total);
  buf[0] = kind;
  buf[1] = (sigLen ? FLAG_SIGNED : 0) | (compressed ? FLAG_DEFLATE : 0) | (ex ? FLAG_EXPIRY : 0);
  const dv = new DataView(buf.buffer);
  dv.setUint32(2, data.length);
  buf[6] = name.length;
  buf.set(name, 7);
  if (ex) dv.setBigUint64(7 + name.length, BigInt(expiresAt));
  buf.set(data, 7 + name.length + ex);
  return { buf, body };
}

/**
 * What a signature covers. "sig2" (2.2.1+) also covers the signer's X25519 key,
 * so nobody holding the message key can swap in a different encryption key
 * next to a genuine signature. "sig" is the older form, still verified.
 */
function sigMessage(header, frameBody, signerX) {
  return signerX
    ? concat(utf8('genome-cipher/v2/sig2'), header, frameBody, signerX)
    : concat(utf8('genome-cipher/v2/sig'), header, frameBody);
}

/**
 * Encrypt a payload.
 * @param {{kind:number, data:Uint8Array, filename?:string}} payload
 * @param {{passphrase?:string, recipients?:string[], signWith?:string, iterations?:number, pad?:number}} o
 * @returns {Promise<{header:Uint8Array, ciphertext:Uint8Array, structKey:CryptoKey}>}
 */
export async function seal(payload, o) {
  let salt = randomBytes(16);
  const nonce = randomBytes(12);
  let header;
  let bits;
  if (o.quorum) {
    // Prepared by createQuorum(): the file key is split into shares elsewhere.
    salt = o.quorum.salt;
    header = new Uint8Array(FIXED);
    header.set([ENVELOPE_VERSION, MODE.QUORUM, o.quorum.threshold, 0]);
    header.set(salt, 4);
    header.set(nonce, 20);
    bits = await hkdf(o.quorum.fileKey, salt, 'genome-cipher/v2/keys', 512);
  } else if (o.recipients && o.recipients.length) {
    if (o.recipients.length > MAX_RECIPIENTS) throw new GenomeCipherError('INPUT', `At most ${MAX_RECIPIENTS} recipients.`);
    const recips = [];
    for (const r of o.recipients) recips.push(await parsePublicKey(r));
    let total = recips.length;
    if (o.hideRecipientCount !== false) {
      total = 1;
      while (total < recips.length) total *= 2;
    }
    const fixed = new Uint8Array(FIXED);
    fixed.set([ENVELOPE_VERSION, MODE.RECIPIENTS, 0, total]);
    fixed.set(salt, 4);
    fixed.set(nonce, 20);
    const fileKey = randomBytes(32);
    const stanzas = [];
    for (const r of recips) stanzas.push(await wrapFor(fileKey, r, fixed));
    // Decoys: random stanzas, indistinguishable from real ones, so the
    // header shows only an upper bound on the number of recipients.
    while (stanzas.length < total) stanzas.push(randomBytes(STANZA));
    for (let i = stanzas.length - 1; i > 0; i--) {
      const j = randomBytes(1)[0] % (i + 1);
      [stanzas[i], stanzas[j]] = [stanzas[j], stanzas[i]];
    }
    header = concat(fixed, ...stanzas);
    bits = await hkdf(fileKey, salt, 'genome-cipher/v2/keys', 512);
  } else {
    if (typeof o.passphrase !== 'string' || !o.passphrase) {
      throw new GenomeCipherError('INPUT', 'A passphrase or at least one recipient is required.');
    }
    header = new Uint8Array(FIXED);
    header.set(salt, 4);
    header.set(nonce, 20);
    if (o.kdf === 'pbkdf2') {
      const units = Math.min(255, Math.max(1, Math.round((o.iterations ?? 600_000) / 10_000)));
      header.set([ENVELOPE_VERSION, MODE.PASSPHRASE, units, 0]);
      bits = await pbkdf2(o.passphrase, salt, units * 10_000, 512);
    } else {
      const logN = o.scryptLogN ?? SCRYPT_DEFAULT;
      if (!Number.isInteger(logN) || logN < SCRYPT_MIN || logN > SCRYPT_MAX) {
        throw new GenomeCipherError('INPUT', `scryptLogN must be an integer from ${SCRYPT_MIN} to ${SCRYPT_MAX}.`);
      }
      header.set([ENVELOPE_VERSION, MODE.SCRYPT, logN, 0]);
      bits = await scrypt(o.passphrase, salt, logN, 64);
    }
  }
  const { aesKey, structKey } = await splitKeys(bits);

  const signer = o.signWith ? (typeof o.signWith === 'string' ? parseIdentity(o.signWith) : o.signWith) : null;
  let data = payload.data;
  let compressed = false;
  if (o.compress !== false && data.length >= 64) {
    const z = await deflate(data);
    if (z.length < data.length) {
      data = z;
      compressed = true;
    }
  }
  const expiresAt = parseExpiry(o.expires);
  const { buf, body } = buildFrame(payload.kind, data, payload.filename, o.pad ?? 64, signer ? SIG_BLOCK : 0, compressed, expiresAt);
  if (signer) {
    const sig = await ed25519Sign(signer.edPrivate, sigMessage(header, buf.subarray(0, body), signer.xPublic));
    buf.set(concat(signer.xPublic, signer.edPublic, sig), body);
  }
  const ciphertext = await aesEncrypt(aesKey, nonce, header, buf);
  return { header, ciphertext, structKey };
}

/**
 * Derive keys for a parsed header. `creds` is {passphrase} or {identity}.
 * Returns {aesKey, structKey} or throws AUTH_FAILED.
 */
export async function unlock(h, creds) {
  if (h.mode === 'quorum') return unlockQuorum(h, creds);
  if (h.mode === 'passphrase') {
    if (typeof creds.passphrase !== 'string' || !creds.passphrase) {
      throw new GenomeCipherError('NEEDS_PASSPHRASE', 'This sequence is locked with a passphrase.');
    }
    if (h.kdf === 'scrypt') return splitKeys(await scrypt(creds.passphrase, h.salt, h.scryptLogN, 64));
    if (h.iterations < 10_000) throw new GenomeCipherError('FORMAT', 'Header has an invalid iteration count.');
    return splitKeys(await pbkdf2(creds.passphrase, h.salt, h.iterations, 512));
  }
  if (!creds.identity) throw new GenomeCipherError('NEEDS_IDENTITY', `This sequence is encrypted to ${h.recipients} public key(s). Provide your secret key.`);
  const id = typeof creds.identity === 'string' ? parseIdentity(creds.identity) : creds.identity;
  const fixed = h.bytes.slice(0, FIXED);
  for (let i = 0; i < h.recipients; i++) {
    const stanza = h.bytes.slice(FIXED + i * STANZA, FIXED + (i + 1) * STANZA);
    const fileKey = await unwrapWith(stanza, id, fixed);
    if (fileKey) return splitKeys(await hkdf(fileKey, h.salt, 'genome-cipher/v2/keys', 512));
  }
  throw new GenomeCipherError('AUTH_FAILED', 'This sequence was not encrypted to your key, or it was changed beyond repair.');
}

/** Decrypt, unframe and verify the signature, if any. */
export async function openPayload(h, aesKey, ciphertext) {
  if (ciphertext.length < 16) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  let buf;
  try {
    buf = await aesDecrypt(aesKey, h.nonce, h.bytes, ciphertext);
  } catch {
    throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  }
  if (buf.length < 7) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is too short.');
  const kind = buf[0];
  const flags = buf[1];
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const len = dv.getUint32(2);
  const nameLen = buf[6];
  const ex = flags & FLAG_EXPIRY ? 8 : 0;
  const body = 7 + nameLen + ex + len;
  const signed = !!(flags & FLAG_SIGNED);
  if (body + (signed ? SIG_BLOCK : 0) > buf.length) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is malformed.');
  const result = {
    kind: kind === KIND.TEXT ? 'text' : kind === KIND.FILE ? 'file' : 'bytes',
    bytes: buf.slice(7 + nameLen + ex, body),
    filename: nameLen ? new TextDecoder().decode(buf.subarray(7, 7 + nameLen)) : undefined,
    signature: null,
  };
  if (ex) {
    const seconds = Number(dv.getBigUint64(7 + nameLen));
    result.expiresAt = new Date(seconds * 1000).toISOString();
    result.expired = Date.now() > seconds * 1000;
  }
  if (flags & FLAG_DEFLATE) {
    try {
      result.bytes = await inflate(result.bytes, MAX_INFLATE);
    } catch {
      throw new GenomeCipherError('CORRUPT', 'Compressed payload could not be expanded (corrupt or over the 256 MB limit).');
    }
  }
  if (signed) {
    const blk = buf.subarray(body, body + SIG_BLOCK);
    const xPub = blk.slice(0, 32);
    const edPub = blk.slice(32, 64);
    const sigBytes = blk.slice(64);
    const frameBody = buf.subarray(0, body);
    let valid = await ed25519Verify(edPub, sigBytes, sigMessage(h.bytes, frameBody, xPub));
    let legacy = false;
    if (!valid && (await ed25519Verify(edPub, sigBytes, sigMessage(h.bytes, frameBody)))) {
      valid = true;
      legacy = true; // older signature: the encryption key shown beside it is not covered
    }
    result.signature = {
      valid,
      legacy,
      publicKey: await formatPublicKey(xPub, edPub),
      fingerprint: await fingerprint(xPub, edPub),
    };
  }
  if (result.kind === 'text') result.text = new TextDecoder().decode(result.bytes);
  return result;
}

/** Turn library input into a payload. */
export function toPayload(input, filename) {
  if (typeof input === 'string') return { kind: KIND.TEXT, data: utf8(input) };
  let data;
  if (input instanceof Uint8Array) data = input;
  else if (input instanceof ArrayBuffer) data = new Uint8Array(input);
  else if (ArrayBuffer.isView(input)) data = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  else throw new GenomeCipherError('INPUT', 'Input must be a string, Uint8Array or ArrayBuffer.');
  return filename ? { kind: KIND.FILE, data, filename } : { kind: KIND.BYTES, data };
}

/** Credentials object from decode options. */
export function credsFrom(keyOrOpts) {
  if (typeof keyOrOpts === 'string') {
    if (keyOrOpts.includes('GC-SECRET-1-')) return { identity: keyOrOpts };
    const tokens = keyOrOpts.trim().split(/\s+/);
    // Shares only if every token looks like one; otherwise it's a passphrase that happens to start that way.
    if (tokens.every((t) => t.startsWith(SHARE_PREFIX) && t.length === SHARE_PREFIX.length + 68)) return { shares: tokens };
    return { passphrase: keyOrOpts };
  }
  if (Array.isArray(keyOrOpts)) return { shares: keyOrOpts };
  return keyOrOpts || {};
}

// ------------------------------------------------------------------ expiry

/**
 * Normalise an expiry: a Date, an ISO date string, milliseconds since 1970,
 * or a relative duration such as "90m", "12h", "7d", "4w". Returns whole
 * seconds since 1970, or undefined.
 */
export function parseExpiry(v) {
  if (v === undefined || v === null || v === '') return undefined;
  let ms;
  if (v instanceof Date) ms = v.getTime();
  else if (typeof v === 'number') ms = v;
  else {
    const m = /^\s*(\d+)\s*(m|h|d|w)\s*$/i.exec(String(v));
    if (m) ms = Date.now() + Number(m[1]) * { m: 60e3, h: 3600e3, d: 86400e3, w: 604800e3 }[m[2].toLowerCase()];
    else ms = Date.parse(String(v));
  }
  if (!Number.isFinite(ms)) throw new GenomeCipherError('INPUT', `Could not read the expiry "${v}". Use a date like 2027-01-31 or a duration like 7d.`);
  if (ms <= Date.now()) throw new GenomeCipherError('INPUT', 'The expiry is in the past.');
  return Math.floor(ms / 1000);
}

// ------------------------------------------------------------------ quorum

async function shareCheck(fileKey) {
  return (await sha256(concat(utf8('genome-cipher/v2/quorum-check'), fileKey))).slice(0, 4);
}

/**
 * Prepare a k-of-n quorum: a fresh file key, split into n share strings.
 * Pass `quorum` to seal() and hand one share to each holder.
 */
export async function createQuorum(threshold, total) {
  if (!Number.isInteger(threshold) || !Number.isInteger(total) || threshold < 2 || total < threshold || total > 255) {
    throw new GenomeCipherError('INPUT', 'A quorum needs 2 ≤ threshold ≤ shares ≤ 255.');
  }
  const fileKey = randomBytes(32);
  const salt = randomBytes(16);
  const check = await shareCheck(fileKey);
  const shares = [];
  for (const sh of split(fileKey, threshold, total)) {
    const body = concat(salt.slice(0, 8), Uint8Array.of(sh.x, threshold, total), sh.y, check);
    shares.push(SHARE_PREFIX + toBase64Url(concat(body, (await sha256(body)).slice(0, 4))));
  }
  return { quorum: { threshold, fileKey, salt }, shares };
}

/** Parse a gcshare1… string. */
export async function parseShare(str) {
  const s = String(str).trim();
  if (!s.startsWith(SHARE_PREFIX)) throw new GenomeCipherError('KEY', `Not a Genome Cipher share: "${s.slice(0, 12)}…"`);
  let b;
  try {
    b = fromBase64Url(s.slice(SHARE_PREFIX.length));
  } catch {
    throw new GenomeCipherError('KEY', 'Share is not valid base64.');
  }
  if (b.length !== 51) throw new GenomeCipherError('KEY', 'Share has the wrong length.');
  if (!equalBytes((await sha256(b.slice(0, 47))).slice(0, 4), b.slice(47))) {
    throw new GenomeCipherError('KEY', 'Share checksum failed (typo or truncated?).');
  }
  return { id: b.slice(0, 8), x: b[8], threshold: b[9], total: b[10], y: b.slice(11, 43), check: b.slice(43, 47) };
}

async function unlockQuorum(h, creds) {
  const given = creds.shares || [];
  if (!given.length) throw new GenomeCipherError('NEEDS_SHARES', `This sequence needs ${h.threshold} shares to open.`);
  const byX = new Map();
  for (const str of given) {
    const sh = await parseShare(str);
    if (!equalBytes(sh.id, h.salt.slice(0, 8))) {
      throw new GenomeCipherError('KEY', `Share #${sh.x} belongs to a different message.`);
    }
    if (!byX.has(sh.x)) byX.set(sh.x, sh);
  }
  const shares = [...byX.values()];
  if (shares.length < h.threshold) {
    throw new GenomeCipherError('NEEDS_SHARES', `This sequence needs ${h.threshold} different shares; got ${shares.length}.`);
  }
  // The check value most shares agree on; then find k shares that reproduce it.
  const tally = new Map();
  for (const sh of shares) tally.set(sh.check.join(','), (tally.get(sh.check.join(',')) || 0) + 1);
  const check = [...tally].sort((a, b) => b[1] - a[1])[0][0];
  for (const pick of subsets(shares.length, h.threshold)) {
    const chosen = pick.map((i) => shares[i]);
    const fileKey = combine(chosen);
    if ((await shareCheck(fileKey)).join(',') === check) {
      const keys = await splitKeys(await hkdf(fileKey, h.salt, 'genome-cipher/v2/keys', 512));
      const used = new Set(chosen.map((c) => c.x));
      // Reported back through the creds object, which callers pass by reference.
      creds.quorumReport = {
        threshold: h.threshold,
        sharesGiven: shares.length,
        sharesUsed: [...used].sort((a, b) => a - b),
        badShares: shares.length > h.threshold ? await findBadShares(shares, fileKey, used) : [],
      };
      return keys;
    }
  }
  throw new GenomeCipherError('AUTH_FAILED', `No ${h.threshold} of these shares combine correctly. Some may be damaged or from another message.`);
}

/** Shares that are inconsistent with the recovered key. */
async function findBadShares(shares, fileKey, used) {
  const good = shares.filter((s) => used.has(s.x));
  const bad = [];
  for (const s of shares) {
    if (used.has(s.x)) continue;
    // A good share lies on the same polynomial: swapping it in must give the same key.
    const alt = combine([...good.slice(1), s]);
    if (!equalBytes(alt, fileKey)) bad.push(s.x);
  }
  return bad;
}
