// The v2 envelope: a byte-level container shared by every DNA renderer
// (gene, oligo pool). It handles passphrase or public-key encryption,
// optional signatures, framing and padding.
//
// header (public, also the AES-GCM associated data):
//   0      version = 2
//   1      mode: 1 = passphrase (PBKDF2), 2 = recipients, 3 = passphrase (scrypt)
//   2      mode 1: PBKDF2 iterations / 10,000; mode 3: scrypt log2(N); else 0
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
} from './crypto.js';
import { parseIdentity, parsePublicKey, formatPublicKey, fingerprint } from './keys.js';
import { GenomeCipherError, AUTH_MESSAGE } from './errors.js';

export const ENVELOPE_VERSION = 2;
export const MODE = { PASSPHRASE: 1, RECIPIENTS: 2, SCRYPT: 3 };
export const KIND = { BYTES: 0, TEXT: 1, FILE: 2 };
const FIXED = 32;
const STANZA = 80;
const MAX_RECIPIENTS = 32;
const SIG_BLOCK = 128; // xPub 32 || edPub 32 || signature 64
const FLAG_SIGNED = 1;
const FLAG_DEFLATE = 2;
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
  if (mode !== MODE.PASSPHRASE && mode !== MODE.RECIPIENTS && mode !== MODE.SCRYPT) throw new GenomeCipherError('FORMAT', 'Unknown encryption mode.');
  if (mode === MODE.SCRYPT && (bytes[2] < SCRYPT_MIN || bytes[2] > SCRYPT_MAX)) throw new GenomeCipherError('FORMAT', 'Header has an unsupported scrypt cost.');
  const n = mode === MODE.RECIPIENTS ? bytes[3] : 0;
  if (n > MAX_RECIPIENTS || (mode === MODE.RECIPIENTS && n === 0)) throw new GenomeCipherError('FORMAT', 'Invalid recipient count.');
  const len = headerLength(n);
  if (bytes.length < len) throw new GenomeCipherError('FORMAT', 'Envelope header is truncated.');
  return {
    version,
    mode: mode === MODE.RECIPIENTS ? 'recipients' : 'passphrase',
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

function buildFrame(kind, data, filename, pad, sigLen, compressed) {
  const name = utf8(filename || '');
  if (name.length > 255) throw new GenomeCipherError('INPUT', 'File name is longer than 255 bytes.');
  const body = 7 + name.length + data.length;
  const len = body + sigLen;
  const total = pad > 1 ? Math.ceil(len / pad) * pad : len;
  const buf = randomBytes(total);
  buf[0] = kind;
  buf[1] = (sigLen ? FLAG_SIGNED : 0) | (compressed ? FLAG_DEFLATE : 0);
  new DataView(buf.buffer).setUint32(2, data.length);
  buf[6] = name.length;
  buf.set(name, 7);
  buf.set(data, 7 + name.length);
  return { buf, body };
}

function sigMessage(header, frameBody) {
  return concat(utf8('genome-cipher/v2/sig'), header, frameBody);
}

/**
 * Encrypt a payload.
 * @param {{kind:number, data:Uint8Array, filename?:string}} payload
 * @param {{passphrase?:string, recipients?:string[], signWith?:string, iterations?:number, pad?:number}} o
 * @returns {Promise<{header:Uint8Array, ciphertext:Uint8Array, structKey:CryptoKey}>}
 */
export async function seal(payload, o) {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  let header;
  let bits;
  if (o.recipients && o.recipients.length) {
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
  const { buf, body } = buildFrame(payload.kind, data, payload.filename, o.pad ?? 64, signer ? SIG_BLOCK : 0, compressed);
  if (signer) {
    const sig = await ed25519Sign(signer.edPrivate, sigMessage(header, buf.subarray(0, body)));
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
  const len = new DataView(buf.buffer, buf.byteOffset).getUint32(2);
  const nameLen = buf[6];
  const body = 7 + nameLen + len;
  const signed = !!(flags & FLAG_SIGNED);
  if (body + (signed ? SIG_BLOCK : 0) > buf.length) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is malformed.');
  const result = {
    kind: kind === KIND.TEXT ? 'text' : kind === KIND.FILE ? 'file' : 'bytes',
    bytes: buf.slice(7 + nameLen, body),
    filename: nameLen ? new TextDecoder().decode(buf.subarray(7, 7 + nameLen)) : undefined,
    signature: null,
  };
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
    const valid = await ed25519Verify(edPub, blk.slice(64), sigMessage(h.bytes, buf.subarray(0, body)));
    result.signature = {
      valid,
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
    return keyOrOpts.includes('GC-SECRET-1-') ? { identity: keyOrOpts } : { passphrase: keyOrOpts };
  }
  return keyOrOpts || {};
}
