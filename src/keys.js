// Identities: an X25519 key (to receive) plus an Ed25519 key (to sign).
//
//   public  gcpub1<base64url(xPub 32 || edPub 32 || sha256(...)[0..4])>
//   secret  GC-SECRET-1-<base64url(xPkcs8 48 || edPkcs8 48 || xPub 32 || edPub 32)>

import {
  x25519Generate,
  ed25519Generate,
  sha256,
  toBase64Url,
  fromBase64Url,
  concat,
  equalBytes,
} from './crypto.js';
import { GenomeCipherError } from './errors.js';

const PUB_PREFIX = 'gcpub1';
const SECRET_PREFIX = 'GC-SECRET-1-';

/** Create a new identity. Keep `secret` private; share `publicKey`. */
export async function generateIdentity() {
  const x = await x25519Generate();
  const ed = await ed25519Generate();
  const identity = {
    xPrivate: x.privatePkcs8,
    edPrivate: ed.privatePkcs8,
    xPublic: x.publicRaw,
    edPublic: ed.publicRaw,
  };
  return {
    secret: SECRET_PREFIX + toBase64Url(concat(identity.xPrivate, identity.edPrivate, identity.xPublic, identity.edPublic)),
    publicKey: await formatPublicKey(identity.xPublic, identity.edPublic),
    fingerprint: await fingerprint(identity.xPublic, identity.edPublic),
  };
}

/** Parse a secret identity string (whitespace and comment lines are ignored). */
export function parseIdentity(secret) {
  const line = String(secret)
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.startsWith(SECRET_PREFIX));
  if (!line) throw new GenomeCipherError('KEY', 'Not a Genome Cipher secret key (expected GC-SECRET-1-…).');
  let b;
  try {
    b = fromBase64Url(line.slice(SECRET_PREFIX.length));
  } catch {
    throw new GenomeCipherError('KEY', 'Secret key is not valid base64.');
  }
  if (b.length !== 160) throw new GenomeCipherError('KEY', 'Secret key has the wrong length.');
  return { xPrivate: b.slice(0, 48), edPrivate: b.slice(48, 96), xPublic: b.slice(96, 128), edPublic: b.slice(128, 160) };
}

export async function formatPublicKey(xPublic, edPublic) {
  const body = concat(xPublic, edPublic);
  const check = (await sha256(body)).slice(0, 4);
  return PUB_PREFIX + toBase64Url(concat(body, check));
}

/** Parse a gcpub1… public key, checking its built-in checksum. */
export async function parsePublicKey(str) {
  const s = String(str).trim();
  if (!s.startsWith(PUB_PREFIX)) throw new GenomeCipherError('KEY', `Not a Genome Cipher public key: "${s.slice(0, 12)}…"`);
  let b;
  try {
    b = fromBase64Url(s.slice(PUB_PREFIX.length));
  } catch {
    throw new GenomeCipherError('KEY', 'Public key is not valid base64.');
  }
  if (b.length !== 68) throw new GenomeCipherError('KEY', 'Public key has the wrong length.');
  const body = b.slice(0, 64);
  if (!equalBytes((await sha256(body)).slice(0, 4), b.slice(64))) {
    throw new GenomeCipherError('KEY', 'Public key checksum failed (typo or truncated?).');
  }
  return { xPublic: body.slice(0, 32), edPublic: body.slice(32, 64) };
}

/** Public key of a secret identity. */
export async function publicKeyOf(secret) {
  const id = typeof secret === 'string' ? parseIdentity(secret) : secret;
  return formatPublicKey(id.xPublic, id.edPublic);
}

/** A short, human-checkable fingerprint, written as 24 bases. */
export async function fingerprint(xPublic, edPublic) {
  const h = await sha256(concat(xPublic, edPublic));
  let out = '';
  for (let i = 0; i < 6; i++) for (let s = 6; s >= 0; s -= 2) out += 'ACGT'[(h[i] >> s) & 3];
  return out.match(/.{6}/g).join('-');
}
