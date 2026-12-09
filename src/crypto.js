// Thin wrappers over the Web Crypto API (browsers and Node 18+).

const subtle = () => {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('Web Crypto API is not available in this environment');
  return c.subtle;
};

import { scryptAsync } from '@noble/hashes/scrypt';

const enc = new TextEncoder();
export const utf8 = (s) => enc.encode(s);

/** scrypt (r = 8, p = 1) → raw bytes. Memory use is 128 · 2^logN · 8 bytes. */
export async function scrypt(passphrase, salt, logN, bytes) {
  const pw = enc.encode(String(passphrase).normalize('NFC'));
  return scryptAsync(pw, salt, { N: 2 ** logN, r: 8, p: 1, dkLen: bytes, maxmem: 2 ** 31 });
}

/** Compress with raw DEFLATE (CompressionStream, in browsers and Node 18+). */
export async function deflate(data) {
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** Decompress raw DEFLATE, refusing to produce more than maxBytes. */
export async function inflate(data, maxBytes) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const parts = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error('decompressed data exceeds the size limit');
    }
    parts.push(value);
  }
  return concat(...parts);
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

/** Cryptographically secure random bytes. */
export function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle().digest('SHA-256', bytes));
}

/** PBKDF2-HMAC-SHA256 → raw bits. */
export async function pbkdf2(passphrase, salt, iterations, bits) {
  const pw = enc.encode(String(passphrase).normalize('NFC'));
  const base = await subtle().importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, bits));
}

/** HKDF-SHA256 → raw bits. */
export async function hkdf(ikm, salt, info, bits) {
  const base = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(
    await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, base, bits)
  );
}

/** Split 64 bytes into the AES-256 key and the HMAC "structure key". */
export async function splitKeys(bits) {
  const aesKey = await subtle().importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const structKey = await subtle().importKey('raw', bits.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return { aesKey, structKey };
}

/** v1 key derivation: PBKDF2 → 64 bytes → AES key + structure key. */
export async function deriveKeys(passphrase, salt, iterations) {
  return splitKeys(await pbkdf2(passphrase, salt, iterations, 512));
}

export async function importAes(raw) {
  return subtle().importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function aesEncrypt(key, nonce, aad, plaintext, tagLength = 128) {
  const p = { name: 'AES-GCM', iv: nonce, tagLength };
  if (aad) p.additionalData = aad;
  return new Uint8Array(await subtle().encrypt(p, key, plaintext));
}

export async function aesDecrypt(key, nonce, aad, ciphertext, tagLength = 128) {
  const p = { name: 'AES-GCM', iv: nonce, tagLength };
  if (aad) p.additionalData = aad;
  return new Uint8Array(await subtle().decrypt(p, key, ciphertext));
}

/** Deterministic keyed byte stream: HMAC-SHA256(key, label || counter). */
export async function keyedStream(structKey, label, n) {
  const out = new Uint8Array(Math.ceil(n / 32) * 32);
  const lab = enc.encode(label);
  const parts = [];
  for (let c = 0; c < out.length / 32; c++) {
    const m = new Uint8Array(lab.length + 4);
    m.set(lab);
    new DataView(m.buffer).setUint32(lab.length, c);
    parts.push(subtle().sign('HMAC', structKey, m));
  }
  (await Promise.all(parts)).forEach((s, c) => out.set(new Uint8Array(s), c * 32));
  return out.subarray(0, n);
}

// ------------------------------------------------------------ X25519 / Ed25519

export async function x25519Generate() {
  const kp = await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return {
    privatePkcs8: new Uint8Array(await subtle().exportKey('pkcs8', kp.privateKey)),
    publicRaw: new Uint8Array(await subtle().exportKey('raw', kp.publicKey)),
  };
}

export async function ed25519Generate() {
  const kp = await subtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  return {
    privatePkcs8: new Uint8Array(await subtle().exportKey('pkcs8', kp.privateKey)),
    publicRaw: new Uint8Array(await subtle().exportKey('raw', kp.publicKey)),
  };
}

/** X25519 shared secret between our PKCS#8 private key and their raw public key. */
export async function x25519Shared(privatePkcs8, peerPublicRaw) {
  const priv = await subtle().importKey('pkcs8', privatePkcs8, { name: 'X25519' }, false, ['deriveBits']);
  const pub = await subtle().importKey('raw', peerPublicRaw, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: pub }, priv, 256));
  if (shared.every((b) => b === 0)) throw new Error('Invalid public key');
  return shared;
}

export async function ed25519Sign(privatePkcs8, message) {
  const k = await subtle().importKey('pkcs8', privatePkcs8, { name: 'Ed25519' }, false, ['sign']);
  return new Uint8Array(await subtle().sign({ name: 'Ed25519' }, k, message));
}

export async function ed25519Verify(publicRaw, signature, message) {
  const k = await subtle().importKey('raw', publicRaw, { name: 'Ed25519' }, false, ['verify']);
  return subtle().verify({ name: 'Ed25519' }, k, signature, message);
}

// ------------------------------------------------------------ encodings

export function toBase64Url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '==='.slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
