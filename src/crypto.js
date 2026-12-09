// Thin wrappers over the Web Crypto API (browsers and Node 18+).

const subtle = () => {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('Web Crypto API is not available in this environment');
  return c.subtle;
};

const enc = new TextEncoder();

/** Cryptographically secure random bytes. */
export function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

/**
 * Stretch the passphrase with PBKDF2-HMAC-SHA256 into 64 bytes:
 * the first 32 are the AES-256 key, the last 32 the "structure key"
 * that drives the gene layout and the keyed genetic code.
 */
export async function deriveKeys(passphrase, salt, iterations) {
  const pw = enc.encode(String(passphrase).normalize('NFC'));
  const base = await subtle().importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(
    await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 512)
  );
  const aesKey = await subtle().importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const structKey = await subtle().importKey(
    'raw',
    bits.slice(32, 64),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return { aesKey, structKey };
}

export async function aesEncrypt(key, nonce, aad, plaintext) {
  return new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, plaintext));
}

export async function aesDecrypt(key, nonce, aad, ciphertext) {
  return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key, ciphertext));
}

/** Deterministic keyed byte stream: HMAC-SHA256(key, label || counter). */
export async function keyedStream(structKey, label, n) {
  const out = new Uint8Array(Math.ceil(n / 32) * 32);
  const lab = enc.encode(label);
  const msg = new Uint8Array(lab.length + 4);
  msg.set(lab);
  const blocks = out.length / 32;
  const parts = [];
  for (let c = 0; c < blocks; c++) {
    const m = msg.slice();
    new DataView(m.buffer).setUint32(lab.length, c);
    parts.push(subtle().sign('HMAC', structKey, m));
  }
  const sigs = await Promise.all(parts);
  sigs.forEach((s, c) => out.set(new Uint8Array(s), c * 32));
  return out.subarray(0, n);
}
