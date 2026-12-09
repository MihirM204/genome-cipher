// Regression tests for problems found during the 2.2 re-verification.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as gc from '../src/index.js';
import { seal, parseHeader, unlock, openPayload, toPayload } from '../src/envelope.js';
import { aesDecrypt, aesEncrypt } from '../src/crypto.js';

test('a co-recipient cannot swap the encryption key shown next to a genuine signature', async () => {
  const alice = await gc.generateIdentity();
  const bob = await gc.generateIdentity();
  const mallory = await gc.generateIdentity();
  const { header, ciphertext } = await seal(toPayload('reply to me'), {
    recipients: [bob.publicKey, mallory.publicKey],
    signWith: alice.secret,
  });
  const h = parseHeader(header);
  // Mallory, a legitimate recipient, opens the frame and puts her own X25519 key in the signature block.
  const { aesKey } = await unlock(h, { identity: mallory.secret });
  const frame = await aesDecrypt(aesKey, h.nonce, h.bytes, ciphertext);
  const malloryX = (await gc.parsePublicKey(mallory.publicKey)).xPublic;
  const body = 7 + frame[6] + new DataView(frame.buffer).getUint32(2);
  frame.set(malloryX, body);
  const forged = await aesEncrypt(aesKey, h.nonce, h.bytes, frame);
  // Bob opens the forged message: the signature must not verify.
  const { aesKey: bobKey } = await unlock(h, { identity: bob.secret });
  const r = await openPayload(h, bobKey, forged);
  assert.equal(r.signature.valid, false);
  // The untouched message verifies, with the current (non-legacy) signature format.
  const ok = await openPayload(h, bobKey, ciphertext);
  assert.equal(ok.signature.valid, true);
  assert.equal(ok.signature.legacy, false);
  assert.equal(ok.signature.publicKey, alice.publicKey);
});

test('signatures made before 2.2.1 still verify, flagged as legacy', async () => {
  const { vectors } = JSON.parse(readFileSync(new URL('./vectors/legacy.json', import.meta.url)));
  const v = vectors.find((x) => x.signer);
  const d = await gc.decodeDetailed(v.sequence, v.key);
  assert.equal(d.signature.valid, true);
  assert.equal(d.signature.legacy, true);
});

test('the exported decodePool enforces expiry like decode does', async () => {
  const s = await gc.encode('stale', 'pw', { scryptLogN: 10, mode: 'pool', expires: Date.now() + 800 });
  await new Promise((r) => setTimeout(r, 1200));
  await assert.rejects(gc.decodePool(s, 'pw'), { code: 'EXPIRED' });
  assert.equal((await gc.decodePool(s, { passphrase: 'pw', allowExpired: true })).text, 'stale');
  assert.equal((await gc.decodePool(gc.parseRecords(s), { passphrase: 'pw', allowExpired: true })).text, 'stale');
});

test('a passphrase that starts with "gcshare1" is still a passphrase', async () => {
  const pass = 'gcshare1 is how my passphrase begins';
  const s = await gc.encode('ok', pass, { scryptLogN: 10 });
  assert.equal(await gc.decode(s, pass), 'ok');
  const q = await gc.encodeDetailed('q', null, { quorum: { threshold: 2, shares: 2 } });
  assert.equal(await gc.decode(q.sequence, q.shares.join('\n')), 'q');
});
