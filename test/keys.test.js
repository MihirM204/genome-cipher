import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';

const alice = await gc.generateIdentity();
const bob = await gc.generateIdentity();
const eve = await gc.generateIdentity();

test('identities have checksummed public keys and DNA fingerprints', async () => {
  assert.match(alice.publicKey, /^gcpub1[A-Za-z0-9_-]{91}$/);
  assert.match(alice.secret, /^GC-SECRET-1-/);
  assert.match(alice.fingerprint, /^[ACGT]{6}(-[ACGT]{6}){3}$/);
  assert.equal(await gc.publicKeyOf(alice.secret), alice.publicKey);
  const typo = alice.publicKey.slice(0, 20) + (alice.publicKey[20] === 'A' ? 'B' : 'A') + alice.publicKey.slice(21);
  await assert.rejects(gc.parsePublicKey(typo), { code: 'KEY' });
});

test('encrypts to several recipients; each can read it, others cannot', async () => {
  const seq = await gc.encode('quarterly numbers', null, { recipients: [alice.publicKey, bob.publicKey] });
  assert.equal(await gc.decode(seq, alice.secret), 'quarterly numbers');
  assert.equal(await gc.decode(seq, bob.secret), 'quarterly numbers');
  await assert.rejects(gc.decode(seq, eve.secret), { code: 'AUTH_FAILED' });
  await assert.rejects(gc.decode(seq, 'a passphrase'), { code: 'NEEDS_IDENTITY' });
  const info = gc.inspect(seq);
  assert.equal(info.encryption, 'recipients');
  assert.equal(info.recipientsAtMost, 2);
});

test('decoy stanzas hide the exact recipient count', async () => {
  const ids = await Promise.all([1, 2, 3].map(() => gc.generateIdentity()));
  const seq = await gc.encode('three of us', null, { recipients: ids.map((i) => i.publicKey) });
  assert.equal(gc.inspect(seq).recipientsAtMost, 4);
  for (const i of ids) assert.equal(await gc.decode(seq, i.secret), 'three of us');
  const exact = await gc.encode('x', null, { recipients: ids.map((i) => i.publicKey), hideRecipientCount: false });
  assert.equal(gc.inspect(exact).recipientsAtMost, 3);
});

test('signatures identify the sender and survive mutations', async () => {
  const r = await gc.encodeDetailed('signed by alice', null, { recipients: [bob.publicKey], signWith: alice.secret });
  const damaged = gc.mutate(r.raw, { count: 4 }).sequence;
  const d = await gc.decodeDetailed(damaged, bob.secret);
  assert.equal(d.text, 'signed by alice');
  assert.equal(d.signature.valid, true);
  assert.equal(d.signature.publicKey, alice.publicKey);
  assert.equal(d.signature.fingerprint, alice.fingerprint);
});

test('passphrase mode can be signed too; unsigned messages report no signature', async () => {
  const s = await gc.decodeDetailed(await gc.encode('hi', 'pw', { scryptLogN: 10, signWith: bob.secret }), 'pw');
  assert.equal(s.signature.valid, true);
  assert.equal(s.signature.publicKey, bob.publicKey);
  const u = await gc.decodeDetailed(await gc.encode('hi', 'pw', { scryptLogN: 10 }), 'pw');
  assert.equal(u.signature, null);
});

test('rejects malformed keys', async () => {
  await assert.rejects(gc.encode('x', null, { recipients: ['gcpub1nope'] }), { code: 'KEY' });
  await assert.rejects(gc.decode(await gc.encode('x', null, { recipients: [bob.publicKey] }), 'GC-SECRET-1-AAAA'), { code: 'KEY' });
});
