import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';
import { split, combine, subsets } from '../src/shamir.js';
import { toBase64Url } from '../src/crypto.js';

const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

test('Shamir: every k-subset rebuilds the secret; k − 1 shares do not', () => {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  for (const [k, n] of [[2, 2], [2, 5], [3, 5], [5, 7]]) {
    const shares = split(secret, k, n);
    for (const pick of subsets(n, k)) assert.ok(eq(combine(pick.map((i) => shares[i])), secret), `${k} of ${n}`);
    assert.ok(!eq(combine(shares.slice(0, k - 1)), secret));
  }
  assert.throws(() => split(secret, 1, 3));
  assert.throws(() => split(secret, 4, 3));
});

test('quorum: any 3 of 5 shares open the message, in any order and either mode', async () => {
  for (const mode of ['gene', 'pool']) {
    const r = await gc.encodeDetailed('shared secret', null, { mode, quorum: { threshold: 3, shares: 5 } });
    assert.equal(r.shares.length, 5);
    assert.equal(await gc.decode(r.sequence, { shares: [r.shares[4], r.shares[0], r.shares[2]] }), 'shared secret');
    assert.equal(await gc.decode(r.sequence, r.shares.slice(1, 4).join('\n')), 'shared secret');
  }
});

test('quorum: too few shares, foreign shares and typos are refused clearly', async () => {
  const r = await gc.encodeDetailed('x', null, { quorum: { threshold: 3, shares: 5 } });
  const other = await gc.encodeDetailed('y', null, { quorum: { threshold: 3, shares: 5 } });
  await assert.rejects(gc.decode(r.sequence, { shares: r.shares.slice(0, 2) }), { code: 'NEEDS_SHARES' });
  await assert.rejects(gc.decode(r.sequence, { shares: [r.shares[0], r.shares[0], r.shares[1]] }), { code: 'NEEDS_SHARES' });
  await assert.rejects(gc.decode(r.sequence, { shares: [...r.shares.slice(0, 2), other.shares[2]] }), { code: 'KEY' });
  const typo = r.shares[0].slice(0, 20) + (r.shares[0][20] === 'A' ? 'B' : 'A') + r.shares[0].slice(21);
  await assert.rejects(gc.decode(r.sequence, { shares: [typo, ...r.shares.slice(1, 3)] }), { code: 'KEY' });
  await assert.rejects(gc.decode(r.sequence, 'a passphrase'), { code: 'NEEDS_SHARES' });
  assert.equal(gc.inspect(r.sequence).encryption, 'quorum');
  await assert.rejects(gc.encode('x', null, { quorum: { threshold: 2, shares: 3 } }), { code: 'INPUT' });
  await assert.rejects(gc.encodeDetailed('x', 'pw', { quorum: { threshold: 2, shares: 3 } }), { code: 'INPUT' });
});

test('quorum: a forged share is identified and outvoted', async () => {
  const r = await gc.encodeDetailed('robust', null, { quorum: { threshold: 3, shares: 5 } });
  const sh = await gc.parseShare(r.shares[1]);
  const body = new Uint8Array([...sh.id, sh.x, sh.threshold, sh.total, ...sh.y.map((b) => b ^ 0x2a), ...sh.check]);
  const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', body)).slice(0, 4);
  const forged = 'gcshare1' + toBase64Url(new Uint8Array([...body, ...sum]));
  const d = await gc.decodeDetailed(r.sequence, { shares: [r.shares[0], forged, r.shares[2], r.shares[3]] });
  assert.equal(d.text, 'robust');
  assert.deepEqual(d.quorum.badShares, [2]);
  assert.ok(!d.quorum.sharesUsed.includes(2));
});

test('expiry: carried inside the encryption, covered by the signature, enforced by default', async () => {
  const bob = await gc.generateIdentity();
  const r = await gc.encodeDetailed('fresh', 'pw', { scryptLogN: 10, expires: '7d', signWith: bob.secret });
  const d = await gc.decodeDetailed(r.sequence, 'pw');
  assert.equal(d.expired, false);
  assert.ok(Math.abs(Date.parse(d.expiresAt) - (Date.now() + 7 * 86400e3)) < 5000);
  assert.equal(d.signature.valid, true);

  const soon = await gc.encodeDetailed('stale', 'pw', { scryptLogN: 10, expires: Date.now() + 1200 });
  await new Promise((r) => setTimeout(r, 1600));
  await assert.rejects(gc.decode(soon.sequence, 'pw'), { code: 'EXPIRED' });
  assert.equal(await gc.decode(soon.sequence, { passphrase: 'pw', allowExpired: true }), 'stale');

  await assert.rejects(gc.encode('x', 'pw', { expires: '2001-01-01' }), { code: 'INPUT' });
  await assert.rejects(gc.encode('x', 'pw', { expires: 'someday' }), { code: 'INPUT' });
  await assert.rejects(gc.encode('x', 'pw', { mode: 'glow', expires: '7d' }), { code: 'INPUT' });
  const none = await gc.decodeDetailed(await gc.encode('x', 'pw', { scryptLogN: 10 }), 'pw');
  assert.equal(none.expiresAt, undefined);
});

test('fingerprint glyphs: deterministic, distinct, long enough to compare', async () => {
  const a = await gc.generateIdentity();
  const b = await gc.generateIdentity();
  assert.equal(await gc.fingerprintGlyph(a.publicKey), await gc.fingerprintGlyph(a.publicKey));
  assert.notEqual(await gc.fingerprintGlyph(a.publicKey), await gc.fingerprintGlyph(b.publicKey));
  assert.match(await gc.fingerprintGlyph(a.publicKey), /^<svg[^>]+>.*<\/svg>$/s);
  const art = await gc.fingerprintArt(a.publicKey);
  assert.ok(art.includes('S') && art.includes('E'));
  for (let i = 0; i < 50; i++) {
    const path = await gc.glyphPath((await gc.generateIdentity()).publicKey);
    assert.ok(path.length >= 30, `chain of ${path.length}`);
    assert.equal(new Set(path.map((p) => `${p.x},${p.y}`)).size, path.length, 'self-avoiding');
  }
});
