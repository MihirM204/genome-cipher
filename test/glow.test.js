import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';

const FAST = { scryptLogN: 10 };

test('EGFP capacity is 29 message bytes', () => {
  const c = gc.glowCapacity('EGFP');
  assert.equal(c.aminoAcids, 239);
  assert.equal(c.messageBytes, 29);
});

test('the hidden message leaves the protein exactly unchanged', async () => {
  const r = await gc.hideInGene('Meet at the lab, 9pm', 'pw', FAST);
  assert.equal(gc.translate(r.sequence), gc.PROTEINS.EGFP.sequence);
  assert.ok(r.sequence.startsWith('ATG') && r.sequence.endsWith('TAA'));
  assert.equal((await gc.revealFromGene(r.sequence, 'pw', FAST)).text, 'Meet at the lab, 9pm');
  await assert.rejects(gc.revealFromGene(r.sequence, 'wrong', FAST), { code: 'AUTH_FAILED' });
});

test('works with any protein and is detected automatically', async () => {
  const insulin = 'MALWMRLLPLLALLALWGPDPAAAFVNQHLCGSHLVEALYLVCGERGFFYTPKTRREAEDLQVGQVELGGGPGAGSLQPLALEGSLQKRGIVEQCCTSICSLYQLENYCN';
  const r = await gc.encodeDetailed('hi', 'pw', { mode: 'glow', protein: insulin, ...FAST });
  assert.equal(gc.translate(r.sequence), insulin);
  assert.equal(gc.detectMode(r.sequence), 'glow');
  assert.equal(await gc.decode(r.sequence, { passphrase: 'pw', ...FAST }), 'hi');
});

test('still reveals glow messages made with PBKDF2', async () => {
  const old = await gc.hideInGene('legacy', 'pw', { kdf: 'pbkdf2', iterations: 10_000 });
  assert.equal((await gc.revealFromGene(old.sequence, 'pw', { scryptLogN: 10, iterations: 10_000 })).text, 'legacy');
});

test('the same message encodes differently every time', async () => {
  const a = await gc.hideInGene('same', 'pw', FAST);
  const b = await gc.hideInGene('same', 'pw', FAST);
  assert.notEqual(a.sequence, b.sequence);
});

test('refuses messages that do not fit', async () => {
  await assert.rejects(gc.hideInGene('x'.repeat(30), 'pw', FAST), { code: 'CAPACITY' });
  await assert.rejects(gc.hideInGene('x', 'pw', { protein: 'MKV', ...FAST }), { code: 'CAPACITY' });
  await assert.rejects(gc.hideInGene('x', 'pw', { protein: 'MKVZ', ...FAST }), { code: 'INPUT' });
});

test('every codon in a glowing gene is a real synonym (no stray stops)', async () => {
  const r = await gc.hideInGene('check', 'pw', FAST);
  const s = r.sequence;
  for (let i = 0; i < s.length - 3; i += 3) assert.notEqual(gc.CODON_TO_AA.get(s.slice(i, i + 3)), '*');
});
