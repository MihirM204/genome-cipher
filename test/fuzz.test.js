// Robustness: whatever the input, decoding must either succeed or throw a
// GenomeCipherError with a code. No TypeError, RangeError, hang or crash.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';

const FAST = { scryptLogN: 10 };
const ROUNDS = Number(process.env.FUZZ_ROUNDS || 150);

let state = 0x1234567;
const rnd = () => {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return (state >>> 0) / 4294967296;
};
const pick = (n) => Math.floor(rnd() * n);
const randomDna = (n) => Array.from({ length: n }, () => 'ACGT'[pick(4)]).join('');

function damage(seq) {
  const s = seq.split('');
  switch (pick(7)) {
    case 0: // truncate
      return seq.slice(0, pick(seq.length));
    case 1: // many substitutions
      for (let i = 0; i < 1 + pick(200); i++) s[pick(s.length)] = 'ACGT'[pick(4)];
      return s.join('');
    case 2: // insertion
      return seq.slice(0, pick(seq.length)) + randomDna(1 + pick(5)) + seq.slice(pick(seq.length));
    case 3: // deletion
      s.splice(pick(s.length), 1 + pick(10));
      return s.join('');
    case 4: // shuffle a region
      return seq.slice(0, 100) + randomDna(seq.length - 100);
    case 5: // random tail
      return seq + randomDna(pick(300));
    default: // reverse complement
      return gc.reverseComplement(seq);
  }
}

async function expectCleanResult(input, key) {
  try {
    await gc.decodeDetailed(input, key);
  } catch (e) {
    assert.ok(e instanceof gc.GenomeCipherError, `unexpected ${e?.name}: ${e?.message}`);
    assert.ok(e.code, 'error has a code');
  }
}

test('decoding damaged genes, glowing genes and pools never crashes', async () => {
  const bob = await gc.generateIdentity();
  const samples = [
    [await gc.encode('fuzz me '.repeat(20), 'pw', FAST), 'pw'],
    [await gc.encode('for bob', null, { recipients: [bob.publicKey], signWith: bob.secret }), bob.secret],
    [await gc.encode('glow fuzz', 'pw', { mode: 'glow', ...FAST }), { passphrase: 'pw', ...FAST }],
    [await gc.encode('pool fuzz', 'pw', { mode: 'pool', ...FAST }), 'pw'],
  ];
  for (let r = 0; r < ROUNDS; r++) {
    const [seq, key] = samples[r % samples.length];
    await expectCleanResult(damage(seq), key);
  }
});

test('random and malformed input never crashes', async () => {
  const junk = [
    '',
    '>',
    '>header only\n',
    '@\n\n+\n',
    'ACGT',
    'GCCGCCACCATG',
    'GCCGCCACCATG' + 'A'.repeat(300) + 'TAAAATAAA' + 'A'.repeat(12),
    'ATG' + 'GCT'.repeat(100) + 'TAA',
    'NNNN',
    '🧬'.repeat(10),
    'acgt\u0000acgt',
  ];
  for (let r = 0; r < ROUNDS; r++) junk.push(randomDna(pick(3000)));
  for (let r = 0; r < 20; r++) junk.push(Array.from({ length: 1 + pick(20) }, () => '>x\n' + randomDna(150 + pick(60))).join('\n'));
  for (const input of junk) {
    await expectCleanResult(input, 'pw');
    await expectCleanResult(input, 'GC-SECRET-1-AAAA');
    try {
      gc.inspect(input);
      gc.detectMode(input);
    } catch (e) {
      assert.ok(e instanceof gc.GenomeCipherError, `inspect threw ${e?.name}: ${e?.message}`);
    }
  }
});

test('a hostile header cannot demand huge scrypt memory', async () => {
  // Version 2, mode 3 (scrypt), logN 30 → must be refused before any work.
  const { parseHeader } = await import('../src/envelope.js');
  const h = new Uint8Array(32);
  h.set([2, 3, 30, 0]);
  assert.throws(() => parseHeader(h), { code: 'FORMAT' });
});
