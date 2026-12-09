import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';
import { CODON_TO_AA, AA_TO_CODONS } from '../src/code.js';

const KEY = 'mycelium-42';
const FAST = { iterations: 10_000 }; // keep tests quick; default is 600k

const exonText = (raw, segments) =>
  segments.filter((s) => s.type === 'exon').map((s) => raw.slice(s.start, s.end)).join('').toUpperCase();

test('round-trips text, including Unicode and empty strings', async () => {
  for (const msg of ['The eagle flies at midnight', '', 'नमस्ते 🌻 ünïcødé', 'x'.repeat(5000)]) {
    const seq = await gc.encode(msg, KEY, FAST);
    assert.equal(await gc.decode(seq, KEY), msg);
  }
});

test('round-trips binary data and file names', async () => {
  const bytes = new Uint8Array(3000).map((_, i) => (i * 37) & 255);
  const raw = await gc.encode(bytes, KEY, FAST);
  assert.deepEqual(await gc.decodeBytes(raw, KEY), bytes);

  const file = await gc.encode(bytes, KEY, { ...FAST, filename: 'photo.png' });
  const d = await gc.decodeDetailed(file, KEY);
  assert.equal(d.kind, 'file');
  assert.equal(d.filename, 'photo.png');
  assert.deepEqual(d.bytes, bytes);
});

test('rejects a wrong passphrase', async () => {
  const seq = await gc.encode('secret', KEY, FAST);
  await assert.rejects(gc.decode(seq, 'mycelium-43'), { code: 'AUTH_FAILED' });
});

test('detects tampering when error correction is off', async () => {
  const r = await gc.encodeDetailed('tamper with me', KEY, { ...FAST, ecc: 0 });
  const exon = r.segments.find((s) => s.type === 'exon');
  const codonAt = exon.start + 3 * 5;
  const codon = r.raw.slice(codonAt, codonAt + 3);
  // swap in a codon for a different amino acid from the same keyed alphabet
  const other = r.stats.alphabet.split('').find((aa) => aa !== CODON_TO_AA.get(codon));
  const tampered = r.raw.slice(0, codonAt) + AA_TO_CODONS.get(other)[0] + r.raw.slice(codonAt + 3);
  await assert.rejects(gc.decode(tampered, KEY), { code: 'AUTH_FAILED' });
});

test('repairs point mutations in the coding region', async () => {
  const msg = 'Mutation-tolerant message. '.repeat(4);
  const r = await gc.encodeDetailed(msg, KEY, FAST); // ecc 16 fixes 8 bytes per codeword
  const exonPositions = r.segments
    .filter((s) => s.type === 'exon')
    .flatMap((s) => Array.from({ length: s.end - s.start }, (_, i) => s.start + i));
  const chars = r.raw.split('');
  const picks = new Set();
  while (picks.size < 8) picks.add(exonPositions[Math.floor(Math.random() * exonPositions.length)]);
  for (const p of picks) chars[p] = 'ACGT'.replace(chars[p], '')[0];
  const d = await gc.decodeDetailed(chars.join(''), KEY);
  assert.equal(d.text, msg);
});

test('repairs mutations in the header and ignores intron damage', async () => {
  const r = await gc.encodeDetailed('header repair', KEY, FAST);
  const chars = r.raw.split('');
  const header = r.segments.find((s) => s.type === 'header');
  for (const p of [header.start + 1, header.start + 60, header.start + 121, header.start + 200]) {
    chars[p] = 'ACGT'.replace(chars[p], '')[0];
  }
  for (const s of r.segments.filter((x) => x.type === 'intron')) {
    for (let p = s.start; p < s.end; p++) chars[p] = 'A'; // wreck every intron
  }
  const d = await gc.decodeDetailed(chars.join(''), KEY);
  assert.equal(d.text, 'header repair');
  assert.ok(d.corrected.header >= 1);
});

test('same input and key never produce the same sequence', async () => {
  const a = await gc.encode('repeat', KEY, FAST);
  const b = await gc.encode('repeat', KEY, FAST);
  assert.notEqual(a, b);
});

test('padding hides small differences in message length', async () => {
  const a = await gc.encodeDetailed('hi', KEY, FAST);
  const b = await gc.encodeDetailed('hello there!', KEY, FAST);
  assert.equal(a.stats.ciphertextBytes, b.stats.ciphertextBytes);
});

test('looks like a gene: leader, start codon, no stray start or stop codons, poly-A tail', async () => {
  const r = await gc.encodeDetailed('biology', KEY, FAST);
  assert.ok(r.raw.startsWith('GCCGCCACCATG'));
  assert.match(r.raw, /(TAA|TAG|TGA)AATAAAA{12}$/);
  const coding = r.raw.slice(12, r.segments.find((s) => s.type === 'header').end) + exonText(r.raw, r.segments);
  for (let i = 0; i < coding.length; i += 3) {
    const aa = CODON_TO_AA.get(coding.slice(i, i + 3));
    assert.notEqual(aa, '*', 'in-frame stop codon');
    assert.notEqual(aa, 'M', 'in-frame start codon');
  }
  for (const s of r.segments.filter((x) => x.type === 'intron')) {
    const intron = r.raw.slice(s.start, s.end);
    assert.ok(intron.startsWith('GT') && intron.endsWith('AG'), 'introns use GT…AG splice sites');
  }
});

test('frequency analysis: repeated plaintext gives a flat amino-acid histogram', async () => {
  const r = await gc.encodeDetailed('A'.repeat(4000), KEY, FAST);
  const exons = exonText(r.raw, r.segments);
  const counts = new Map(r.stats.alphabet.split('').map((aa) => [aa, 0]));
  for (let i = 0; i < exons.length; i += 3) {
    const aa = CODON_TO_AA.get(exons.slice(i, i + 3));
    counts.set(aa, counts.get(aa) + 1);
  }
  const n = exons.length / 3;
  const expected = n / 16;
  let chi = 0;
  for (const c of counts.values()) chi += (c - expected) ** 2 / expected;
  // 15 degrees of freedom: chi-square > 44.3 would happen with p < 0.0001
  assert.ok(chi < 44.3, `chi-square ${chi.toFixed(1)} is too high`);
});

test('segments from decoding match the layout used when encoding', async () => {
  const r = await gc.encodeDetailed('layout check '.repeat(30), KEY, FAST);
  const d = await gc.decodeDetailed(r.raw, KEY);
  assert.deepEqual(d.segments, r.segments);
});

test('methylation watermark round-trips and is readable without the key', async () => {
  const seq = await gc.encode('payload', KEY, { ...FAST, watermark: 'Renova lab' });
  assert.equal(gc.readWatermark(seq), 'Renova lab');
  assert.equal(gc.inspect(seq).watermark, 'Renova lab');
  assert.equal(await gc.decode(seq, KEY), 'payload');
  assert.equal(gc.readWatermark(await gc.encode('payload', KEY, FAST)), null);
});

test('FASTA output, lowercase and line-numbered input all decode', async () => {
  const fasta = await gc.encode('fasta!', KEY, { ...FAST, format: 'fasta' });
  assert.match(fasta, /^>.*\n[ACGT]{70}\n/);
  assert.equal(await gc.decode(fasta, KEY), 'fasta!');
  const raw = await gc.encode('lower', KEY, FAST);
  assert.equal(await gc.decode(raw.toLowerCase(), KEY), 'lower');
  const numbered = raw.match(/.{1,60}/g).map((l, i) => `${i * 60 + 1} ${l}`).join('\n');
  assert.equal(await gc.decode(numbered, KEY), 'lower');
});

test('reports bad input clearly', async () => {
  await assert.rejects(gc.decode('ACGTX', KEY), { code: 'FORMAT' });
  await assert.rejects(gc.decode('ACGT', KEY), { code: 'FORMAT' });
  await assert.rejects(gc.encode('x', ''), { code: 'INPUT' });
  await assert.rejects(gc.encode('x', KEY, { ecc: 3 }), { code: 'INPUT' });
});

test('inspect reads public header fields without the key', async () => {
  const seq = await gc.encode('x', KEY, { iterations: 20_000, ecc: 32 });
  const info = gc.inspect(seq);
  assert.equal(info.version, 1);
  assert.equal(info.iterations, 20_000);
  assert.equal(info.ecc, 32);
  assert.equal(info.leaderIntact, true);
});

test('mutate preserves length and case', () => {
  const { sequence, positions } = gc.mutate('ACGTacgtACGTacgt', { count: 4 });
  assert.equal(sequence.length, 16);
  assert.equal(positions.length, 4);
  assert.equal(sequence.slice(4, 8), sequence.slice(4, 8).toLowerCase());
});
