import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as gc from '../src/index.js';
import { CODON_TO_AA, AA_TO_CODONS } from '../src/code.js';

const KEY = 'mycelium-42';
const FAST = { scryptLogN: 10 }; // keep tests quick; the default is 17 (128 MB)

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
  assert.deepEqual(await gc.decodeBytes(await gc.encode(bytes, KEY, FAST), KEY), bytes);
  const d = await gc.decodeDetailed(await gc.encode(bytes, KEY, { ...FAST, filename: 'photo.png' }), KEY);
  assert.equal(d.kind, 'file');
  assert.equal(d.filename, 'photo.png');
  assert.deepEqual(d.bytes, bytes);
});

test('still decodes sequences made by format v1', async () => {
  const fixtures = JSON.parse(readFileSync(new URL('./fixtures/v1.json', import.meta.url)));
  for (const f of fixtures) {
    const d = await gc.decodeDetailed(f.seq, f.key);
    assert.equal(d.text, f.text);
    assert.equal(d.version, 1);
  }
});

test('rejects a wrong passphrase', async () => {
  const seq = await gc.encode('secret', KEY, FAST);
  await assert.rejects(gc.decode(seq, 'mycelium-43'), { code: 'AUTH_FAILED' });
});

test('detects tampering when error correction is off', async () => {
  const r = await gc.encodeDetailed('tamper with me', KEY, { ...FAST, ecc: 0 });
  const exon = r.segments.find((s) => s.type === 'exon');
  const at = exon.start + 3 * 5;
  const codon = r.raw.slice(at, at + 3);
  const other = r.stats.alphabet.split('').find((aa) => aa !== CODON_TO_AA.get(codon));
  const tampered = r.raw.slice(0, at) + AA_TO_CODONS.get(other)[0] + r.raw.slice(at + 3);
  await assert.rejects(gc.decode(tampered, KEY), { code: 'AUTH_FAILED' });
});

test('repairs point mutations in exons and header, and ignores intron damage', async () => {
  const msg = 'Mutation-tolerant message. '.repeat(4);
  const r = await gc.encodeDetailed(msg, KEY, FAST);
  const chars = r.raw.split('');
  const exonPos = r.segments.filter((s) => s.type === 'exon').flatMap((s) => Array.from({ length: s.end - s.start }, (_, i) => s.start + i));
  const picks = new Set();
  while (picks.size < 8) picks.add(exonPos[Math.floor(Math.random() * exonPos.length)]);
  const header = r.segments.find((s) => s.type === 'header');
  for (const p of [header.start + 1, header.start + 150]) picks.add(p);
  for (const p of picks) chars[p] = 'ACGT'.replace(chars[p], '')[0];
  for (const s of r.segments.filter((x) => x.type === 'intron')) for (let p = s.start; p < s.end; p++) chars[p] = 'A';
  const d = await gc.decodeDetailed(chars.join(''), KEY);
  assert.equal(d.text, msg);
  assert.ok(d.corrected.header >= 1);
});

test('same input and key never produce the same sequence; padding hides length', async () => {
  assert.notEqual(await gc.encode('repeat', KEY, FAST), await gc.encode('repeat', KEY, FAST));
  const a = await gc.encodeDetailed('hi', KEY, FAST);
  const b = await gc.encodeDetailed('hello there!', KEY, FAST);
  assert.equal(a.stats.ciphertextBytes, b.stats.ciphertextBytes);
});

test('looks like a gene: leader, no stray start/stop codons, GT…AG introns, poly-A tail', async () => {
  const r = await gc.encodeDetailed('biology', KEY, FAST);
  assert.ok(r.raw.startsWith('GCCGCCACCATG'));
  assert.match(r.raw, /(TAA|TAG|TGA)AATAAAA{12}$/);
  const header = r.segments.find((s) => s.type === 'header');
  const coding = r.raw.slice(12, header.end) + exonText(r.raw, r.segments);
  for (let i = 0; i < coding.length; i += 3) {
    const aa = CODON_TO_AA.get(coding.slice(i, i + 3));
    assert.notEqual(aa, '*');
    assert.notEqual(aa, 'M');
  }
  for (const s of r.segments.filter((x) => x.type === 'intron')) {
    const intron = r.raw.slice(s.start, s.end);
    assert.ok(intron.startsWith('GT') && intron.endsWith('AG'));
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
  const expected = exons.length / 3 / 16;
  let chi = 0;
  for (const c of counts.values()) chi += (c - expected) ** 2 / expected;
  assert.ok(chi < 44.3, `chi-square ${chi.toFixed(1)} is too high`); // p < 0.0001 at 15 d.f.
});

test('decode reproduces the encoder layout', async () => {
  const r = await gc.encodeDetailed('layout check '.repeat(30), KEY, FAST);
  assert.deepEqual((await gc.decodeDetailed(r.raw, KEY)).segments, r.segments);
});

test('watermark, FASTA, lowercase and line-numbered input', async () => {
  const seq = await gc.encode('payload', KEY, { ...FAST, watermark: 'Renova lab' });
  assert.equal(gc.readWatermark(seq), 'Renova lab');
  assert.equal(await gc.decode(seq, KEY), 'payload');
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
  await assert.rejects(gc.encode('x', KEY, { mode: 'nope' }), { code: 'INPUT' });
});

test('inspect reads public header fields without the key', async () => {
  const info = gc.inspect(await gc.encode('x', KEY, { scryptLogN: 11, ecc: 32 }));
  assert.equal(info.mode, 'gene');
  assert.equal(info.version, 2);
  assert.equal(info.encryption, 'passphrase');
  assert.equal(info.kdf, 'scrypt');
  assert.equal(info.scryptLogN, 11);
  assert.equal(info.ecc, 32);
  const old = gc.inspect(await gc.encode('x', KEY, { kdf: 'pbkdf2', iterations: 20_000 }));
  assert.equal(old.kdf, 'pbkdf2');
  assert.equal(old.iterations, 20_000);
});

test('compresses when it helps, and only then', async () => {
  const text = 'The quick brown fox jumps over the lazy dog. '.repeat(100);
  const small = await gc.encodeDetailed(text, KEY, FAST);
  const plain = await gc.encodeDetailed(text, KEY, { ...FAST, compress: false });
  assert.ok(small.stats.bases * 5 < plain.stats.bases);
  assert.equal(await gc.decode(small.raw, KEY), text);
  const random = crypto.getRandomValues(new Uint8Array(500));
  assert.deepEqual(await gc.decodeBytes(await gc.encode(random, KEY, FAST), KEY), random);
});

test('refuses unsafe scrypt costs in both directions', async () => {
  await assert.rejects(gc.encode('x', KEY, { scryptLogN: 9 }), { code: 'INPUT' });
  await assert.rejects(gc.encode('x', KEY, { scryptLogN: 21 }), { code: 'INPUT' });
});

test('mutate preserves length and case', () => {
  const { sequence, positions } = gc.mutate('ACGTacgtACGTacgt', { count: 4 });
  assert.equal(sequence.length, 16);
  assert.equal(positions.length, 4);
  assert.equal(sequence.slice(4, 8), sequence.slice(4, 8).toLowerCase());
});

test('synthesis checker flags GC, runs and restriction sites', () => {
  const ok = gc.checkSynthesis('ACGTGCATGCATCGATCGTAGCTAGCATGCATCGAT');
  assert.equal(ok.ok, true);
  const bad = gc.checkSynthesis('GGTCTCAAAAAAAAGGGGGGGGCCCCCCCC');
  assert.ok(bad.issues.some((i) => i.includes('BsaI')));
  assert.ok(bad.issues.some((i) => i.includes('run of 8')));
});

test('detects a gene even when its leader and tail are mutated', async () => {
  const seq = await gc.encode('still a gene', KEY, FAST);
  const broken = 'T' + seq.slice(1, 3) + 'A' + seq.slice(4, -5) + 'CCC' + seq.slice(-2);
  assert.equal(gc.detectMode(broken), 'gene');
  assert.equal(await gc.decode(broken, KEY), 'still a gene');
});
