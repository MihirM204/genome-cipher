import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as gc from '../src/index.js';
import { prng, neighbors, makeDroplet, solve, degreeCdf, intermediate } from '../src/fountain.js';
import { parseRead } from '../src/pool.js';

const FAST = { scryptLogN: 10 };
// Incompressible, so pools stay multi-chunk even with compression on.
let seed = 99;
const MSG = Array.from({ length: 720 }, () => {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return String.fromCharCode(33 + (seed % 90));
}).join('');

test('PRNG matches its reference values (shared with the Python port)', () => {
  const next = prng(42);
  assert.deepEqual([next(), next(), next()], [939911724, 3948730756, 321366731]);
  const cdf = degreeCdf(35);
  assert.equal(cdf[35], 4294967296);
  assert.ok(cdf[1] > 0 && cdf[1] < cdf[2]);
});

test('fountain recovers data from any sufficient subset of droplets', () => {
  const K = 40;
  const chunks = Array.from({ length: K }, (_, i) => Uint8Array.from({ length: 24 }, (_, j) => (i * 31 + j * 7) & 255));
  const inter = intermediate(chunks);
  const droplets = [];
  for (let s = 1; droplets.length < 60; s++) droplets.push({ seed: s * 2654435761 >>> 0, data: makeDroplet(inter, s * 2654435761 >>> 0) });
  droplets.sort(() => Math.random() - 0.5);
  const { chunks: out, solved } = solve(droplets.slice(0, 54), K, 24);
  assert.equal(solved, K);
  out.forEach((c, i) => assert.deepEqual(c, chunks[i]));
  assert.ok(neighbors(123, K).every((i) => i >= 0 && i < K));
});

test('the solver never reports a chunk it could not determine (small pools)', () => {
  for (const K of [1, 2, 3, 5, 8]) {
    for (let t = 0; t < 100; t++) {
      const chunks = Array.from({ length: K }, () => crypto.getRandomValues(new Uint8Array(24)));
      const inter = intermediate(chunks);
      const drops = Array.from({ length: K + 3 }, () => {
        const s = crypto.getRandomValues(new Uint32Array(1))[0];
        return { seed: s, data: makeDroplet(inter, s) };
      });
      const { chunks: out } = solve(drops, K, 24);
      out.forEach((c, i) => c && assert.deepEqual(c, chunks[i]));
    }
  }
});

test('oligos meet synthesis constraints', async () => {
  const p = await gc.encodePool(MSG, { passphrase: 'k', ...FAST });
  for (const o of p.oligos) {
    assert.equal(o.length, gc.OLIGO_LENGTH);
    assert.ok(o.startsWith(gc.POOL.forwardPrimer));
    const gcFrac = gc.gcContent(o);
    assert.ok(gcFrac >= 0.4 && gcFrac <= 0.6);
    assert.ok(gc.maxHomopolymer(o) <= 3);
    assert.equal(gc.findSites(o, { BsaI: 'GGTCTC', BsmBI: 'CGTCTC' }).length, 0);
  }
  assert.match(p.csv, /^Name,Sequence\ngc_oligo_/);
});

test('decodes a shuffled pool with only 1.3× the minimum oligos', async () => {
  const p = await gc.encodePool(MSG, { passphrase: 'k', ...FAST });
  const kept = p.oligos.slice().sort(() => Math.random() - 0.5).slice(0, Math.ceil(p.stats.chunks * 1.3) + 2);
  assert.equal((await gc.decodePool(kept, 'k')).text, MSG);
});

test('single reads: either strand, substitutions, one insertion or deletion', async () => {
  const p = await gc.encodePool('read test', { passphrase: 'k', ...FAST });
  const o = p.oligos[0];
  const ref = parseRead(o);
  const flip = (s, i) => s.slice(0, i) + 'ACGT'.replace(s[i], '')[0] + s.slice(i + 1);
  assert.equal(parseRead(gc.reverseComplement(o)).seed, ref.seed);
  assert.equal(parseRead(flip(flip(o, 40), 100)).seed, ref.seed);
  assert.equal(parseRead(o.slice(0, 90) + 'A' + o.slice(90)).seed, ref.seed);
  assert.equal(parseRead(o.slice(0, 77) + o.slice(78)).seed, ref.seed);
  assert.equal(parseRead('ACGT'.repeat(46)), null);
});

test('decodes after simulated sequencing (typical Illumina-like errors)', async () => {
  const p = await gc.encodePool(MSG, { passphrase: 'k', ...FAST });
  const sim = gc.simulateSequencing(p.oligos, { coverage: 5, seed: 7 });
  const d = await gc.decodePool(sim.fastq, 'k');
  assert.equal(d.text, MSG);
  assert.ok(d.report.repairedSubstitution > 0);
});

test('decodes noisy nanopore-like reads through alignment consensus', async () => {
  const p = await gc.encodePool(MSG, { passphrase: 'k', ...FAST });
  const sim = gc.simulateSequencing(p.oligos, { coverage: 8, substitution: 0.03, insertion: 0.01, deletion: 0.01, seed: 11 });
  const d = await gc.decodePool(sim.reads, 'k');
  assert.equal(d.text, MSG);
  assert.ok(d.report.recoveredByConsensus > 0);
});

test('says clearly when coverage is too low', async () => {
  const p = await gc.encodePool(MSG, { passphrase: 'k', ...FAST });
  await assert.rejects(gc.decodePool(p.oligos.slice(0, 5), 'k'), (e) => e.code === 'CORRUPT' && /More reads/.test(e.message));
});

test('pool works with public keys and is auto-detected', async () => {
  const bob = await gc.generateIdentity();
  const fasta = await gc.encode('for bob', null, { mode: 'pool', recipients: [bob.publicKey] });
  assert.equal(gc.detectMode(fasta), 'pool');
  assert.equal(await gc.decode(fasta, bob.secret), 'for bob');
  assert.equal(gc.inspect(fasta).mode, 'pool');
});
