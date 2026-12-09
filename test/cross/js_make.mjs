// Writes sequences in every mode for the Python port to decode.
import { writeFileSync, readFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import * as gc from '../../src/index.js';
import { degreeCdf, neighbors } from '../../src/fountain.js';

const out = new URL('./out/', import.meta.url);
mkdirSync(out, { recursive: true });
const F = { scryptLogN: 10 };
const alice = await gc.generateIdentity();
const bob = await gc.generateIdentity();
const MSG = 'Cross-language check 🌻 ' + 'x'.repeat(200);

const cases = [];
cases.push({ name: 'gene recipients x3 (decoys)', key: bob.secret, text: MSG, seq: await gc.encode(MSG, null, { recipients: [alice.publicKey, bob.publicKey, (await gc.generateIdentity()).publicKey] }) });
const quo = await gc.encodeDetailed(MSG, null, { quorum: { threshold: 3, shares: 5 }, expires: '30d' });
cases.push({ name: 'gene quorum 3 of 5 + expiry', shares: [quo.shares[0], quo.shares[2], quo.shares[4]], text: MSG, seq: quo.sequence });
const quoPool = await gc.encodeDetailed(MSG, null, { mode: 'pool', quorum: { threshold: 2, shares: 3 } });
cases.push({ name: 'pool quorum 2 of 3', shares: quoPool.shares.slice(1), text: MSG, seq: quoPool.sequence });
cases.push({ name: 'gene compressed', key: 'pw', text: 'abc '.repeat(500), seq: await gc.encode('abc '.repeat(500), 'pw', F) });
cases.push({ name: 'gene passphrase', key: 'pw', text: MSG, seq: await gc.encode(MSG, 'pw', { ...F, watermark: 'js' }) });
cases.push({ name: 'gene recipients + signature', key: bob.secret, signer: alice.publicKey, text: MSG, seq: await gc.encode(MSG, null, { recipients: [alice.publicKey, bob.publicKey], signWith: alice.secret }) });
cases.push({ name: 'gene mutated', key: 'pw', text: MSG, seq: gc.mutate(await gc.encode(MSG, 'pw', F), { count: 6 }).sequence });
cases.push({ name: 'glow', key: 'pw', scryptLogN: 10, text: 'hidden in EGFP', seq: await gc.encode('hidden in EGFP', 'pw', { mode: 'glow', ...F }) });
const pool = await gc.encodePool(MSG.repeat(3), { passphrase: 'pw', ...F, signWith: alice.secret });
cases.push({ name: 'pool clean', key: 'pw', signer: alice.publicKey, text: MSG.repeat(3), seq: pool.fasta });
cases.push({ name: 'pool noisy reads', key: 'pw', text: MSG.repeat(3), seq: gc.simulateSequencing(pool.oligos, { coverage: 8, substitution: 0.02, insertion: 0.005, deletion: 0.005, seed: 3 }).fastq });
for (const v of JSON.parse(readFileSync(new URL('../vectors/legacy.json', import.meta.url))).vectors) cases.push({ name: 'legacy: ' + v.name, key: v.key, iterations: v.iterations, text: v.text, seq: v.sequence });

const cdf = {};
for (let K = 1; K <= 1500; K++) cdf[K] = createHash('sha256').update(degreeCdf(K).join(',')).digest('hex');
const nb = [1, 42, 99999, 4294967295].map((s) => ({ seed: s, K: 300, n: neighbors(s, 300) }));

writeFileSync(new URL('js.json', out), JSON.stringify({ cases, cdf, neighbors: nb }));
console.log(`wrote ${cases.length} JavaScript cases`);
