// "DNA storage" mode: an envelope written as a pool of short, synthesis-
// friendly oligos that can be ordered, stored, sequenced and decoded.
//
// oligo = forward primer (20) | payload (144) | reverse-complement of reverse primer (20)
// payload = 36 bytes at 2 bits per base, XOR-whitened:
//   seed (4) | K xor low16(seed) (2) | droplet xor mask(seed) (24) | Reed-Solomon parity (6)
// stream = u32 envelope length || envelope, split into 24-byte chunks.

import { rsEncode, rsDecode } from './rs.js';
import { prng, makeDroplet, solve, intermediate } from './fountain.js';
import { seal, parseHeader, unlock, openPayload, toPayload, credsFrom } from './envelope.js';
import { reverseComplement, parseRecords, gcContent, maxHomopolymer, findSites } from './sequence.js';
import { randomBytes, concat } from './crypto.js';
import { GenomeCipherError } from './errors.js';
import { orientReads, clusterReads, consensus } from './consensus.js';

export const POOL = Object.freeze({
  forwardPrimer: 'CTGACACTGATGCATCCGAA',
  reversePrimer: 'GTCAGTACGATCGTTGCAGA',
  chunk: 24,
  parity: 6,
  payloadBytes: 36,
  payloadBases: 144,
});
export const OLIGO_LENGTH = 20 + POOL.payloadBases + 20;
const SCREEN_SITES = { BsaI: 'GGTCTC', BsmBI: 'CGTCTC' };

export const POOL_DEFAULTS = Object.freeze({
  redundancy: 0.5, // extra droplets beyond K, as a fraction
  minGc: 0.4,
  maxGc: 0.6,
  maxRun: 3,
  pad: 64,
  iterations: 600_000,
});

const whitening = (seed) => {
  const next = prng(seed);
  return Uint8Array.from({ length: POOL.payloadBytes }, () => next() & 255);
};
const WHITEN = whitening(0x67637032); // "gcp2"
const WHITEN_LEGACY = whitening(0x67637031); // "gcp1": pools made before droplet masking

/** Per-seed mask, so identical droplet data never looks alike in DNA. */
function dropletMask(seed) {
  const next = prng((seed ^ 0x6d61736b) >>> 0); // "mask"
  return Uint8Array.from({ length: POOL.chunk }, () => next() & 255);
}

function bytesToBases(b) {
  let s = '';
  for (const v of b) s += 'ACGT'[v >> 6] + 'ACGT'[(v >> 4) & 3] + 'ACGT'[(v >> 2) & 3] + 'ACGT'[v & 3];
  return s;
}

const BASE = { A: 0, C: 1, G: 2, T: 3 };
function basesToBytes(s) {
  const out = new Uint8Array(s.length / 4);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let j = 0; j < 4; j++) {
      const b = BASE[s[4 * i + j]];
      if (b === undefined) return null;
      v = (v << 2) | b;
    }
    out[i] = v;
  }
  return out;
}

function screen(oligo, o) {
  const gc = gcContent(oligo);
  if (gc < o.minGc || gc > o.maxGc) return false;
  if (maxHomopolymer(oligo) > o.maxRun) return false;
  return findSites(oligo, SCREEN_SITES).length === 0;
}

/**
 * Encrypt and encode into an oligo pool.
 * @returns {Promise<{oligos:string[], fasta:string, csv:string, stats:object}>}
 */
export async function encodePool(input, o = {}) {
  const opts = { ...POOL_DEFAULTS, ...o };
  const { header, ciphertext } = await seal(toPayload(input, opts.filename), opts);
  const env = concat(header, ciphertext);
  const stream = new Uint8Array(Math.ceil((4 + env.length) / POOL.chunk) * POOL.chunk);
  new DataView(stream.buffer).setUint32(0, env.length);
  stream.set(env, 4);
  const K = stream.length / POOL.chunk;
  if (K > 65535) throw new GenomeCipherError('INPUT', 'Input is too large for one pool (about 1.5 MB maximum).');
  const chunks = intermediate(Array.from({ length: K }, (_, i) => stream.subarray(i * POOL.chunk, (i + 1) * POOL.chunk)));

  const want = Math.ceil(K * (1 + opts.redundancy)) + 8; // +8: small pools need a fixed margin
  const oligos = [];
  const used = new Set();
  let tried = 0;
  while (oligos.length < want) {
    if (++tried > want * 400) throw new GenomeCipherError('INPUT', 'Could not meet the synthesis constraints; loosen minGc/maxGc/maxRun.');
    const s = new DataView(randomBytes(4).buffer).getUint32(0);
    if (used.has(s)) continue;
    used.add(s);
    const msg = new Uint8Array(30);
    const dv = new DataView(msg.buffer);
    dv.setUint32(0, s);
    dv.setUint16(4, K ^ (s & 0xffff)); // masked so these bases vary too
    const drop = makeDroplet(chunks, s);
    const mask = dropletMask(s);
    for (let i = 0; i < drop.length; i++) drop[i] ^= mask[i];
    msg.set(drop, 6);
    const payload = rsEncode(msg, POOL.parity);
    for (let i = 0; i < payload.length; i++) payload[i] ^= WHITEN[i];
    const oligo = POOL.forwardPrimer + bytesToBases(payload) + reverseComplement(POOL.reversePrimer);
    if (screen(oligo, opts)) oligos.push(oligo);
  }
  const pad = String(oligos.length).length;
  const names = oligos.map((_, i) => `gc_oligo_${String(i + 1).padStart(pad, '0')}`);
  return {
    oligos,
    fasta: oligos.map((s, i) => `>${names[i]}\n${s}`).join('\n') + '\n',
    csv: 'Name,Sequence\n' + oligos.map((s, i) => `${names[i]},${s}`).join('\n') + '\n',
    stats: {
      mode: 'pool',
      inputBytes: toPayload(input, opts.filename).data.length,
      envelopeBytes: env.length,
      chunks: K,
      oligos: oligos.length,
      oligoLength: OLIGO_LENGTH,
      totalBases: oligos.length * OLIGO_LENGTH,
      candidatesScreened: tried,
      acceptance: oligos.length / tried,
      bitsPerBase: (env.length * 8) / (oligos.length * POOL.payloadBases),
      gcRange: [opts.minGc, opts.maxGc],
      maxRun: opts.maxRun,
    },
  };
}

// ------------------------------------------------------------------ reads

function hamming(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d++;
  return d;
}

function decodePayload(seg) {
  const raw = basesToBytes(seg);
  if (!raw) return null;
  for (const [whiten, masked] of [[WHITEN, true], [WHITEN_LEGACY, false]]) {
    const b = Uint8Array.from(raw, (v, i) => v ^ whiten[i]);
    let r;
    try {
      r = rsDecode(b, POOL.parity);
    } catch {
      continue;
    }
    const dv = new DataView(r.data.buffer);
    const seed = dv.getUint32(0);
    const data = r.data.slice(6);
    if (masked) {
      const mask = dropletMask(seed);
      for (let i = 0; i < data.length; i++) data[i] ^= mask[i];
    }
    return { seed, K: dv.getUint16(4) ^ (seed & 0xffff), data, corrected: r.corrected };
  }
  return null;
}

/**
 * Turn one read into a droplet. Handles either strand, substitutions
 * (via Reed-Solomon) and a single insertion or deletion in the payload
 * (by trying every repair and accepting one that Reed-Solomon confirms with at most one further fix).
 */
export function parseRead(read) {
  const fwdRc = reverseComplement(POOL.reversePrimer);
  for (const r of [read, reverseComplement(read)]) {
    if (Math.abs(r.length - OLIGO_LENGTH) > 1) continue;
    if (hamming(r.slice(0, 20), POOL.forwardPrimer) > 5 && hamming(r.slice(-20), fwdRc) > 5) continue;
    const seg = r.slice(20, r.length - 20);
    if (seg.length === POOL.payloadBases) {
      const d = decodePayload(seg);
      if (d) return { ...d, repaired: d.corrected ? 'substitution' : null };
    } else if (seg.length === POOL.payloadBases + 1) {
      for (let i = 0; i < seg.length; i++) {
        const d = decodePayload(seg.slice(0, i) + seg.slice(i + 1));
        if (d && d.corrected <= 1) return { ...d, repaired: "insertion" };
      }
    } else if (seg.length === POOL.payloadBases - 1) {
      for (let i = 0; i <= seg.length; i++) {
        for (const b of 'ACGT') {
          const d = decodePayload(seg.slice(0, i) + b + seg.slice(i));
          if (d && d.corrected <= 1) return { ...d, repaired: "deletion" };
        }
      }
    }
  }
  return null;
}

/**
 * Reads that failed on their own: orient them with the primers, cluster
 * copies of the same oligo by shared 8-mers, build an alignment-based
 * consensus, and decode that. Tied columns are enumerated and
 * Reed-Solomon picks the combination that decodes.
 */
function consensusDroplets(reads) {
  const oriented = orientReads(reads, POOL.forwardPrimer, POOL.reversePrimer);
  const out = [];
  for (const c of clusterReads(oriented)) {
    if (c.length < 2) continue;
    const cons = consensus(c, OLIGO_LENGTH);
    if (!cons) continue;
    const ties = cons.ties.length <= 10 ? cons.ties : [];
    const total = ties.reduce((p, [, opts]) => p * opts.length, 1);
    const base = cons.sequence.split('');
    for (let combo = 0; combo < total; combo++) {
      let rest = combo;
      for (const [i, opts] of ties) {
        base[i] = opts[rest % opts.length];
        rest = Math.floor(rest / opts.length);
      }
      const d = parseRead(base.join(''));
      if (d) {
        out.push(d);
        break;
      }
    }
  }
  return out;
}

/**
 * Decode sequencing reads (FASTA, FASTQ, one per line, or an array).
 * Reads may be in any order, on either strand, duplicated, or missing.
 */
export async function decodePool(reads, keyOrOpts) {
  const list = Array.isArray(reads) ? reads.map((r) => r.toUpperCase()) : parseRecords(reads);
  const votes = new Map();
  const report = { reads: list.length, usable: 0, rejected: 0, repairedSubstitution: 0, repairedInsertion: 0, repairedDeletion: 0 };
  const Ks = new Map();
  const failed = [];
  const consider = (d) => {
    Ks.set(d.K, (Ks.get(d.K) || 0) + 1);
    const key = d.seed + ':' + d.K;
    const hex = Array.from(d.data, (b) => b.toString(16).padStart(2, '0')).join('');
    if (!votes.has(key)) votes.set(key, new Map());
    const v = votes.get(key);
    v.set(hex, (v.get(hex) || 0) + 1);
  };
  for (const read of list) {
    const d = parseRead(read);
    if (!d) {
      report.rejected++;
      failed.push(read);
      continue;
    }
    report.usable++;
    if (d.repaired === 'substitution') report.repairedSubstitution++;
    if (d.repaired === 'insertion') report.repairedInsertion++;
    if (d.repaired === 'deletion') report.repairedDeletion++;
    consider(d);
  }
  report.recoveredByConsensus = 0;
  for (const d of consensusDroplets(failed)) {
    report.recoveredByConsensus++;
    consider(d);
  }
  if (!Ks.size) throw new GenomeCipherError('CORRUPT', 'No usable reads. Are these reads from a Genome Cipher pool?');
  const K = [...Ks].sort((a, b) => b[1] - a[1])[0][0];
  const droplets = [];
  for (const [key, v] of votes) {
    const [seed, k] = key.split(':').map(Number);
    if (k !== K) continue;
    const best = [...v].sort((a, b) => b[1] - a[1])[0][0];
    droplets.push({ seed, data: Uint8Array.from(best.match(/../g), (h) => parseInt(h, 16)) });
  }
  report.uniqueOligos = droplets.length;
  report.chunks = K;
  const { chunks, solved } = solve(droplets, K, POOL.chunk);
  report.chunksRecovered = solved;
  if (solved < K) {
    throw Object.assign(
      new GenomeCipherError('CORRUPT', `Recovered ${solved} of ${K} chunks from ${droplets.length} distinct oligos. More reads (coverage) are needed.`),
      { report }
    );
  }
  const stream = concat(...chunks);
  const len = new DataView(stream.buffer).getUint32(0);
  if (len + 4 > stream.length) throw new GenomeCipherError('CORRUPT', 'Recovered stream is malformed.');
  const env = stream.slice(4, 4 + len);
  const h = parseHeader(env);
  const { aesKey } = await unlock(h, credsFrom(keyOrOpts));
  const result = await openPayload(h, aesKey, env.slice(h.length));
  return { ...result, mode: 'pool', encryption: h.mode, report };
}

/** True if the text looks like reads/oligos from a pool. */
export function looksLikePool(text) {
  const recs = parseRecords(text);
  if (recs.length < 2) return false;
  const near = recs.filter((r) => Math.abs(r.length - OLIGO_LENGTH) <= 3).length;
  return near / recs.length > 0.5;
}

// ------------------------------------------------------------ simulator

/**
 * Simulate synthesis + storage + sequencing of a pool.
 * @param {string[]} oligos
 * @param {{coverage?:number, substitution?:number, insertion?:number, deletion?:number, dropout?:number, seed?:number}} o
 * @returns {{reads:string[], fastq:string, stats:object}}
 */
export function simulateSequencing(oligos, o = {}) {
  const cfg = { coverage: 5, substitution: 0.005, insertion: 0.0005, deletion: 0.0005, dropout: 0.02, ...o };
  const next = prng(cfg.seed ?? (Math.random() * 2 ** 32) >>> 0);
  const rnd = () => next() / 4294967296;
  const poisson = (lambda) => {
    const L = Math.exp(-lambda);
    let k = 0;
    let p = 1;
    do {
      k++;
      p *= rnd();
    } while (p > L);
    return k - 1;
  };
  const reads = [];
  let lost = 0;
  let errors = 0;
  for (const oligo of oligos) {
    if (rnd() < cfg.dropout) {
      lost++;
      continue;
    }
    const n = poisson(cfg.coverage);
    if (n === 0) lost++;
    for (let r = 0; r < n; r++) {
      let s = '';
      for (const b of oligo) {
        const x = rnd();
        if (x < cfg.deletion) {
          errors++;
          continue;
        }
        if (x < cfg.deletion + cfg.insertion) {
          s += 'ACGT'[next() & 3];
          errors++;
        }
        if (rnd() < cfg.substitution) {
          s += 'ACGT'.replace(b, '')[next() % 3];
          errors++;
        } else s += b;
      }
      reads.push(rnd() < 0.5 ? s : reverseComplement(s));
    }
  }
  for (let i = reads.length - 1; i > 0; i--) {
    const j = next() % (i + 1);
    [reads[i], reads[j]] = [reads[j], reads[i]];
  }
  const fastq = reads.map((s, i) => `@read_${i + 1}\n${s}\n+\n${'I'.repeat(s.length)}`).join('\n') + '\n';
  return { reads, fastq, stats: { oligos: oligos.length, reads: reads.length, oligosNeverRead: lost, errorsIntroduced: errors, config: cfg } };
}
