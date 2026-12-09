// Read clustering and alignment-based consensus, for noisy sequencers
// (nanopore-style reads with frequent insertions and deletions).
//
// 1. Orient each read with the primers (k-mer matching, so indels are fine).
// 2. Cluster reads that share many 8-mers (copies of the same oligo).
// 3. Align every read in a cluster to a draft with banded edit-distance
//    alignment, vote column by column (bases, gaps and insertions), and
//    repeat a few times. The result is handed back to the normal decoder.

import { reverseComplement } from './sequence.js';

const K = 8;

function kmers(s, k = K) {
  const out = new Set();
  for (let i = 0; i + k <= s.length; i++) out.add(s.slice(i, i + k));
  return out;
}

function primerHits(region, primer) {
  const p = kmers(primer, 6);
  let n = 0;
  for (const m of kmers(region, 6)) if (p.has(m)) n++;
  return n;
}

/** Orient reads so the forward primer comes first. Unrecognised reads are dropped. */
export function orientReads(reads, forwardPrimer, reversePrimer) {
  const revRc = reverseComplement(reversePrimer);
  const out = [];
  for (const read of reads) {
    const score = (r) => primerHits(r.slice(0, 30), forwardPrimer) + primerHits(r.slice(-30), revRc);
    const f = score(read);
    const rc = reverseComplement(read);
    const b = score(rc);
    if (Math.max(f, b) >= 4) out.push(f >= b ? read : rc);
  }
  return out;
}

/** Greedy clustering through an inverted 8-mer index. */
export function clusterReads(reads, { minShared = 0.25 } = {}) {
  const index = new Map();
  const clusters = [];
  for (const r of reads) {
    const ks = kmers(r);
    const hits = new Map();
    for (const m of ks) for (const c of index.get(m) || []) hits.set(c, (hits.get(c) || 0) + 1);
    let best = -1;
    let bestN = 0;
    for (const [c, n] of hits) if (n > bestN) [best, bestN] = [c, n];
    if (best !== -1 && bestN >= minShared * ks.size) clusters[best].push(r);
    else {
      const id = clusters.push([r]) - 1;
      for (const m of ks) {
        if (!index.has(m)) index.set(m, []);
        index.get(m).push(id);
      }
    }
  }
  return clusters;
}

/**
 * Banded global alignment of `read` to `draft`. Returns, for each draft
 * position, the aligned read base or '-' and, for each gap between draft
 * positions (0..n), the inserted read bases.
 */
function align(draft, read, band = 24) {
  const n = draft.length;
  const m = read.length;
  const W = 2 * band + 1;
  const INF = 1e9;
  const score = new Float64Array((n + 1) * W).fill(INF);
  const move = new Uint8Array((n + 1) * W); // 0 diag, 1 up (gap in read), 2 left (insertion)
  const at = (i, j) => i * W + (j - i + band);
  const inBand = (i, j) => j - i >= -band && j - i <= band && j >= 0 && j <= m;
  score[at(0, 0)] = 0;
  for (let i = 0; i <= n; i++) {
    for (let j = Math.max(0, i - band); j <= Math.min(m, i + band); j++) {
      if (i === 0 && j === 0) continue;
      let best = INF;
      let mv = 0;
      if (i > 0 && j > 0 && inBand(i - 1, j - 1)) {
        const v = score[at(i - 1, j - 1)] + (draft[i - 1] === read[j - 1] ? 0 : 1);
        if (v < best) [best, mv] = [v, 0];
      }
      if (i > 0 && inBand(i - 1, j)) {
        const v = score[at(i - 1, j)] + 1;
        if (v < best) [best, mv] = [v, 1];
      }
      if (j > 0 && inBand(i, j - 1)) {
        const v = score[at(i, j - 1)] + 1;
        if (v < best) [best, mv] = [v, 2];
      }
      score[at(i, j)] = best;
      move[at(i, j)] = mv;
    }
  }
  if (!inBand(n, m)) return null;
  const cols = new Array(n).fill('-');
  const ins = Array.from({ length: n + 1 }, () => '');
  let i = n;
  let j = m;
  while (i > 0 || j > 0) {
    const mv = move[at(i, j)];
    if (i > 0 && j > 0 && mv === 0) {
      cols[i - 1] = read[j - 1];
      i--;
      j--;
    } else if (i > 0 && (mv === 1 || j === 0)) {
      cols[i - 1] = '-';
      i--;
    } else {
      ins[i] = read[j - 1] + ins[i];
      j--;
    }
  }
  return { cols, ins };
}

/**
 * Consensus of several noisy copies of one sequence.
 * Returns {sequence, ties} where ties lists [position, candidates] for
 * columns whose top bases were equally common.
 */
export function consensus(reads, expectedLength, rounds = 3) {
  let draft = reads.slice().sort((a, b) => Math.abs(a.length - expectedLength) - Math.abs(b.length - expectedLength))[0];
  let ties = [];
  for (let round = 0; round < rounds; round++) {
    const n = draft.length;
    const counts = Array.from({ length: n }, () => ({ A: 0, C: 0, G: 0, T: 0, '-': 0 }));
    const insCounts = Array.from({ length: n + 1 }, () => new Map());
    let used = 0;
    for (const r of reads) {
      const a = align(draft, r);
      if (!a) continue;
      used++;
      a.cols.forEach((b, i) => counts[i][b]++);
      a.ins.forEach((s, i) => {
        if (s) insCounts[i].set(s[0], (insCounts[i].get(s[0]) || 0) + 1);
      });
    }
    if (!used) return null;
    let next = '';
    const nextTies = [];
    for (let i = 0; i <= n; i++) {
      const insTotal = [...insCounts[i].values()].reduce((a, b) => a + b, 0);
      if (insTotal * 2 > used) next += [...insCounts[i]].sort((a, b) => b[1] - a[1])[0][0];
      if (i === n) break;
      const ranked = Object.entries(counts[i]).sort((a, b) => b[1] - a[1]);
      if (ranked[0][0] === '-') continue;
      if (ranked[1][1] === ranked[0][1] && ranked[1][0] !== '-') {
        nextTies.push([next.length, ranked.filter(([b, c]) => c === ranked[0][1] && b !== '-').map(([b]) => b)]);
      }
      next += ranked[0][0];
    }
    ties = nextTies;
    if (next === draft) break;
    draft = next;
  }
  return { sequence: draft, ties };
}
