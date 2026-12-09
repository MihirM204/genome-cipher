// Luby-transform fountain code (as used in "DNA Fountain", Erlich & Zielinski 2017).
// Every droplet is the XOR of a seed-determined set of chunks. Any set of
// slightly more than K droplets recovers the data, in any order.
//
// Everything here is integer arithmetic (no floating point at decode time),
// so independent implementations agree bit for bit.

/** splitmix32: tiny, well-defined PRNG shared with the Python port. */
export function prng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x9e3779b9) >>> 0;
    let z = s;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    return (z ^ (z >>> 16)) >>> 0;
  };
}

const cdfCache = new Map();

/**
 * Robust soliton CDF (c = 0.1, δ = 0.05), quantized to integers out of 2^32.
 * Values are rounded to 1e-9 before scaling so that tiny floating-point
 * differences between languages cannot change a threshold.
 */
export function degreeCdf(K) {
  if (cdfCache.has(K)) return cdfCache.get(K);
  const c = 0.1;
  const delta = 0.05;
  const S = Math.max(1, c * Math.log(K / delta) * Math.sqrt(K));
  const pivot = Math.max(1, Math.min(K, Math.floor(K / S)));
  const w = new Array(K + 1).fill(0);
  for (let d = 1; d <= K; d++) {
    const rho = d === 1 ? 1 / K : 1 / (d * (d - 1));
    let tau = 0;
    if (d < pivot) tau = S / (K * d);
    else if (d === pivot) tau = (S * Math.log(S / delta)) / K;
    w[d] = rho + Math.max(0, tau);
  }
  const total = w.reduce((a, b) => a + b, 0);
  const cdf = new Array(K + 1).fill(0);
  let acc = 0;
  for (let d = 1; d <= K; d++) {
    acc += w[d] / total;
    cdf[d] = d === K ? 4294967296 : Math.round(Math.round(acc * 1e9) * 4.294967296);
  }
  cdfCache.set(K, cdf);
  return cdf;
}

/** The chunk indices combined into the droplet with this seed. */
export function neighbors(seed, K) {
  const next = prng(seed);
  const cdf = degreeCdf(K);
  const u = next();
  let d = 1;
  while (d < K && cdf[d] <= u) d++;
  const set = new Set();
  while (set.size < d) set.add(next() % K);
  return [...set].sort((a, b) => a - b);
}

// ---------------------------------------------------------------- precode
// Raptor-style precode: sparse LDPC parity chunks (each source chunk XORed
// into 3 of them) plus 4 dense parity chunks. Droplets are drawn over the N = K + P intermediate chunks, and
// the parity relations let the decoder recover chunks no droplet covered.

const DENSE = 4;
const sparseCount = (K) => Math.ceil(K / 20) + 6;
/** Total parity chunks: sparse LDPC checks plus 4 dense checks. */
export const parityCount = (K) => sparseCount(K) + DENSE;

/**
 * The parity checks that source chunk i belongs to: 3 of the sparse
 * checks, plus each dense check with probability 1/2.
 */
export function checksOf(i, K) {
  const S = sparseCount(K);
  const next = prng((0x50524543 ^ i) >>> 0);
  const set = new Set();
  while (set.size < 3) set.add(next() % S);
  const dense = next();
  for (let h = 0; h < DENSE; h++) if ((dense >>> h) & 1) set.add(S + h);
  return [...set].sort((a, b) => a - b);
}

/** Source chunks followed by their parity chunks. */
export function intermediate(chunks) {
  const K = chunks.length;
  const P = parityCount(K);
  const parity = Array.from({ length: P }, () => new Uint8Array(chunks[0].length));
  for (let i = 0; i < K; i++) {
    for (const j of checksOf(i, K)) {
      const p = parity[j];
      const c = chunks[i];
      for (let b = 0; b < p.length; b++) p[b] ^= c[b];
    }
  }
  return [...chunks, ...parity];
}

/** One droplet over the intermediate chunks (from intermediate()). */
export function makeDroplet(inter, seed) {
  const K = inter.length;
  const chunks = inter;
  const idx = neighbors(seed, K);
  const out = Uint8Array.from(chunks[idx[0]]);
  for (let j = 1; j < idx.length; j++) {
    const c = chunks[idx[j]];
    for (let i = 0; i < out.length; i++) out[i] ^= c[i];
  }
  return out;
}

/**
 * Recover K chunks from droplets [{seed, data}]. Peeling (belief
 * propagation) first, then Gaussian elimination over GF(2) for whatever
 * remains. `sourceK` counts source chunks only; parity relations are
 * added automatically. Returns {chunks, solved} for the source chunks,
 * where chunks[i] is null if unknown.
 */
export function solve(droplets, sourceK, chunkSize) {
  const P = parityCount(sourceK);
  const K = sourceK + P;
  const chunks = new Array(K).fill(null);
  let solved = 0;
  const eqs = droplets.map((d) => ({ idx: new Set(neighbors(d.seed, K)), data: Uint8Array.from(d.data) }));
  const checks = Array.from({ length: P }, (_, j) => new Set([sourceK + j]));
  for (let i = 0; i < sourceK; i++) for (const j of checksOf(i, sourceK)) checks[j].add(i);
  for (const idx of checks) eqs.push({ idx, data: new Uint8Array(chunkSize) });
  const byChunk = Array.from({ length: K }, () => []);
  eqs.forEach((e, n) => e.idx.forEach((i) => byChunk[i].push(n)));

  const xorInto = (a, b) => {
    for (let i = 0; i < a.length; i++) a[i] ^= b[i];
  };
  const queue = eqs.filter((e) => e.idx.size === 1);
  while (queue.length) {
    const e = queue.pop();
    if (e.idx.size !== 1) continue;
    const i = e.idx.values().next().value;
    if (chunks[i]) continue;
    chunks[i] = e.data;
    solved++;
    for (const n of byChunk[i]) {
      const f = eqs[n];
      if (f === e || !f.idx.has(i)) continue;
      xorInto(f.data, e.data);
      f.idx.delete(i);
      if (f.idx.size === 1) queue.push(f);
    }
  }
  const done = () => {
    const src = chunks.slice(0, sourceK);
    return { chunks: src, solved: src.filter(Boolean).length };
  };
  if (solved === K) return done();

  // Gaussian elimination on the unknowns that remain.
  const unknown = [];
  const col = new Map();
  for (let i = 0; i < K; i++) if (!chunks[i]) col.set(i, unknown.push(i) - 1);
  const words = Math.ceil(unknown.length / 32);
  const rows = [];
  for (const e of eqs) {
    if (!e.idx.size) continue;
    const bits = new Uint32Array(words);
    const data = Uint8Array.from(e.data);
    let any = false;
    for (const i of e.idx) {
      if (chunks[i]) xorInto(data, chunks[i]);
      else {
        const c = col.get(i);
        bits[c >>> 5] ^= 1 << (c & 31);
        any = true;
      }
    }
    if (any) rows.push({ bits, data });
  }
  const pivotRow = new Array(unknown.length).fill(-1);
  let r = 0;
  for (let c = 0; c < unknown.length && r < rows.length; c++) {
    const w = c >>> 5;
    const m = 1 << (c & 31);
    let p = r;
    while (p < rows.length && !(rows[p].bits[w] & m)) p++;
    if (p === rows.length) continue;
    [rows[r], rows[p]] = [rows[p], rows[r]];
    for (let q = 0; q < rows.length; q++) {
      if (q !== r && rows[q].bits[w] & m) {
        for (let k = 0; k < words; k++) rows[q].bits[k] ^= rows[r].bits[k];
        xorInto(rows[q].data, rows[r].data);
      }
    }
    pivotRow[c] = r++;
  }
  // A pivot row determines its chunk only if no free (unpivoted) column remains in it.
  for (let c = 0; c < unknown.length; c++) {
    if (pivotRow[c] === -1) continue;
    const bits = rows[pivotRow[c]].bits;
    let ones = 0;
    for (let k = 0; k < words && ones < 2; k++) {
      let v = bits[k];
      while (v && ones < 2) {
        v &= v - 1;
        ones++;
      }
    }
    if (ones === 1) {
      chunks[unknown[c]] = rows[pivotRow[c]].data;
      solved++;
    }
  }
  return done();
}
