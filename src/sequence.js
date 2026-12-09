// Sequence utilities shared by every mode.

import { randomBytes, utf8 } from './crypto.js';
import { GenomeCipherError } from './errors.js';

/** Strip FASTA/FASTQ headers, whitespace and line numbers from ONE sequence; keep letter case. */
export function cleanSequence(text) {
  const body = String(text)
    .split(/\r?\n/)
    .filter((l) => !/^\s*[>;]/.test(l))
    .join('')
    .replace(/[\s\d]+/g, '');
  const bad = body.search(/[^ACGTacgt]/);
  if (bad !== -1) {
    throw new GenomeCipherError('FORMAT', `Unexpected character "${body[bad]}" at base ${bad + 1}. Only A, C, G and T are allowed.`);
  }
  return body;
}

/**
 * Split text into separate reads/records: FASTA (">" headers), FASTQ
 * ("@" header, sequence, "+", qualities) or one sequence per line.
 */
export function parseRecords(text) {
  const lines = String(text).split(/\r?\n/).map((l) => l.trim());
  const out = [];
  if (lines.some((l) => l.startsWith('>'))) {
    let cur = null;
    for (const l of lines) {
      if (l.startsWith('>')) {
        if (cur !== null) out.push(cur);
        cur = '';
      } else if (cur !== null && l && !l.startsWith(';')) cur += l.replace(/[\s\d]+/g, '');
    }
    if (cur !== null) out.push(cur);
  } else if (lines.find((l) => l)?.startsWith('@')) {
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].startsWith('@') && i + 1 < lines.length) {
        out.push(lines[i + 1]);
        i += 3;
      }
    }
  } else {
    for (const l of lines) if (l) out.push(l.replace(/[\s\d]+/g, ''));
  }
  return out.filter((s) => s.length).map((s) => s.toUpperCase());
}

export function gcContent(seq) {
  let gc = 0;
  for (const ch of seq) if (ch === 'G' || ch === 'C' || ch === 'g' || ch === 'c') gc++;
  return seq.length ? gc / seq.length : 0;
}

const COMP = { A: 'T', C: 'G', G: 'C', T: 'A', a: 't', c: 'g', g: 'c', t: 'a' };
export function reverseComplement(seq) {
  let out = '';
  for (let i = seq.length - 1; i >= 0; i--) out += COMP[seq[i]] ?? 'N';
  return out;
}

export function maxHomopolymer(seq) {
  const s = seq.toUpperCase();
  let best = s.length ? 1 : 0;
  let run = 1;
  for (let i = 1; i < s.length; i++) {
    run = s[i] === s[i - 1] ? run + 1 : 1;
    if (run > best) best = run;
  }
  return best;
}

/** Recognition sites commonly avoided in synthetic DNA (Golden Gate and common cloning enzymes). */
export const RESTRICTION_SITES = {
  BsaI: 'GGTCTC',
  BsmBI: 'CGTCTC',
  BbsI: 'GAAGAC',
  EcoRI: 'GAATTC',
  BamHI: 'GGATCC',
  HindIII: 'AAGCTT',
  XhoI: 'CTCGAG',
  NotI: 'GCGGCCGC',
};

export function findSites(seq, sites = RESTRICTION_SITES) {
  const s = seq.toUpperCase();
  const rc = reverseComplement(s);
  const found = [];
  for (const [name, site] of Object.entries(sites)) {
    let n = 0;
    for (const hay of site === reverseComplement(site) ? [s] : [s, rc]) {
      let i = hay.indexOf(site);
      while (i !== -1) {
        n++;
        i = hay.indexOf(site, i + 1);
      }
    }
    if (n) found.push({ enzyme: name, site, count: n });
  }
  return found;
}

/** Synthesis-friendliness report for one sequence. */
export function checkSynthesis(sequence, { window = 50 } = {}) {
  const s = cleanSequence(sequence).toUpperCase();
  let minGc = 1;
  let maxGc = 0;
  if (s.length >= window) {
    let gc = 0;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === 'G' || s[i] === 'C') gc++;
      if (i >= window && (s[i - window] === 'G' || s[i - window] === 'C')) gc--;
      if (i >= window - 1) {
        minGc = Math.min(minGc, gc / window);
        maxGc = Math.max(maxGc, gc / window);
      }
    }
  } else {
    minGc = maxGc = gcContent(s);
  }
  const homopolymer = maxHomopolymer(s);
  const sites = findSites(s);
  const issues = [];
  const gc = gcContent(s);
  if (gc < 0.4 || gc > 0.6) issues.push(`overall GC ${(gc * 100).toFixed(0)}% is outside 40–60%`);
  if (minGc < 0.25 || maxGc > 0.75) issues.push(`local GC swings from ${(minGc * 100).toFixed(0)}% to ${(maxGc * 100).toFixed(0)}% (${window}-base window)`);
  if (homopolymer > 5) issues.push(`a run of ${homopolymer} identical bases`);
  for (const f of sites) issues.push(`${f.enzyme} site (${f.site}) ×${f.count}`);
  return { length: s.length, gcContent: gc, minWindowGc: minGc, maxWindowGc: maxGc, maxHomopolymer: homopolymer, restrictionSites: sites, issues, ok: issues.length === 0 };
}

/** Wrap one sequence as a FASTA record. */
export function toFasta(sequence, label) {
  const raw = cleanSequence(sequence);
  const id = Array.from(randomBytes(3), (b) => b.toString(16).padStart(2, '0')).join('');
  const lines = [`>${label || `seq_${id} synthetic construct, complete sequence, ${raw.length} bp`}`];
  for (let i = 0; i < raw.length; i += 70) lines.push(raw.slice(i, i + 70));
  return lines.join('\n') + '\n';
}

// ------------------------------------------------------- methylation layer

export function applyWatermark(seq, text) {
  const data = utf8(text);
  if (data.length > 255) throw new GenomeCipherError('INPUT', 'Watermark is longer than 255 bytes.');
  const pattern = new Uint8Array(data.length + 1);
  pattern[0] = data.length;
  pattern.set(data, 1);
  if (pattern.length * 8 > seq.length) throw new GenomeCipherError('INPUT', 'Watermark is too long for this sequence.');
  let out = '';
  for (let j = 0; j < seq.length; j++) {
    const bit = (pattern[(j >> 3) % pattern.length] >> (7 - (j & 7))) & 1;
    out += bit ? seq[j].toLowerCase() : seq[j].toUpperCase();
  }
  return out;
}

/** Read the public case watermark, or null. */
export function readWatermark(sequence) {
  const s = cleanSequence(sequence);
  if (!/[acgt]/.test(s) || !/[ACGT]/.test(s)) return null;
  const bitAt = (j) => (s[j] >= 'a' ? 1 : 0);
  const byteAt = (k) => {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bitAt(k * 8 + b);
    return v;
  };
  const len = byteAt(0);
  if (len === 0 || (len + 1) * 8 > s.length) return null;
  const data = new Uint8Array(len);
  for (let i = 0; i < len; i++) data[i] = byteAt(i + 1);
  if ((len + 1) * 16 <= s.length) {
    for (let i = 0; i <= len; i++) if (byteAt(len + 1 + i) !== (i === 0 ? len : data[i - 1])) return null;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(data);
  } catch {
    return null;
  }
}

/** Random point mutations (substitutions). Case is preserved. */
export function mutate(sequence, { count, rate } = {}) {
  const chars = cleanSequence(sequence).split('');
  const n = count ?? Math.round((rate ?? 0.001) * chars.length);
  if (n > chars.length) throw new GenomeCipherError('INPUT', 'More mutations than bases.');
  const picked = new Set();
  while (picked.size < n) picked.add(new DataView(randomBytes(4).buffer).getUint32(0) % chars.length);
  for (const p of picked) {
    const lower = chars[p] >= 'a';
    const options = 'ACGT'.replace(chars[p].toUpperCase(), '');
    const nb = options[randomBytes(1)[0] % 3];
    chars[p] = lower ? nb.toLowerCase() : nb;
  }
  return { sequence: chars.join(''), positions: [...picked].sort((a, b) => a - b) };
}
