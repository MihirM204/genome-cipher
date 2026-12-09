// Genome Cipher: encryption that lives in DNA.
//
// Three ways to write the same encrypted envelope:
//   gene  one realistic protein-coding gene with a keyed exon/intron layout
//   glow  hidden in the synonymous codons of a real protein (it still makes that protein)
//   pool  a fountain-coded pool of synthesis-ready oligos for real DNA storage
//
// Lock it with a passphrase, or encrypt it to public keys, and optionally sign it.

import { encodeGene, decodeGene, inspectGene, isGene, GENE_DEFAULTS } from './gene.js';
import { hideInGene, revealFromGene, glowCapacity, translate, resolveProtein } from './glow.js';
import { encodePool, decodePool as decodePoolRaw, simulateSequencing, looksLikePool, parseRead, POOL, OLIGO_LENGTH } from './pool.js';
import { cleanSequence, gcContent, readWatermark, parseRecords } from './sequence.js';
import { credsFrom, createQuorum } from './envelope.js';
import { GenomeCipherError } from './errors.js';
import { PROTEINS } from './proteins.js';

export { GenomeCipherError } from './errors.js';
export { CODON_TO_AA, AA_TO_CODONS } from './code.js';
export { PROTEINS } from './proteins.js';
export { generateIdentity, parseIdentity, parsePublicKey, publicKeyOf } from './keys.js';
export { parseShare, createQuorum, parseExpiry } from './envelope.js';
export { fingerprintGlyph, fingerprintArt, glyphPath } from './glyph.js';
export {
  toFasta,
  readWatermark,
  mutate,
  checkSynthesis,
  reverseComplement,
  gcContent,
  maxHomopolymer,
  findSites,
  parseRecords,
  RESTRICTION_SITES,
} from './sequence.js';
export { hideInGene, revealFromGene, glowCapacity, translate } from './glow.js';
export { encodePool, simulateSequencing, POOL, OLIGO_LENGTH } from './pool.js';

/** Decode an oligo pool's reads. Same checks as decodeDetailed, including expiry. */
export async function decodePool(reads, key) {
  return decodeDetailed(Array.isArray(reads) ? reads.join('\n') : reads, { ...credsFrom(key), mode: 'pool' });
}

export const VERSION = 2;
export const DEFAULTS = GENE_DEFAULTS;

/** Normalise (input, keyOrOptions, options) into encode options. */
function encodeOptions(key, options) {
  if (key && typeof key === 'object') return { ...key, ...options };
  const o = { ...options };
  if (typeof key === 'string' && key) o.passphrase = key;
  return o;
}

/**
 * Encode text or bytes. `key` is a passphrase, or null when
 * `options.recipients` is given.
 *
 * options.mode: 'gene' (default) | 'glow' | 'pool'
 */
export async function encodeDetailed(input, key, options = {}) {
  const o = encodeOptions(key, options);
  const mode = o.mode || 'gene';
  let shares;
  if (o.quorum) {
    if (o.recipients?.length || o.passphrase) {
      throw new GenomeCipherError('INPUT', 'Use a quorum, recipients or a passphrase, not more than one.');
    }
    if (mode === 'glow') throw new GenomeCipherError('INPUT', 'Glow mode supports passphrases only.');
    const q = await createQuorum(o.quorum.threshold, o.quorum.shares);
    o.quorum = q.quorum;
    shares = q.shares;
  }
  const withShares = (r) => (shares ? { ...r, shares } : r);
  if (mode === 'gene') return withShares(await encodeGene(input, o));
  if (mode === 'pool') {
    const r = await encodePool(input, o);
    return withShares({ ...r, sequence: o.format === 'csv' ? r.csv : r.fasta });
  }
  if (mode === 'glow') {
    if (o.expires) throw new GenomeCipherError('INPUT', 'Glow mode cannot carry an expiry date (it does not fit in one protein).');
    if (o.recipients?.length) throw new GenomeCipherError('INPUT', 'Glow mode supports passphrases only (public keys do not fit in one protein).');
    if (o.signWith) throw new GenomeCipherError('INPUT', 'Glow mode cannot carry a signature (it does not fit in one protein).');
    const g = { protein: o.protein, kdf: o.kdf, scryptLogN: o.scryptLogN, iterations: o.iterations };
    for (const k of Object.keys(g)) if (g[k] === undefined) delete g[k];
    const r = await hideInGene(input, o.passphrase, g);
    return { ...r, raw: r.sequence };
  }
  throw new GenomeCipherError('INPUT', `Unknown mode "${mode}". Use gene, glow or pool.`);
}

/** Encode and return just the output text. (For a quorum, use encodeDetailed to get the shares.) */
export async function encode(input, key, options = {}) {
  if (options?.quorum || key?.quorum) {
    throw new GenomeCipherError('INPUT', 'Quorum encoding returns shares too: use encodeDetailed() and keep result.shares.');
  }
  return (await encodeDetailed(input, key, options)).sequence;
}

/** Work out which mode produced some text: 'pool', 'gene', 'glow' or null. */
export function detectMode(text) {
  try {
    if (looksLikePool(text)) return 'pool';
    const recs = parseRecords(text);
    if (recs.length > 1 && recs.some((r) => parseRead(r))) return 'pool';
    const s = cleanSequence(text);
    if (isGene(s)) return 'gene';
    if (/^ATG/i.test(s) && s.length % 3 === 0 && s.length >= 120) return 'glow';
  } catch {
    return null;
  }
  return null;
}

/**
 * Decode any Genome Cipher output. `key` is a passphrase, a secret
 * identity (GC-SECRET-1-…), or {passphrase, identity, iterations, mode}.
 */
export async function decodeDetailed(text, key) {
  const creds = { ...credsFrom(key) };
  const r = await decodeAny(text, creds);
  if (creds.quorumReport) r.quorum = creds.quorumReport;
  if (r.expired && !creds.allowExpired) {
    throw Object.assign(
      new GenomeCipherError('EXPIRED', `This message expired on ${r.expiresAt}. Pass allowExpired to read it anyway.`),
      { expiresAt: r.expiresAt }
    );
  }
  return r;
}

async function decodeAny(text, creds) {
  const mode = creds.mode || detectMode(text);
  if (mode === 'pool') return decodePoolRaw(text, creds);
  if (mode === 'gene') return decodeGene(text, creds);
  if (mode === 'glow') {
    const g = { kdf: creds.kdf, scryptLogN: creds.scryptLogN, iterations: creds.iterations };
    for (const k of Object.keys(g)) if (g[k] === undefined) delete g[k];
    return revealFromGene(text, creds.passphrase, g);
  }
  throw new GenomeCipherError('FORMAT', 'This does not look like Genome Cipher output (gene, glowing gene or oligo pool).');
}

export async function decode(text, key) {
  const r = await decodeDetailed(text, key);
  return r.text ?? new TextDecoder().decode(r.bytes);
}

export async function decodeBytes(text, key) {
  return (await decodeDetailed(text, key)).bytes;
}

/** Public facts, readable without any key. */
export function inspect(text) {
  const mode = detectMode(text);
  if (mode === 'pool') {
    const recs = parseRecords(text);
    return { mode, records: recs.length, oligoLength: OLIGO_LENGTH, decodableAlone: recs.filter((r) => parseRead(r)).length };
  }
  const raw = cleanSequence(text);
  const info = { mode, bases: raw.length, gcContent: gcContent(raw), watermark: readWatermark(raw) };
  if (mode === 'gene') {
    Object.assign(info, inspectGene(raw));
    if (info.encryption === 'quorum') {
      delete info.kdf;
      delete info.iterations;
    }
  }
  if (mode === 'glow') {
    const protein = translate(raw);
    const known = Object.values(PROTEINS).find((p) => p.sequence === protein);
    Object.assign(info, glowCapacity(protein), {
      protein: known ? known.name : 'unrecognised protein',
      proteinSequence: protein,
      aminoAcids: protein.length,
    });
  }
  return info;
}

export { resolveProtein };
