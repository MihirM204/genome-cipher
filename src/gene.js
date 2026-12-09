// "Secret gene" renderer: an envelope written as one protein-coding gene
// with a keyed exon/intron layout. Reads format v2 and the older v1.
//
//   leader (12) | preamble (96) | envelope header | exons + introns | trailer (21)

import { rsEncode, rsDecode, rsEncodedLength } from './rs.js';
import {
  HEADER_ALPHABET,
  KOZAK,
  START_CODON,
  STOP_CODONS,
  POLYA_SIGNAL,
  keyedAlphabet,
  makeNibbleCode,
  bytesToCodons,
  codonsToBytes,
} from './code.js';
import { randomBytes, keyedStream, deriveKeys, aesDecrypt } from './crypto.js';
import { seal, parseHeader, unlock, openPayload, toPayload, credsFrom, headerLength } from './envelope.js';
import { cleanSequence, gcContent, applyWatermark, readWatermark, toFasta } from './sequence.js';
import { GenomeCipherError, AUTH_MESSAGE } from './errors.js';

export const GENE_DEFAULTS = Object.freeze({
  iterations: 600_000,
  pad: 64,
  ecc: 16,
  watermark: '',
  format: 'raw',
});

const LEADER = KOZAK + START_CODON; // 12
const PREAMBLE_LEN = 8;
const PREAMBLE_ECC = 8;
const PREAMBLE_BASES = (PREAMBLE_LEN + PREAMBLE_ECC) * 6; // 96
const HEADER_REGION_ECC = 16;
const TRAILER_LEN = 21;
const EXON_MIN = 8;
const EXON_SPAN = 41;
const INTRON_MIN = 24;
const INTRON_SPAN = 73;
const exonLen = (b) => EXON_MIN + (b % EXON_SPAN);
const intronLen = (b) => INTRON_MIN + (b % INTRON_SPAN);

const HEADER_CODE = makeNibbleCode(HEADER_ALPHABET);

function splitCodons(str) {
  const out = new Array(Math.floor(str.length / 3));
  for (let i = 0; i < out.length; i++) out[i] = str.substr(i * 3, 3);
  return out;
}

function makeIntron(length) {
  const r = randomBytes(length);
  let middle = '';
  for (let i = 0; i < length - 23; i++) middle += 'ACGT'[r[1 + i] & 3];
  let tract = '';
  for (let i = 0; i < 8; i++) tract += r[length - 1 - i] & 1 ? 'C' : 'T';
  return 'GT' + (r[0] & 1 ? 'A' : 'G') + 'AGT' + middle + 'TACTAAC' + tract + 'AG';
}

const publicCodons = (bytes, nsym) => bytesToCodons(rsEncode(bytes, nsym), HEADER_CODE, randomBytes).join('');

function readPublic(seq, start, nBytes, nsym) {
  const encLen = rsEncodedLength(nBytes, nsym);
  const bases = encLen * 6;
  if (start + bases > seq.length) throw new GenomeCipherError('FORMAT', 'Sequence is too short.');
  const { bytes } = codonsToBytes(splitCodons(seq.slice(start, start + bases)), HEADER_CODE);
  const r = rsDecode(bytes, nsym);
  return { data: r.data, corrected: r.corrected, end: start + bases };
}

/** Lay out body codons as exons separated by decoy introns. */
async function layoutBody(bodyCodons, structKey, label, push) {
  const n = bodyCodons.length;
  const layout = await keyedStream(structKey, label, 2 * (Math.ceil(n / EXON_MIN) + 2));
  let ci = 0;
  let k = 0;
  const counts = { exons: 0, introns: 0 };
  for (;;) {
    const e = exonLen(layout[k++]);
    if (e >= n - ci) {
      push('exon', bodyCodons.slice(ci, n).join(''));
      counts.exons++;
      return counts;
    }
    push('exon', bodyCodons.slice(ci, ci + e).join(''));
    counts.exons++;
    ci += e;
    push('intron', makeIntron(intronLen(layout[k++])));
    counts.introns++;
  }
}

/** Read exon codons back out using the keyed layout. */
async function readBody(seq, bodyStart, structKey, label, segments) {
  const bodyBases = seq.length - bodyStart - TRAILER_LEN;
  if (bodyBases <= 0) throw new GenomeCipherError('FORMAT', 'Sequence is too short.');
  const layout = await keyedStream(structKey, label, 2 * (Math.ceil(bodyBases / (3 * EXON_MIN)) + 2));
  const codons = [];
  let pos = bodyStart;
  let rem = bodyBases;
  let k = 0;
  for (;;) {
    if (rem <= 0 || k >= layout.length) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
    const e = exonLen(layout[k++]);
    const take = 3 * e >= rem ? rem : 3 * e;
    if (take % 3) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
    for (const c of splitCodons(seq.slice(pos, pos + take))) codons.push(c);
    segments.push({ type: 'exon', start: pos, end: pos + take });
    pos += take;
    rem -= take;
    if (rem === 0) break;
    const i = intronLen(layout[k++]);
    if (i >= rem) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
    segments.push({ type: 'intron', start: pos, end: pos + i });
    pos += i;
    rem -= i;
  }
  segments.push({ type: 'trailer', start: pos, end: seq.length });
  if (codons.length % 2) throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  return codons;
}

// ------------------------------------------------------------------ encode

export async function encodeGene(input, o) {
  const opts = { ...GENE_DEFAULTS, ...o };
  if (!(opts.ecc === 0 || (Number.isInteger(opts.ecc) && opts.ecc >= 2 && opts.ecc <= 128 && opts.ecc % 2 === 0))) {
    throw new GenomeCipherError('INPUT', 'ecc must be 0 or an even number from 2 to 128.');
  }
  const payload = toPayload(input, opts.filename);
  const { header, ciphertext, structKey } = await seal(payload, opts);
  const h = parseHeader(header);

  const preamble = new Uint8Array(PREAMBLE_LEN);
  preamble.set([2, opts.ecc, h.recipients]);

  const body = rsEncode(ciphertext, opts.ecc);
  const alphabet = keyedAlphabet(await keyedStream(structKey, 'genome-cipher/v2/aa-map', 17));
  const bodyCodons = bytesToCodons(body, makeNibbleCode(alphabet), randomBytes);

  const parts = [];
  const segments = [];
  let pos = 0;
  const push = (type, str) => {
    segments.push({ type, start: pos, end: pos + str.length });
    parts.push(str);
    pos += str.length;
  };
  push('leader', LEADER);
  push('header', publicCodons(preamble, PREAMBLE_ECC) + publicCodons(header, HEADER_REGION_ECC));
  const counts = await layoutBody(bodyCodons, structKey, 'genome-cipher/v2/layout', push);
  push('trailer', STOP_CODONS[randomBytes(1)[0] % 3] + POLYA_SIGNAL + 'A'.repeat(12));

  let raw = parts.join('');
  if (opts.watermark) raw = applyWatermark(raw, opts.watermark);
  return {
    sequence: opts.format === 'fasta' ? toFasta(raw) : raw,
    raw,
    segments,
    stats: {
      mode: 'gene',
      version: 2,
      encryption: h.mode,
      recipientsAtMost: h.recipients,
      kdf: h.kdf,
      signed: !!opts.signWith,
      inputBytes: payload.data.length,
      ciphertextBytes: ciphertext.length,
      eccBytes: body.length,
      codingCodons: bodyCodons.length,
      exons: counts.exons,
      introns: counts.introns,
      bases: raw.length,
      gcContent: gcContent(raw),
      ecc: opts.ecc,
      alphabet: alphabet.join(''),
    },
  };
}

// ------------------------------------------------------------------ decode

function tryPreamble(seq) {
  try {
    const r = readPublic(seq, LEADER.length, PREAMBLE_LEN, PREAMBLE_ECC);
    if (r.data[0] !== 2) return null;
    return { ecc: r.data[1], recipients: r.data[2], corrected: r.corrected, end: r.end };
  } catch {
    return null;
  }
}

/** True if the sequence looks like a Genome Cipher gene (v1 or v2). */
export function isGene(seq) {
  const s = seq.toUpperCase();
  if (s.length < 12 + 96 + TRAILER_LEN) return false;
  const mismatches = (a, b) => [...a].reduce((n, c, i) => n + (c !== b[i]), 0);
  // Tolerate point mutations in the fixed leader or poly-A tail.
  return mismatches(s.slice(0, 12), LEADER) <= 4 || mismatches(s.slice(-18), POLYA_SIGNAL + 'A'.repeat(12)) <= 4;
}

export async function decodeGene(sequence, keyOrOpts) {
  const creds = credsFrom(keyOrOpts);
  const raw = cleanSequence(sequence);
  const seq = raw.toUpperCase();
  if (seq.length < 12 + 96 + TRAILER_LEN) throw new GenomeCipherError('FORMAT', 'Sequence is too short to be a Genome Cipher gene.');
  const pre = tryPreamble(seq);
  if (!pre) return decodeV1(raw, seq, creds);

  let hr;
  try {
    hr = readPublic(seq, pre.end, headerLength(pre.recipients), HEADER_REGION_ECC);
  } catch (e) {
    if (e.code === 'FORMAT') throw e;
    throw new GenomeCipherError('CORRUPT', 'The header region is too damaged to read.');
  }
  const h = parseHeader(hr.data);
  const { aesKey, structKey } = await unlock(h, creds);
  const segments = [
    { type: 'leader', start: 0, end: LEADER.length },
    { type: 'header', start: LEADER.length, end: hr.end },
  ];
  const codons = await readBody(seq, hr.end, structKey, 'genome-cipher/v2/layout', segments);
  const alphabet = keyedAlphabet(await keyedStream(structKey, 'genome-cipher/v2/aa-map', 17));
  const { bytes } = codonsToBytes(codons, makeNibbleCode(alphabet));
  let body;
  try {
    body = rsDecode(bytes, pre.ecc);
  } catch {
    throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  }
  const result = await openPayload(h, aesKey, body.data);
  return {
    ...result,
    mode: 'gene',
    version: 2,
    encryption: h.mode,
    segments,
    corrected: { header: pre.corrected + hr.corrected, body: body.corrected },
    watermark: readWatermark(raw),
  };
}

// ------------------------------------------------- v1 (read-only support)

const V1 = { HEADER_LEN: 32, HEADER_ECC: 8, BODY_START: 252 };

async function decodeV1(raw, seq, creds) {
  if (typeof creds.passphrase !== 'string' || !creds.passphrase) {
    throw new GenomeCipherError('NEEDS_PASSPHRASE', 'This sequence is locked with a passphrase.');
  }
  let r;
  try {
    r = readPublic(seq, LEADER.length, V1.HEADER_LEN, V1.HEADER_ECC);
  } catch {
    throw new GenomeCipherError('CORRUPT', 'The header region is too damaged to read.');
  }
  const h = r.data;
  if (h[0] !== 1) throw new GenomeCipherError('FORMAT', `Unsupported format version ${h[0]}.`);
  const { aesKey, structKey } = await deriveKeys(creds.passphrase, h.slice(4, 20), h[1] * 10_000);
  const segments = [
    { type: 'leader', start: 0, end: LEADER.length },
    { type: 'header', start: LEADER.length, end: V1.BODY_START },
  ];
  const codons = await readBody(seq, V1.BODY_START, structKey, 'genome-cipher/v1/layout', segments);
  const alphabet = keyedAlphabet(await keyedStream(structKey, 'genome-cipher/v1/aa-map', 17));
  const { bytes } = codonsToBytes(codons, makeNibbleCode(alphabet));
  let body;
  let framed;
  try {
    body = rsDecode(bytes, h[2]);
    framed = await aesDecrypt(aesKey, h.slice(20, 32), h, body.data);
  } catch {
    throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  }
  const dv = new DataView(framed.buffer, framed.byteOffset);
  const kind = framed[0];
  const len = dv.getUint32(1);
  const nameLen = framed[5];
  if (6 + nameLen + len > framed.length) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is malformed.');
  const out = {
    kind: kind === 1 ? 'text' : kind === 2 ? 'file' : 'bytes',
    bytes: framed.slice(6 + nameLen, 6 + nameLen + len),
    filename: nameLen ? new TextDecoder().decode(framed.subarray(6, 6 + nameLen)) : undefined,
    signature: null,
    mode: 'gene',
    version: 1,
    encryption: 'passphrase',
    segments,
    corrected: { header: r.corrected, body: body.corrected },
    watermark: readWatermark(raw),
  };
  if (out.kind === 'text') out.text = new TextDecoder().decode(out.bytes);
  return out;
}

/** Public facts, readable without a key. */
export function inspectGene(seq) {
  const s = seq.toUpperCase();
  const pre = tryPreamble(s);
  if (pre) {
    try {
      const hr = readPublic(s, pre.end, headerLength(pre.recipients), HEADER_REGION_ECC);
      const h = parseHeader(hr.data);
      const info = { version: 2, encryption: h.mode, ecc: pre.ecc, headerRepairs: pre.corrected + hr.corrected };
      if (h.mode === 'recipients') info.recipientsAtMost = h.recipients;
      else if (h.kdf === 'scrypt') Object.assign(info, { kdf: 'scrypt', scryptLogN: h.scryptLogN });
      else Object.assign(info, { kdf: 'pbkdf2', iterations: h.iterations });
      return info;
    } catch (e) {
      return { version: 2, error: e.message };
    }
  }
  try {
    const r = readPublic(s, LEADER.length, V1.HEADER_LEN, V1.HEADER_ECC);
    return { version: r.data[0], encryption: 'passphrase', kdf: 'pbkdf2', iterations: r.data[1] * 10_000, ecc: r.data[2], headerRepairs: r.corrected };
  } catch {
    return { error: 'Header could not be read.' };
  }
}
