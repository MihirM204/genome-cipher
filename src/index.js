// Genome Cipher: authenticated encryption dressed as a protein-coding gene.
//
//   text ─► frame + pad ─► AES-256-GCM ─► Reed-Solomon ─► keyed genetic code
//        ─► random synonymous codons ─► keyed exon/intron layout ─► gene
//
// See SPEC.md for the exact format and the threat model.

import { rsEncode, rsDecode } from './rs.js';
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
import { randomBytes, deriveKeys, aesEncrypt, aesDecrypt, keyedStream } from './crypto.js';

export { CODON_TO_AA } from './code.js';

export const VERSION = 1;

export const DEFAULTS = Object.freeze({
  iterations: 600_000, // PBKDF2 rounds, stored in units of 10,000
  pad: 64, // pad the framed plaintext to a multiple of this many bytes
  ecc: 16, // Reed-Solomon parity bytes per 255-byte codeword (fixes ecc/2 bad bytes)
  watermark: '', // public text hidden in upper/lower case ("methylation")
  format: 'raw', // 'raw' or 'fasta'
  filename: undefined, // set to store a file name with binary input
});

const HEADER_LEN = 32;
const HEADER_ECC = 8;
const LEADER = KOZAK + START_CODON; // 12 bases
const HEADER_BASES = (HEADER_LEN + HEADER_ECC) * 2 * 3; // 240 bases
const BODY_START = LEADER.length + HEADER_BASES; // 252
const TRAILER_LEN = 3 + POLYA_SIGNAL.length + 12; // 21
const EXON_MIN = 8;
const EXON_SPAN = 41; // exons are 8..48 codons
const INTRON_MIN = 24;
const INTRON_SPAN = 73; // introns are 24..96 bases
const KIND = { BYTES: 0, TEXT: 1, FILE: 2 };
const LABEL_LAYOUT = 'genome-cipher/v1/layout';
const LABEL_ALPHABET = 'genome-cipher/v1/aa-map';

const enc = new TextEncoder();

export class GenomeCipherError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GenomeCipherError';
    this.code = code;
  }
}

const AUTH_MESSAGE = 'Could not decode: wrong passphrase, or the sequence was changed beyond repair.';

// ---------------------------------------------------------------- framing

function frame(kind, data, filename, pad) {
  const name = enc.encode(filename || '');
  if (name.length > 255) throw new GenomeCipherError('INPUT', 'File name is longer than 255 bytes.');
  const len = 1 + 4 + 1 + name.length + data.length;
  const total = pad > 1 ? Math.ceil(len / pad) * pad : len;
  const buf = randomBytes(total); // padding bytes stay random
  const dv = new DataView(buf.buffer);
  buf[0] = kind;
  dv.setUint32(1, data.length);
  buf[5] = name.length;
  buf.set(name, 6);
  buf.set(data, 6 + name.length);
  return buf;
}

function unframe(buf) {
  if (buf.length < 6) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is too short.');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const kind = buf[0];
  const len = dv.getUint32(1);
  const nameLen = buf[5];
  if (6 + nameLen + len > buf.length) throw new GenomeCipherError('CORRUPT', 'Decrypted payload is malformed.');
  const filename = nameLen ? new TextDecoder().decode(buf.subarray(6, 6 + nameLen)) : undefined;
  const bytes = buf.slice(6 + nameLen, 6 + nameLen + len);
  return { kind, bytes, filename };
}

// ---------------------------------------------------------------- helpers

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new GenomeCipherError('INPUT', 'Input must be a string, Uint8Array or ArrayBuffer.');
}

function checkPassphrase(p) {
  if (typeof p !== 'string' || p.length === 0) throw new GenomeCipherError('INPUT', 'A non-empty passphrase is required.');
}

function splitCodons(str) {
  const out = new Array(str.length / 3);
  for (let i = 0; i < out.length; i++) out[i] = str.substr(i * 3, 3);
  return out;
}

const randomBase = (b) => 'ACGT'[b & 3];

/** An intron: GT donor site ... branch point, pyrimidine tract, AG acceptor. */
function makeIntron(length) {
  const r = randomBytes(length);
  const donor = 'GT' + (r[0] & 1 ? 'A' : 'G') + 'AGT';
  let middle = '';
  for (let i = 0; i < length - 23; i++) middle += randomBase(r[1 + i]);
  let tract = '';
  for (let i = 0; i < 8; i++) tract += r[length - 1 - i] & 1 ? 'C' : 'T';
  return donor + middle + 'TACTAAC' + tract + 'AG';
}

const exonLen = (b) => EXON_MIN + (b % EXON_SPAN);
const intronLen = (b) => INTRON_MIN + (b % INTRON_SPAN);

/** Strip FASTA headers, whitespace and line numbers; keep letter case. */
function cleanSequence(text) {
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

function gcContent(seq) {
  let gc = 0;
  for (const ch of seq) if (ch === 'G' || ch === 'C' || ch === 'g' || ch === 'c') gc++;
  return seq.length ? gc / seq.length : 0;
}

// ------------------------------------------------------- methylation layer

function applyWatermark(seq, text) {
  const data = enc.encode(text);
  if (data.length > 255) throw new GenomeCipherError('INPUT', 'Watermark is longer than 255 bytes.');
  const pattern = new Uint8Array(data.length + 1);
  pattern[0] = data.length;
  pattern.set(data, 1);
  if (pattern.length * 8 > seq.length) throw new GenomeCipherError('INPUT', 'Watermark is too long for this sequence.');
  let out = '';
  for (let j = 0; j < seq.length; j++) {
    const byte = pattern[(j >> 3) % pattern.length];
    const bit = (byte >> (7 - (j & 7))) & 1;
    out += bit ? seq[j].toLowerCase() : seq[j];
  }
  return out;
}

/**
 * Read the public "methylation" watermark from letter case, if any.
 * Returns null when the sequence is all one case or the pattern is invalid.
 */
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
  // If a second copy fits, require it to match (rejects accidental mixed case).
  if ((len + 1) * 16 <= s.length) {
    for (let i = 0; i <= len; i++) if (byteAt(len + 1 + i) !== (i === 0 ? len : data[i - 1])) return null;
  }
  return new TextDecoder().decode(data);
}

// ---------------------------------------------------------------- output

/** Wrap a raw sequence as FASTA. */
export function toFasta(sequence, label) {
  const raw = cleanSequence(sequence);
  const id = Array.from(randomBytes(3), (b) => b.toString(16).padStart(2, '0')).join('');
  const head = `>${label || `seq_${id} synthetic construct, complete sequence, ${raw.length} bp`}`;
  const lines = [head];
  for (let i = 0; i < raw.length; i += 70) lines.push(raw.slice(i, i + 70));
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------- encode

/**
 * Encode and return the sequence plus a map of its regions and statistics.
 * @returns {Promise<{sequence: string, raw: string, segments: Array, stats: object}>}
 */
export async function encodeDetailed(input, passphrase, options = {}) {
  checkPassphrase(passphrase);
  const o = { ...DEFAULTS, ...options };
  if (!(o.ecc === 0 || (Number.isInteger(o.ecc) && o.ecc >= 2 && o.ecc <= 128 && o.ecc % 2 === 0))) {
    throw new GenomeCipherError('INPUT', 'ecc must be 0 or an even number from 2 to 128.');
  }
  if (!Number.isInteger(o.pad) || o.pad < 0 || o.pad > 65536) throw new GenomeCipherError('INPUT', 'pad must be an integer from 0 to 65536.');

  let kind, data;
  if (typeof input === 'string') {
    kind = KIND.TEXT;
    data = enc.encode(input);
  } else {
    kind = o.filename ? KIND.FILE : KIND.BYTES;
    data = toBytes(input);
  }

  const iterUnits = Math.min(255, Math.max(1, Math.round(o.iterations / 10_000)));
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const header = new Uint8Array(HEADER_LEN);
  header.set([VERSION, iterUnits, o.ecc, 0]);
  header.set(salt, 4);
  header.set(nonce, 20);

  const { aesKey, structKey } = await deriveKeys(passphrase, salt, iterUnits * 10_000);
  const framed = frame(kind, data, kind === KIND.FILE ? o.filename : '', o.pad);
  const ciphertext = await aesEncrypt(aesKey, nonce, header, framed);
  const body = rsEncode(ciphertext, o.ecc);

  const alphabet = keyedAlphabet(await keyedStream(structKey, LABEL_ALPHABET, 17));
  const bodyCodons = bytesToCodons(body, makeNibbleCode(alphabet), randomBytes);
  const headerCodons = bytesToCodons(rsEncode(header, HEADER_ECC), makeNibbleCode(HEADER_ALPHABET), randomBytes);

  const n = bodyCodons.length;
  const layout = await keyedStream(structKey, LABEL_LAYOUT, 2 * (Math.ceil(n / EXON_MIN) + 2));

  const parts = [];
  const segments = [];
  let pos = 0;
  const push = (type, str) => {
    segments.push({ type, start: pos, end: pos + str.length });
    parts.push(str);
    pos += str.length;
  };

  push('leader', LEADER);
  push('header', headerCodons.join(''));
  let ci = 0;
  let k = 0;
  let exons = 0;
  let introns = 0;
  for (;;) {
    const e = exonLen(layout[k++]);
    const rem = n - ci;
    if (e >= rem) {
      push('exon', bodyCodons.slice(ci, n).join(''));
      exons++;
      break;
    }
    push('exon', bodyCodons.slice(ci, ci + e).join(''));
    exons++;
    ci += e;
    push('intron', makeIntron(intronLen(layout[k++])));
    introns++;
  }
  const stop = STOP_CODONS[randomBytes(1)[0] % 3];
  push('trailer', stop + POLYA_SIGNAL + 'A'.repeat(12));

  let raw = parts.join('');
  if (o.watermark) raw = applyWatermark(raw, o.watermark);
  const sequence = o.format === 'fasta' ? toFasta(raw) : raw;

  return {
    sequence,
    raw,
    segments,
    stats: {
      version: VERSION,
      kind: Object.keys(KIND).find((key) => KIND[key] === kind).toLowerCase(),
      inputBytes: data.length,
      paddedBytes: framed.length,
      ciphertextBytes: ciphertext.length,
      eccBytes: body.length,
      codingCodons: n,
      exons,
      introns,
      bases: raw.length,
      gcContent: gcContent(raw),
      iterations: iterUnits * 10_000,
      ecc: o.ecc,
      alphabet: alphabet.join(''),
    },
  };
}

/** Encode text or bytes into a DNA sequence string. */
export async function encode(input, passphrase, options = {}) {
  return (await encodeDetailed(input, passphrase, options)).sequence;
}

// ---------------------------------------------------------------- decode

function readHeader(seq) {
  if (seq.length < BODY_START + TRAILER_LEN + 3) {
    throw new GenomeCipherError('FORMAT', 'Sequence is too short to be a Genome Cipher gene.');
  }
  const codons = splitCodons(seq.slice(LEADER.length, BODY_START));
  const { bytes } = codonsToBytes(codons, makeNibbleCode(HEADER_ALPHABET));
  let r;
  try {
    r = rsDecode(bytes, HEADER_ECC);
  } catch {
    throw new GenomeCipherError('CORRUPT', 'The header region is too damaged to read.');
  }
  const h = r.data;
  if (h[0] !== VERSION) throw new GenomeCipherError('FORMAT', `Unsupported format version ${h[0]}.`);
  return {
    header: h,
    corrected: r.corrected,
    version: h[0],
    iterations: h[1] * 10_000,
    ecc: h[2],
    salt: h.slice(4, 20),
    nonce: h.slice(20, 32),
  };
}

/**
 * Decode and return the payload plus metadata.
 * @returns {Promise<{kind: string, bytes: Uint8Array, text?: string, filename?: string, segments: Array, corrected: object, watermark: string|null}>}
 */
export async function decodeDetailed(sequence, passphrase) {
  checkPassphrase(passphrase);
  const raw = cleanSequence(sequence);
  const seq = raw.toUpperCase();
  const h = readHeader(seq);
  if (h.iterations < 10_000) throw new GenomeCipherError('FORMAT', 'Header has an invalid iteration count.');

  const { aesKey, structKey } = await deriveKeys(passphrase, h.salt, h.iterations);
  const bodyBases = seq.length - BODY_START - TRAILER_LEN;
  const layout = await keyedStream(structKey, LABEL_LAYOUT, 2 * (Math.ceil(bodyBases / (3 * EXON_MIN)) + 2));

  const segments = [
    { type: 'leader', start: 0, end: LEADER.length },
    { type: 'header', start: LEADER.length, end: BODY_START },
  ];
  const codons = [];
  let pos = BODY_START;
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

  const alphabet = keyedAlphabet(await keyedStream(structKey, LABEL_ALPHABET, 17));
  const { bytes } = codonsToBytes(codons, makeNibbleCode(alphabet));
  let body;
  try {
    body = rsDecode(bytes, h.ecc);
  } catch {
    throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  }
  let framed;
  try {
    framed = await aesDecrypt(aesKey, h.nonce, h.header, body.data);
  } catch {
    throw new GenomeCipherError('AUTH_FAILED', AUTH_MESSAGE);
  }
  const { kind, bytes: payload, filename } = unframe(framed);
  const kindName = kind === KIND.TEXT ? 'text' : kind === KIND.FILE ? 'file' : 'bytes';
  const result = {
    kind: kindName,
    bytes: payload,
    filename,
    segments,
    corrected: { header: h.corrected, body: body.corrected },
    watermark: readWatermark(raw),
    iterations: h.iterations,
    ecc: h.ecc,
  };
  if (kind === KIND.TEXT) result.text = new TextDecoder().decode(payload);
  return result;
}

/** Decode a sequence back to text. */
export async function decode(sequence, passphrase) {
  const r = await decodeDetailed(sequence, passphrase);
  return r.text ?? new TextDecoder().decode(r.bytes);
}

/** Decode a sequence back to raw bytes. */
export async function decodeBytes(sequence, passphrase) {
  return (await decodeDetailed(sequence, passphrase)).bytes;
}

// ---------------------------------------------------------------- tools

/** Public facts about a sequence, readable without the passphrase. */
export function inspect(sequence) {
  const raw = cleanSequence(sequence);
  const seq = raw.toUpperCase();
  const info = {
    bases: seq.length,
    gcContent: gcContent(seq),
    leaderIntact: seq.startsWith(LEADER),
    watermark: readWatermark(raw),
  };
  try {
    const h = readHeader(seq);
    Object.assign(info, { version: h.version, iterations: h.iterations, ecc: h.ecc, headerRepairs: h.corrected });
  } catch (e) {
    info.error = e.message;
  }
  return info;
}

/**
 * Introduce random point mutations (substitutions), for testing repair.
 * Letter case is preserved. FASTA input comes back as a raw sequence.
 */
export function mutate(sequence, { count, rate } = {}) {
  const chars = cleanSequence(sequence).split('');
  const n = count ?? Math.round((rate ?? 0.001) * chars.length);
  if (n > chars.length) throw new GenomeCipherError('INPUT', 'More mutations than bases.');
  const picked = new Set();
  while (picked.size < n) {
    const r = randomBytes(4);
    picked.add(new DataView(r.buffer).getUint32(0) % chars.length);
  }
  for (const p of picked) {
    const lower = chars[p] >= 'a';
    const cur = chars[p].toUpperCase();
    const options = 'ACGT'.replace(cur, '');
    const nb = options[randomBytes(1)[0] % 3];
    chars[p] = lower ? nb.toLowerCase() : nb;
  }
  return { sequence: chars.join(''), positions: [...picked].sort((a, b) => a - b) };
}
