// The standard genetic code, plus the nibble <-> amino-acid alphabets
// that Genome Cipher uses to write bytes as protein-coding DNA.

const BASES = 'TCAG';
// Standard table, indexed 16*b1 + 4*b2 + b3 over T,C,A,G. '*' = stop.
const TABLE = 'FFLLSSSSYY**CC*WLLLLPPPPHHQQRRRRIIIMTTTTNNKKSSRRVVVVAAAADDEEGGGG';

/** codon string -> one-letter amino acid ('*' for stop) */
export const CODON_TO_AA = new Map();
/** amino acid -> list of synonymous codons */
export const AA_TO_CODONS = new Map();

for (let i = 0; i < 64; i++) {
  const codon = BASES[i >> 4] + BASES[(i >> 2) & 3] + BASES[i & 3];
  const aa = TABLE[i];
  CODON_TO_AA.set(codon, aa);
  if (!AA_TO_CODONS.has(aa)) AA_TO_CODONS.set(aa, []);
  AA_TO_CODONS.get(aa).push(codon);
}

/**
 * Amino acids that can carry data: every one with at least two synonymous
 * codons. Methionine (only ATG, the start codon), tryptophan (only TGG) and
 * stop are excluded, so a payload never contains an in-frame start or stop.
 */
export const CARRIER_AAS = 'ACDEFGHIKLNPQRSTVY'.split('');

/** Fixed, public nibble alphabet used for the header region. */
export const HEADER_ALPHABET = 'ACDEFGHIKLNPQRST'.split('');

export const START_CODON = 'ATG';
export const STOP_CODONS = ['TAA', 'TAG', 'TGA'];
export const KOZAK = 'GCCGCCACC';
export const POLYA_SIGNAL = 'AATAAA';

/**
 * Keyed alphabet: shuffle the 18 carrier amino acids with key-derived bytes
 * (Fisher-Yates) and keep the first 16. Each sender/key gets its own
 * "genetic code" for the body of the gene.
 */
export function keyedAlphabet(randomBytes) {
  const pool = CARRIER_AAS.slice();
  for (let i = pool.length - 1; i > 0; i--) {
    const j = randomBytes[pool.length - 1 - i] % (i + 1);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  return pool.slice(0, 16);
}

/** Build lookup tables for an alphabet of 16 amino acids. */
export function makeNibbleCode(alphabet) {
  const aaToNibble = new Map(alphabet.map((aa, i) => [aa, i]));
  return { alphabet, aaToNibble };
}

/**
 * Write bytes as codons. Each byte is two nibbles, each nibble an amino acid,
 * each amino acid a randomly chosen synonymous codon (like codon usage bias,
 * but uniform). The random choice is why the same message never encodes
 * to the same DNA twice, even before encryption.
 */
export function bytesToCodons(bytes, code, rand) {
  const out = new Array(bytes.length * 2);
  const r = rand(bytes.length * 2);
  for (let i = 0; i < bytes.length; i++) {
    for (let h = 0; h < 2; h++) {
      const nib = h === 0 ? bytes[i] >> 4 : bytes[i] & 15;
      const syn = AA_TO_CODONS.get(code.alphabet[nib]);
      out[2 * i + h] = syn[r[2 * i + h] % syn.length];
    }
  }
  return out;
}

/**
 * Read codons back into bytes. A codon whose amino acid is not in the
 * alphabet (a mutation) becomes nibble 0 and is left for Reed-Solomon to
 * repair. Synonymous ("silent") mutations need no repair at all.
 */
export function codonsToBytes(codons, code) {
  if (codons.length % 2) throw new Error('odd number of codons');
  const out = new Uint8Array(codons.length / 2);
  let unknown = 0;
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    for (let h = 0; h < 2; h++) {
      const aa = CODON_TO_AA.get(codons[2 * i + h]);
      let n = code.aaToNibble.get(aa);
      if (n === undefined) {
        n = 0;
        unknown++;
      }
      v = (v << 4) | n;
    }
    out[i] = v;
  }
  return { bytes: out, unknown };
}
