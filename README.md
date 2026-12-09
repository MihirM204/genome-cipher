# Genome Cipher

Encrypt a message into a sequence that reads like a real protein-coding gene. It has a Kozak leader, an `ATG` start codon, exons, spliced-out introns, a stop codon and a poly-A tail. Only your passphrase brings the message back, and it survives point mutations along the way.

```
>seq_121b07 synthetic construct, complete sequence, 1069 bp
GCCGCCACCATGGCGTGTGCTTGCTGTGCAGCTGCCAAGCAAACATTCTTGTGCAAGGAGGATGGCGAAC
GCAACGGTTGTCGTCCGGAACAGCATGAGGGGGCAAAAAAAGCAGGTCAGCATTTCCACAGACATTGTCG
…
```

**[Try the live demo →](https://mihirm204.github.io/genome-cipher/)** It runs entirely in your browser.

## How it works

```
text ─► frame + pad ─► AES-256-GCM ─► Reed-Solomon ─► keyed genetic code
     ─► random synonymous codons ─► keyed exon/intron layout ─► gene
```

| Layer | What it does | The biology behind it |
|---|---|---|
| **AES-256-GCM + PBKDF2** | Encrypts and authenticates. The passphrase is stretched with 600,000 PBKDF2 rounds. | — this layer is the actual lock |
| **Salt, nonce, padding** | Each encode is unique, and lengths are rounded up. | — |
| **Reed-Solomon** | Parity bytes repair damaged data, by default 8 bytes per 255-byte block. | DNA mismatch repair |
| **Synonymous codons** | Each nibble becomes an amino acid, and each amino acid becomes one of its codons, chosen at random. | The degenerate genetic code; silent mutations |
| **Keyed alphabet** | Your key chooses which 16 of 18 amino acids carry data, and in what order. | A private genetic code |
| **Exon/intron layout** | Your key decides where data is split. Decoy introns with real `GT…AG` splice signals fill the gaps. | RNA splicing |
| **Gene structure** | Kozak + `ATG` leader, no in-frame stops, stop codon, `AATAAA` poly-A signal and tail. | Eukaryotic gene anatomy |
| **Methylation watermark** | An optional public tag hidden in upper/lower case. | Epigenetic marks |
| **FASTA output** | Standard bioinformatics file format. | Batesian mimicry: it blends in |

The full byte-level format and threat model are in [SPEC.md](SPEC.md).

## Security, honestly

The security comes entirely from **AES-256-GCM and your passphrase**. The biology is camouflage and resilience, not secrecy. Anyone who knows this format can recognize a Genome Cipher sequence, but without the passphrase they can't read it or change it undetected.

- **Use a long, random passphrase.** Four or more random words is a good start. PBKDF2 slows guessing but can't save a weak passphrase.
- **Substitutions are repaired; insertions and deletions are not.** A missing or extra base breaks the reading frame.
- **The watermark is public.** Anyone can read it.
- This project hasn't had an independent security audit. For high-stakes secrets, use a well-reviewed tool such as [age](https://age-encryption.org).

## Command line

```bash
npm install -g genome-cipher        # or run from a clone: node bin/genome-cipher.js

genome-cipher encode "meet at noon" --fasta -o note.fasta     # prompts for a passphrase
genome-cipher decode -i note.fasta
genome-cipher encode -i report.pdf -o report.dna              # files keep their name
genome-cipher inspect -i note.fasta                           # public header, no key needed
genome-cipher mutate --count 10 -i note.fasta | genome-cipher decode
```

Supply the passphrase with `--key-file <file>`, the `GENOME_CIPHER_KEY` environment variable, or `--key` (visible in shell history). Otherwise you're prompted. Run `genome-cipher --help` for all options.

## Library

Works in Node 18+ and modern browsers (it uses the Web Crypto API).

```js
import { encode, decode, encodeDetailed, decodeDetailed, inspect, mutate } from 'genome-cipher';

const gene = await encode('The eagle flies at midnight', 'correct horse battery staple', {
  format: 'fasta',      // 'raw' (default) or 'fasta'
  ecc: 16,              // parity bytes per codeword: 0, or even 2–128
  iterations: 600_000,  // PBKDF2 rounds
  pad: 64,              // round plaintext up to a multiple of this
  watermark: 'lab-7',   // optional public tag
});

await decode(gene, 'correct horse battery staple'); // → 'The eagle flies at midnight'
```

| Function | Returns |
|---|---|
| `encode(input, key, opts)` | sequence string; `input` is a string or `Uint8Array` (pass `filename` to keep a file name) |
| `decode(seq, key)` | text |
| `decodeBytes(seq, key)` | `Uint8Array` |
| `encodeDetailed` / `decodeDetailed` | the result plus region map, statistics and repair counts |
| `inspect(seq)` | public facts: version, iterations, ECC level, watermark |
| `readWatermark(seq)` | watermark text or `null` |
| `mutate(seq, { count \| rate })` | a damaged copy, for testing |
| `toFasta(seq)` | FASTA-wrapped sequence |

Errors are `GenomeCipherError` with a `code` of `INPUT`, `FORMAT`, `CORRUPT` or `AUTH_FAILED`.

## Development

```bash
npm install
npm test          # 19 tests: round trips, tampering, mutation repair, frequency analysis, gene structure
npm run build     # bundles the library into docs/index.html
```

To publish the demo, go to **Settings → Pages → Deploy from a branch → `main` / `docs`**.

```
src/index.js     format, encode/decode
src/code.js      genetic code and codon mapping
src/crypto.js    Web Crypto wrappers (PBKDF2, AES-GCM, HMAC stream)
src/rs.js        Reed-Solomon over GF(256)
bin/             CLI
demo/            demo page source
docs/            built demo (GitHub Pages)
test/            node:test suite
```

## Ideas for later

- Sync markers so the decoder can resynchronize after insertions and deletions
- Argon2id key stretching (memory-hard) once it's widely available in Web Crypto
- A Python port that reads and writes the same format
- Codon-usage bias tables, so output matches a chosen organism's statistics

## License

MIT © Mihir Mahale
