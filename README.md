# Genome Cipher

Encryption that lives in DNA. Genome Cipher encrypts text or files with standard cryptography, then writes the result as DNA in one of three ways:

| Mode | What you get | Good for |
|---|---|---|
| **gene** (default) | One realistic protein-coding gene: Kozak leader, `ATG`, exons, spliced-out introns, stop codon and poly-A tail | Any size of message, with mutation repair |
| **glow** | Your message hidden in the codon choices of a real protein. The DNA still encodes exactly that protein (EGFP by default) | Short secrets, up to 29 bytes in EGFP |
| **pool** | A set of short, independent DNA fragments using a fountain code | DNA data-storage experiments: decode from any large enough subset, in any order |

You can lock a message with a **passphrase** or encrypt it to one or more **public keys**, and you can **sign** it so recipients can see who sent it.

**[Try the live demo →](https://mihirm204.github.io/genome-cipher/)** It runs entirely in your browser.

```
>seq_121b07 synthetic construct, complete sequence, 1465 bp
GCCGCCACCATGGCGTGTGCTTGCTGTGCAGCTGCCAAGCAAACATTCTTGTGCAAGGAGGATGGCGAAC
…
```

## How it works

```
text ─► compress ─► frame + sign + pad ─► AES-256-GCM ─► envelope ─┬─► gene  (Reed-Solomon, keyed genetic code, exons/introns)
                                                        ├─► glow  (synonymous codons of a real protein)
                                                        └─► pool  (fountain code, error-corrected fragments)
```

| Layer | What it does | The biology behind it |
|---|---|---|
| **AES-256-GCM** | Encrypts and authenticates everything | — this is the actual lock |
| **scrypt or X25519** | Memory-hard passphrase stretching (128 MB per guess), or public-key encryption to up to 32 recipients, with decoys that hide the exact count | — |
| **Compression** | Shrinks compressible data before encryption (repetitive text gets up to ~25× shorter) | — |
| **Ed25519 signatures** | Prove who sent a message. Keys have DNA fingerprints like `TCACAA-CAGAGG-TCCAAT-TGTTCT` | — |
| **Reed-Solomon** | Repairs damaged bytes | DNA mismatch repair |
| **Synonymous codons** | Random codon choice; silent mutations change nothing | The degenerate genetic code |
| **Keyed alphabet and layout** | Your key decides which amino acids carry data and where the introns go | A private genetic code; RNA splicing |
| **Fountain code** | Any large enough subset of fragments rebuilds the data | — |
| **Read consensus** | Groups noisy copies of a fragment and votes, column by column | How sequencing pipelines call bases |
| **Case watermark** | Optional public tag in upper/lower case | Methylation |

The byte-level format is in [SPEC.md](SPEC.md). Security notes and how to report a problem are in [SECURITY.md](SECURITY.md).

## Security, honestly

All the security comes from **AES-256-GCM and your passphrase or private key**. The biology is camouflage and resilience, not secrecy.

- **Use a long, random passphrase,** or use public keys. scrypt makes every guess slow and memory-hungry, but can't save a weak passphrase.
- **Anyone who knows the format can recognise a Genome Cipher gene,** and can see its mode, key-stretching cost, ECC level and an upper bound on the recipient count. They can't read it or change it undetected.
- **Compression can leak a little about content.** If an attacker could mix their own text into your message and watch the output size, use `--no-compress`.
- **Glow mode can be told apart from a natural gene** by statistical analysis, because codons are chosen uniformly rather than with an organism's real codon bias.
- **Gene and glow modes repair substitutions, not insertions or deletions.** Pool mode handles both.
- **This project hasn't had an independent security audit.** For high-stakes secrets, use a well-reviewed tool such as [age](https://age-encryption.org).

## Command line

```bash
npm install -g genome-cipher        # or, from a clone: node bin/genome-cipher.js

# passphrase
genome-cipher encode "meet at noon" --fasta -o note.fasta    # prompts for a passphrase
genome-cipher decode -i note.fasta

# public keys and signatures
genome-cipher keygen -o me.key                               # prints your public key
genome-cipher encode "launch at dawn" -r gcpub1… --sign me.key -o note.dna
genome-cipher decode -i note.dna --identity me.key           # shows who signed it

# glow mode
genome-cipher encode "meet 9pm" --mode glow -o gfp.dna       # hidden in EGFP
genome-cipher capacity EGFP

# pool mode
genome-cipher encode -i photo.jpg --mode pool -o pool.fasta
genome-cipher simulate -i pool.fasta --coverage 8 --sub 0.03 --ins 0.01 --del 0.01 | genome-cipher decode

# tools
genome-cipher inspect -i note.dna                            # public facts, no key needed
genome-cipher mutate --count 10 -i note.dna | genome-cipher decode
genome-cipher check -i note.dna                              # GC content, base runs, enzyme sites
```

New in 2.1: `--scrypt-logn <n>`, `--kdf pbkdf2`, `--no-compress` and `--exact-recipients`.

Give the passphrase with `--key-file <file>`, the `GENOME_CIPHER_KEY` environment variable, or `--key` (visible in shell history). Otherwise you're prompted. `decode` works out the mode by itself. Run `genome-cipher --help` for every option.

## Library (JavaScript)

Works in Node 20.12+ and modern browsers. Passphrase modes need Chrome 103+, Firefox 113+ or Safari 16.4+; public keys and signatures also need X25519/Ed25519 support (Chrome 137+, Firefox 129+, Safari 17+). It uses the Web Crypto API plus one small, audited dependency ([`@noble/hashes`](https://github.com/paulmillr/noble-hashes), for scrypt).

```js
import * as gc from 'genome-cipher';

// passphrase
const gene = await gc.encode('The eagle flies at midnight', 'correct horse battery staple');
await gc.decode(gene, 'correct horse battery staple');

// public keys + signature
const alice = await gc.generateIdentity();   // { secret, publicKey, fingerprint }
const bob = await gc.generateIdentity();
const note = await gc.encode('for Bob', null, { recipients: [bob.publicKey], signWith: alice.secret });
const d = await gc.decodeDetailed(note, bob.secret);
d.text;                                       // 'for Bob'
d.signature;                                  // { valid: true, publicKey, fingerprint }

// other modes
await gc.encode('meet 9pm', 'pw', { mode: 'glow' });              // protein: 'EGFP' or any amino-acid string
await gc.encode(fileBytes, 'pw', { mode: 'pool', filename: 'photo.jpg' });
```

| Function | Returns |
|---|---|
| `encode(input, key, opts)` | output text. `input` is a string or `Uint8Array`; `key` is a passphrase, or `null` with `opts.recipients` |
| `decode(text, key)` / `decodeBytes(text, key)` | text / bytes, any mode. `key` is a passphrase, a secret key, or `{ passphrase, identity, iterations }` |
| `encodeDetailed` / `decodeDetailed` | the same plus region maps, stats, repair counts, signature and watermark |
| `generateIdentity()`, `publicKeyOf(secret)`, `parsePublicKey(str)` | identities |
| `hideInGene`, `revealFromGene`, `glowCapacity(protein)`, `translate(dna)` | glow mode |
| `encodePool`, `decodePool`, `simulateSequencing(oligos, opts)` | pool mode |
| `detectMode(text)`, `inspect(text)` | which mode, and public facts |
| `mutate`, `checkSynthesis`, `readWatermark`, `toFasta`, `reverseComplement` | utilities |

**Encode options:** `mode`, `recipients`, `signWith`, `scryptLogN` (10–20, default 17 = 128 MB), `kdf` (`'pbkdf2'` with `iterations`, for compatibility), `compress` (default on), `hideRecipientCount` (default on), `ecc` (gene, default 16), `pad` (default 64), `watermark`, `format` (`'raw'` or `'fasta'` for gene; `'fasta'` or `'csv'` for pool), `filename`, `protein` (glow), `redundancy` (pool, default 0.5).

**Errors** are `GenomeCipherError` with a `code`: `INPUT`, `FORMAT`, `KEY`, `CAPACITY`, `CORRUPT`, `AUTH_FAILED`, `NEEDS_PASSPHRASE` or `NEEDS_IDENTITY`.

## Library (Python)

The Python port reads and writes the same formats, so a sequence made in one language decodes in the other.

```bash
cd python && pip install .
```

```python
import genome_cipher as gc

seq = gc.encode("hello", "my passphrase")
gc.decode(seq, "my passphrase")

alice, bob = gc.generate_identity(), gc.generate_identity()
note = gc.encode("hi", None, recipients=[bob["publicKey"]], sign_with=alice["secret"])
gc.decode_detailed(note, bob["secret"])["signature"]

gc.encode("meet 9pm", "pw", mode="glow")
gc.encode(b"...", "pw", mode="pool")
```

Options use Python names: `scrypt_log_n`, `kdf`, `compress`, `hide_recipient_count`. There is also a small command line: `python -m genome_cipher encode | decode | keygen | inspect`. The sequencing simulator and `mutate` are JavaScript-only.

## How well pool mode recovers data

These results come from the built-in sequencing simulator. "Large" is a 720-byte incompressible message (35 chunks, 20 trials each); "small" is a short message that compresses to 5 chunks (40 trials each):

| Conditions | Large pool | Small pool |
|---|---|---|
| 5× coverage, 0.5% substitutions, 0.05% insertions/deletions, 2% fragments lost | 20 / 20 | 40 / 40 |
| 3× coverage, 1% substitutions, 0.2% insertions, 0.2% deletions, 10% lost | 20 / 20 | 40 / 40 |
| 8× coverage, 3% substitutions, 1% insertions, 1% deletions (nanopore-like) | 20 / 20 | 40 / 40 |

With no read errors, a pool decodes from a random 1.3× the minimum number of fragments: 0 failures in 300 trials. A 200 KB file encodes in about 2 seconds and decodes in about 8. These are simulations, not lab results.

## Development

```bash
npm install
npm test             # 60 JavaScript tests, including fuzzing and the published test vectors
npm run test:cross   # JavaScript ↔ Python compatibility (needs Python 3.9+ and `pip install cryptography pytest`)
npm run build        # bundles the library into docs/index.html
node scripts/make-vectors.js   # regenerate test/vectors/current.json (legacy.json must never change)
```

**Test vectors.** `test/vectors/legacy.json` and `current.json` hold sequences with their keys and expected plaintext. Any implementation of [SPEC.md](SPEC.md) should decode all of them; the JavaScript and Python test suites both check this.

To publish the demo, go to **Settings → Pages → Deploy from a branch → `main` / `docs`**.

```
src/index.js      public API and mode detection
src/envelope.js   encryption, recipients, signatures, framing
src/keys.js       identities and fingerprints
src/gene.js       gene mode (writes v2, reads v1 and v2)
src/glow.js       glow mode     src/proteins.js  built-in carrier proteins
src/pool.js       pool mode     src/fountain.js  fountain code + precode
src/consensus.js  read clustering and alignment consensus
src/code.js       genetic code  src/rs.js        Reed-Solomon
src/crypto.js     Web Crypto wrappers
src/sequence.js   FASTA/FASTQ, watermark, checks
python/           Python port and its tests
test/             JavaScript tests, fuzz tests, test vectors, cross-language tests
bin/              command line
demo/ → docs/     demo page source → built page
```

## License

MIT © Mihir Mahale
