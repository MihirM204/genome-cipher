# Security

## Status

Genome Cipher is an experimental project. **It has not had an independent security audit.** For data where a mistake would be costly, use a mature, reviewed tool such as [age](https://age-encryption.org).

## What protects your data

Genome Cipher does not invent cryptography. Every security property comes from standard, widely reviewed primitives:

| Purpose | Primitive | Implementation |
|---|---|---|
| Encryption and integrity | AES-256-GCM | Web Crypto API / Python `cryptography` |
| Passphrase stretching | scrypt (N = 2¹⁷, r = 8, p = 1 by default) | [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (independently audited) / Python `hashlib` |
| Public-key encryption | X25519 + HKDF-SHA256 | Web Crypto API / `cryptography` |
| Signatures | Ed25519 | Web Crypto API / `cryptography` |
| Quorum (k-of-n) | Shamir secret sharing over GF(2⁸) | Small, self-contained (`src/shamir.js`), tested against every subset |

The DNA layers (codons, introns, fountain codes, error correction) add camouflage and damage tolerance. **They add no secrecy.** Someone who knows the format can recognise a Genome Cipher sequence and read its public header.

## Known limitations

These are design limits, documented in detail in [SPEC.md](SPEC.md#threat-model):

- **Weak passphrases can be guessed.** scrypt makes each guess slow and memory-hungry, but a short or common passphrase is still at risk. Use a long random passphrase, or public keys.
- **Headers are public.** They show the mode, the key-stretching cost, the error-correction level and an upper bound on the number of recipients (a power of two, thanks to decoy entries).
- **Compression can leak information** about how compressible a message is. Padding to 64 bytes blunts this. If an attacker can mix their own text into a message alongside a secret and watch the output size, turn compression off (`compress: false` or `--no-compress`).
- **Glow mode** uses a 64-bit authentication tag (to fit inside one protein), so forging a message succeeds with probability 2⁻⁶⁴ per attempt. Its codon statistics also differ from natural genes.
- **Expiry dates are advisory.** They are encrypted and signed, so outsiders can't change them, but a key holder with modified software can ignore them.
- **Quorum shares are only as safe as their holders.** Any *k* holders together can open the message; deliver each share privately. Shares carry a 32-bit check value of the key, which helps spot bad shares and reveals nothing useful.
- **Key pictures are a recognition aid,** like SSH's randomart. For high-stakes checks, compare the full fingerprint text too.
- **No forward secrecy.** If a private key leaks, every message encrypted to it can be read. This is also true of age and PGP.
- **Side channels** in the underlying libraries are out of scope.

## How this project is tested

- 68 JavaScript tests and 42 Python tests, including round trips, wrong keys, tampering, mutation repair and frequency analysis.
- An **evolutionary, coverage-guided fuzzer** (`npm run fuzz`) breeds inputs that reach new code, and saves anything that crashes or runs slowly. CI runs it on every push.
- **Fuzz tests** feed thousands of damaged, truncated and random inputs to the decoder. They check that it always fails with a `GenomeCipherError` and never crashes, and that a hostile header cannot demand excessive memory.
- **Published test vectors** in [`test/vectors/`](test/vectors/). Both implementations must decode every one of them, and old vectors must keep decoding forever.
- **Two independent implementations** (JavaScript and Python), checked against each other in both directions.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting instead (**Security → Report a vulnerability** on the repository). Include the steps to reproduce, and expect a reply within a week.

Please don't test against other people's data.
