# Genome Cipher format, version 1

This document defines the exact sequence format, so that any implementation can read and write it, and states what the format does and does not protect.

## Overview

```
plaintext ─► frame + pad ─► AES-256-GCM ─► Reed-Solomon ─► keyed genetic code
          ─► random synonymous codons ─► keyed exon/intron layout ─► gene
```

A sequence is a string over `A C G T`. Readers must ignore letter case for decoding, ignore lines starting with `>` or `;` (FASTA headers and comments), and ignore whitespace and digits.

## Layout

| Region  | Length (bases) | Contents |
|---------|----------------|----------|
| Leader  | 12             | `GCCGCCACC` (Kozak consensus) + `ATG` (start codon) |
| Header  | 240            | 40 bytes as 80 codons, public alphabet |
| Body    | variable       | exons (coding) interleaved with introns (decoy) |
| Trailer | 21             | stop codon (`TAA`, `TAG` or `TGA`) + `AATAAA` + 12 × `A` |

## Byte-to-codon mapping

Each byte is split into two nibbles, high nibble first. Each nibble selects an amino acid from a 16-letter alphabet. Each amino acid is written as one of its synonymous codons from the standard genetic code, chosen uniformly at random by the writer.

- **Carrier amino acids** (18): `A C D E F G H I K L N P Q R S T V Y`. Methionine, tryptophan and stop are never used, so the coding region has no in-frame start or stop codons.
- **Header alphabet** (public, fixed): `A C D E F G H I K L N P Q R S T` → nibbles 0–15.
- **Body alphabet** (keyed): Fisher-Yates shuffle of the 18 carriers. For `i` from 17 down to 1, swap positions `i` and `s[17 − i] mod (i + 1)`, where `s` is the first 17 bytes of `Stream("genome-cipher/v1/aa-map")`. Take the first 16 as nibbles 0–15.

A reader maps any codon whose amino acid is outside the alphabet to nibble 0 and leaves the damage for Reed-Solomon to repair.

## Header (32 bytes + 8 parity)

| Offset | Size | Field |
|--------|------|-------|
| 0      | 1    | version = `1` |
| 1      | 1    | PBKDF2 iterations ÷ 10,000 (1–255) |
| 2      | 1    | body ECC parity bytes per codeword (0, or even 2–128) |
| 3      | 1    | reserved, `0` |
| 4      | 16   | salt |
| 20     | 12   | AES-GCM nonce |

The 32 bytes are protected by Reed-Solomon with 8 parity bytes (fixes 4 bad bytes). The 32 header bytes are also the AES-GCM additional authenticated data, so any change that survives repair fails authentication.

## Keys

```
bits      = PBKDF2-HMAC-SHA256(NFC(passphrase), salt, iterations, 512 bits)
aesKey    = bits[0..32)
structKey = bits[32..64)
Stream(label) = HMAC-SHA256(structKey, label || uint32_be(0))
             || HMAC-SHA256(structKey, label || uint32_be(1)) || …
```

## Payload frame (inside the encryption)

| Offset | Size | Field |
|--------|------|-------|
| 0      | 1    | kind: 0 = bytes, 1 = UTF-8 text, 2 = file |
| 1      | 4    | data length, big-endian |
| 5      | 1    | file name length `n` |
| 6      | n    | file name, UTF-8 |
| 6 + n  | len  | data |
| …      | …    | random padding up to a multiple of `pad` bytes |

The frame is encrypted with AES-256-GCM (`aesKey`, nonce, AAD = header), giving frame length + 16 bytes. The ciphertext is split into chunks of `255 − ecc` bytes, and each chunk gets `ecc` Reed-Solomon parity bytes (GF(2⁸), polynomial `0x11d`, generator roots α⁰…α^(ecc−1)). The last chunk may be shorter.

## Exon/intron layout

Let `L = Stream("genome-cipher/v1/layout")`, read one byte at a time. Exon lengths are `8 + (byte mod 41)` codons; intron lengths are `24 + (byte mod 73)` bases.

**Writer**, with `N` body codons:

```
loop:
  e = exon length from next byte
  if e ≥ remaining codons: write the remaining codons as the final exon; stop
  write e codons as an exon
  write an intron whose length comes from the next byte
```

**Reader**, with `B` body bases (total length − 252 − 21):

```
loop:
  e = exon length from next byte
  if 3e ≥ remaining bases: the rest is the final exon; stop
  read 3e bases as an exon
  skip an intron whose length comes from the next byte
```

These two loops always agree, so the reader never needs the message length. Intron contents are never read. Writers fill them with a `GT[A/G]AGT` donor site, random bases, a `TACTAAC` branch point, an 8-base pyrimidine tract and an `AG` acceptor site.

## Methylation watermark (optional, public)

Letter case carries a public bit stream. The pattern `[len][len bytes of UTF-8]` repeats over the whole sequence; base `j` is lowercase when bit `7 − (j mod 8)` of pattern byte `⌊j/8⌋ mod (len + 1)` is 1. Readers verify a second copy when it fits. The watermark is not encrypted or authenticated. Anyone can read it, and copying text through tools that change case destroys it.

## Threat model

**Protects against**
- Reading the message without the passphrase: AES-256-GCM, with keys stretched by PBKDF2.
- Undetected tampering: any change that error correction cannot undo fails GCM authentication.
- Recognizing repeated messages: fresh salt and nonce per message, random synonymous codons, random padding bytes.
- Learning exact message length: lengths are rounded up to the pad size.
- Random substitutions in storage or transmission: up to `ecc/2` bad bytes per 255-byte codeword in the body, and 4 in the header. Synonymous ("silent") mutations and anything inside introns need no repair.

**Does not protect against**
- Weak passphrases. PBKDF2 slows guessing, but a short or common passphrase can still be found. Use a long random one.
- Someone who knows the format. The leader, header and trailer are recognizable, and the header shows the version, iteration count and ECC level. The biology is camouflage, not secrecy; the security comes entirely from AES-GCM and the passphrase.
- Insertions or deletions of bases. These shift the reading frame and break decoding. Only substitutions are repaired.
- Biological plausibility under expert analysis. The output resembles a gene to a casual reader or a simple scanner, not to a bioinformatician.
- Watermark privacy. It is public by design.

## Versioning

Readers must reject unknown version numbers. Any change to this document that alters bytes on the wire requires a new version.
