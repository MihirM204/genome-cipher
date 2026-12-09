# Genome Cipher format, version 2

This document defines every byte and base that Genome Cipher writes, so independent implementations can interoperate. The JavaScript library (`src/`) and the Python port (`python/`) both follow it, and the cross-language tests check that they agree.

Version 2 adds public-key encryption, signatures and two new ways to write data as DNA. Revision 2.1 adds scrypt, compression, decoy recipient stanzas and masked pool droplets, marked **(2.1)**. Revision 2.2 adds quorum (k-of-n) encryption and expiry dates, marked **(2.2)**. In both cases readers must accept both the 2.1 and earlier encodings. Readers must also still accept version 1 genes (see [Version 1](#version-1-read-only)). Decryption test vectors are in `test/vectors/`.

## Contents

1. [Conventions](#conventions)
2. [The envelope](#the-envelope) (shared by gene and pool modes)
3. [Identities](#identities)
4. [Gene mode](#gene-mode)
5. [Glow mode](#glow-mode)
6. [Pool mode](#pool-mode)
7. [Version 1 (read-only)](#version-1-read-only)
8. [Threat model](#threat-model)

## Conventions

- Integers are big-endian. `||` is concatenation. `u32(x)` is 4 bytes.
- Sequences use `A C G T`. Readers ignore letter case, lines starting with `>` or `;`, whitespace and digits.
- **Genetic code:** the standard table. Codon order where it matters is stated explicitly.
- **Reed-Solomon (RS):** GF(2⁸), primitive polynomial `0x11d`, generator roots α⁰…α^(n−1) for `n` parity bytes. Data is split into chunks of `255 − n` bytes, and each chunk is followed by its `n` parity bytes (the last chunk may be shorter). `n = 0` means no coding.
- **Nibble codons:** a byte becomes two nibbles, high first. Each nibble selects an amino acid from a 16-letter alphabet, and each amino acid is written as any of its synonymous codons (writers choose uniformly at random). A reader maps a codon outside the alphabet to nibble 0 and leaves the damage to RS.
- **Public alphabet:** `A C D E F G H I K L N P Q R S T` → nibbles 0–15.
- **Carrier amino acids** (18): `A C D E F G H I K L N P Q R S T V Y`. Methionine, tryptophan and stop are never used, so coding regions contain no in-frame start or stop codons.
- **Keyed stream:** `Stream(key, label) = HMAC-SHA256(key, label || u32(0)) || HMAC-SHA256(key, label || u32(1)) || …`
- **splitmix32 PRNG**, used by pool mode:

  ```
  state = seed
  next():
    state = (state + 0x9E3779B9) mod 2³²
    z = state
    z = ((z xor (z >> 16)) × 0x85EBCA6B) mod 2³²
    z = ((z xor (z >> 13)) × 0xC2B2AE35) mod 2³²
    return z xor (z >> 16)
  ```

  Reference values: seed 42 gives `939911724, 3948730756, 321366731`.

## The envelope

A byte-level container. Gene mode and pool mode both carry one envelope.

### Header

The header is public. It is also the AES-GCM associated data, so any change to it fails authentication.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version = `2` |
| 1 | 1 | mode: `1` = passphrase with PBKDF2, `2` = recipients, `3` = passphrase with scrypt **(2.1)**, `4` = quorum **(2.2)** |
| 2 | 1 | mode 1: PBKDF2 iterations ÷ 10,000 (1–255). Mode 3: scrypt cost log₂N (10–20). Mode 4: threshold `k` (2–255). Otherwise `0` |
| 3 | 1 | mode 2: stanza count `n` (1–32), including decoys. Otherwise `0` |
| 4 | 16 | salt |
| 20 | 12 | AES-GCM nonce |
| 32 | 80 × n | recipient stanzas |

Header length is `32 + 80n`.

### Keys

**Passphrase mode, scrypt (mode 3, the default) (2.1)**

```
bits = scrypt(NFC(passphrase), salt, N = 2^(header[2]), r = 8, p = 1, 64 bytes)
```

Writers default to log₂N = 17 (128 MB). Readers must reject log₂N outside 10–20 before doing any work, so a hostile header cannot demand more than 1 GB of memory.

**Passphrase mode, PBKDF2 (mode 1)**

```
bits = PBKDF2-HMAC-SHA256(NFC(passphrase), salt, iterations, 64 bytes)
```

**Recipients mode.** The writer picks a random 32-byte `fileKey`, then:

```
bits = HKDF-SHA256(ikm = fileKey, salt = salt, info = "genome-cipher/v2/keys", 64 bytes)
```

For each recipient public key `R` (its X25519 half), the writer makes an 80-byte stanza:

```
eph       = fresh X25519 key pair
shared    = X25519(eph.private, R)              # reject an all-zero result
kek       = HKDF-SHA256(shared, salt = eph.public || R, info = "genome-cipher/v2/wrap", 32 bytes)
stanza    = eph.public (32) || AES-256-GCM(kek, nonce = 0¹², aad = header[0..32), fileKey) (48)
```

A reader tries each stanza with its own X25519 key and uses the first one that authenticates. Stanzas do not name their recipient.

**Quorum mode (mode 4) (2.2).** The writer picks a random 32-byte `fileKey` and derives keys exactly as in recipients mode:

```
bits = HKDF-SHA256(ikm = fileKey, salt = salt, info = "genome-cipher/v2/keys", 64 bytes)
```

It then splits `fileKey` with Shamir secret sharing over GF(2⁸): AES polynomial `0x11b`, generator `3`. For each byte, it uses a random polynomial of degree `k − 1` whose constant term is that byte, evaluated at x = 1…n. Any `k` shares rebuild `fileKey` by Lagrange interpolation at 0; `k − 1` shares reveal nothing. The header holds only `k`; shares are delivered out of band.

A share is the string `gcshare1` + base64url of 51 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | message id: `salt[0..8)` from the header, so shares can't be mixed between messages |
| 8 | 1 | x (1–255) |
| 9 | 1 | threshold `k` |
| 10 | 1 | total `n` |
| 11 | 32 | y: the share of `fileKey` |
| 43 | 4 | check: SHA-256("genome-cipher/v2/quorum-check" ‖ fileKey)[0..4) |
| 47 | 4 | SHA-256(bytes 0..47)[0..4), a typo-catching checksum |

Readers reject shares whose message id differs from the header's. They take the check value most shares agree on, then try `k`-subsets of the distinct shares (at most 5,000) until one rebuilds a key with that check value. A share that disagrees with the recovered key is reported as bad. The check value tells holders nothing useful: it is 32 bits of a hash of a random 256-bit key.

**Decoys (2.1).** By default, writers round the stanza count up to the next power of two by adding 80-byte stanzas of random bytes, and shuffle the order. Decoys are indistinguishable from real stanzas, so the header shows only an upper bound on the number of recipients. Readers need no special handling: decoys never authenticate.

Then `aesKey = bits[0..32)` and `structKey = bits[32..64)`. The structure key drives gene-mode layout only.

### Frame

The frame is the plaintext inside the encryption.

| Field | Size |
|---|---|
| kind: `0` bytes, `1` UTF-8 text, `2` file | 1 |
| flags: bit 0 = signed; bit 1 = data is raw-DEFLATE compressed **(2.1)**; bit 2 = has expiry **(2.2)** | 1 |
| data length `len` | 4 |
| file name length `m` | 1 |
| file name, UTF-8 | m |
| expiry: seconds since 1970, unsigned (only if flag bit 2) **(2.2)** | 8 |
| data | len |
| signature block (if signed) | 128 |
| random padding, up to a multiple of `pad` bytes (default 64) | … |

Call the first `7 + m + (8 if expiring) + len` bytes the frame **body**. The signature block is:

```
signer X25519 public (32) || signer Ed25519 public (32) ||
Ed25519-Sign("genome-cipher/v2/sig2" || header || body || signer X25519 public) (64)      (2.2.1)
```

The signature covers the signer's X25519 key too, so nobody who holds the message key (for example, another recipient) can swap in a different encryption key next to a genuine signature. Before 2.2.1, signatures covered `"genome-cipher/v2/sig" || header || body` only. Readers try the 2.2.1 form first, then the older one; a signature that verifies only in the older form is reported as valid but **legacy**, meaning the X25519 key shown beside it is not authenticated. New signatures never verify in the older form, so they cannot be downgraded.

Readers report the signer's public key and whether the signature is valid. Deciding whether to trust that key is up to the reader.

**Expiry (2.2).** The expiry sits inside the encryption and, when signed, under the signature, so only key holders can see or change it. Readers report it and, by default, refuse to return the content of an expired message unless the caller explicitly allows it. This is advisory: anyone who holds the key can ignore it, and it does not delete anything.

**Compression (2.1).** Writers may compress the data with raw DEFLATE (RFC 1951) when it is at least 64 bytes and compression makes it smaller. They then set flag bit 1, and `len` is the compressed length. The signature covers the body as stored, compressed or not. Readers must refuse to expand compressed data beyond 256 MB.

### Encryption

```
ciphertext = AES-256-GCM(aesKey, nonce, aad = header, frame)    # 16-byte tag
```

## Identities

An identity is an X25519 key (to receive) plus an Ed25519 key (to sign).

| String | Contents |
|---|---|
| Public key | `gcpub1` + base64url(xPub (32) ‖ edPub (32) ‖ SHA-256(xPub ‖ edPub)[0..4)) — the last 4 bytes are a typo-catching checksum |
| Secret key | `GC-SECRET-1-` + base64url(xPkcs8 (48) ‖ edPkcs8 (48) ‖ xPub (32) ‖ edPub (32)) |
| Fingerprint | the first 6 bytes of SHA-256(xPub ‖ edPub), 2 bits per base (`00`=A, `01`=C, `10`=G, `11`=T), most significant first, in groups of 6: `TCACAA-CAGAGG-TCCAAT-TGTTCT` |

base64url uses no padding. The private keys are PKCS#8 DER (RFC 8410).

## Gene mode

One envelope written as one protein-coding gene.

| Region | Bases | Contents |
|---|---|---|
| Leader | 12 | `GCCGCCACC` (Kozak) + `ATG` |
| Preamble | 96 | 8 bytes + 8 RS parity, public alphabet: `[2, ecc, n, 0, 0, 0, 0, 0]` |
| Header | variable | the envelope header (`32 + 80n` bytes) with RS parity 16, public alphabet |
| Body | variable | exons and introns (below) |
| Trailer | 21 | `TAA`, `TAG` or `TGA` + `AATAAA` + 12 × `A` |

**Body.** RS-encode the ciphertext with `ecc` parity bytes (0, or an even number 2–128; default 16). Write it as nibble codons using the **keyed alphabet**: Fisher–Yates-shuffle the 18 carriers, swapping positions `i` and `s[17 − i] mod (i + 1)` for `i` = 17 down to 1, where `s` is the first 17 bytes of `Stream(structKey, "genome-cipher/v2/aa-map")`. Keep the first 16.

**Layout.** Read `L = Stream(structKey, "genome-cipher/v2/layout")` one byte at a time. An exon is `8 + (b mod 41)` codons; an intron is `24 + (b mod 73)` bases.

```
writer, N body codons:                    reader, B = total − (12 + 96 + header) − 21 bases:
loop:                                     loop:
  e = exon length (next byte)               e = exon length (next byte)
  if e ≥ remaining codons:                  if 3e ≥ remaining bases:
    write the rest as the last exon; stop     the rest is the last exon; stop
  write e codons                            read 3e bases
  write an intron (next byte = length)      skip an intron (next byte = length)
```

Intron contents are never read. Writers use `GT[A|G]AGT` + random bases + `TACTAAC` + 8 pyrimidines + `AG`.

**Watermark (optional, public).** Letter case carries the pattern `[len][len bytes UTF-8]`, repeated. Base `j` is lowercase when bit `7 − (j mod 8)` of pattern byte `⌊j/8⌋ mod (len + 1)` is 1. Readers check a second copy when one fits. The watermark is not encrypted or authenticated.

**Detection.** After the leader, try to read the 96-base preamble. If RS decodes it and byte 0 is `2`, it is version 2; otherwise read it as version 1.

## Glow mode

A short passphrase-protected message hidden in the synonymous codons of a real protein. The DNA still encodes that protein exactly.

**Capacity.** For a protein of amino acids `a₁…aₘ`, let `kᵢ` be the number of synonymous codons of `aᵢ`, and `N = ∏ kᵢ`. Let `L` be the largest integer with `256^L ≤ N`. The message may be at most `min(L − 17, 255)` bytes. EGFP (239 amino acids) gives `L = 46`, so 29 message bytes.

**Hidden bytes** (`L` in total):

```
salt  = 8 random bytes
key   = scrypt(NFC(passphrase), salt, N = 2^17, r = 8, p = 1, 32 bytes)      (2.1)
        or, before 2.1: PBKDF2-HMAC-SHA256(NFC(passphrase), salt, 600,000, 32 bytes)
frame = len(message) (1) || message || random bytes, to L − 16 bytes
data  = salt || AES-256-GCM(key, nonce = 0¹², no aad, frame) with a 64-bit tag
```

Glow mode has no header, so the key-stretching method and cost are not stored. Readers try scrypt with log₂N = 17 first, then PBKDF2 with 600,000 iterations, unless told otherwise.

**Writing.** `X = data` as an integer. Add `256^L × r`, with `r` uniform in `[0, ⌊N / 256^L⌋)`, so the top digits are uniform too. Then, for each amino acid in order, take `d = X mod kᵢ`, write the `d`-th of its synonyms in **alphabetical** order (`A < C < G < T`), and set `X = ⌊X / kᵢ⌋`. Append `TAA`.

**Reading.** Read codons up to the first stop, translate them to get the protein (so no protein list is needed), rebuild `X` from the digits, take `X mod 256^L`, and decrypt.

## Pool mode

One envelope written as many short, independent DNA fragments ("oligos"), using a fountain code so that any large enough subset decodes, in any order.

### Stream and chunks

```
stream = u32(len(envelope)) || envelope, zero-padded to a multiple of 24 bytes
K      = len(stream) / 24 source chunks        # 1 ≤ K ≤ 65535
```

### Precode

There are `S = ⌈K / 20⌉ + 6` sparse parity chunks and 4 dense parity chunks. For each source chunk `i`, with `g = splitmix32(0x50524543 xor i)`:

- take `next() mod S` until there are 3 distinct values: the sparse checks it joins
- `d = next()`: it also joins dense check `S + h` when bit `h` of `d` is set (`h` = 0…3)

Each parity chunk is the XOR of the source chunks that join it. The `M = K + S + 4` intermediate chunks are the source chunks followed by the parity chunks.

### Droplets

A droplet with seed `s` is the XOR of the intermediate chunks returned by `neighbors(s, M)`:

```
g = splitmix32(s)
u = g.next()
degree = smallest d ≥ 1 with d = M or CDF[d] > u
take g.next() mod M until there are `degree` distinct indices
```

`CDF` is the robust soliton distribution with `c = 0.1` and `δ = 0.05`, made integer so all implementations agree:

```
S' = max(1, c · ln(M/δ) · √M)
p  = max(1, min(M, ⌊M / S'⌋))
w[d] = ρ(d) + τ(d), where ρ(1) = 1/M and ρ(d) = 1/(d(d−1)) otherwise;
       τ(d) = S'/(M·d) for d < p, S'·ln(S'/δ)/M for d = p, 0 otherwise
CDF[d] = round(round(Σ_{j≤d} w[j] / Σ w · 10⁹) × 4.294967296), and CDF[M] = 2³²
```

`round` rounds halves up. Summations run in increasing `d`.

### Oligo layout

```
masked   = droplet xor M, where M[i] = splitmix32(seed xor 0x6D61736B).next() mod 256, i = 0..23   (2.1)
payload  = u32(seed) || u16(K xor (seed mod 2¹⁶)) || masked (24) || RS parity (6)     # 36 bytes
payload  = payload xor W, where W[i] = splitmix32(0x67637032).next() mod 256, i = 0..35   (2.1)
bases    = 2 bits per base, most significant first: 00 = A, 01 = C, 10 = G, 11 = T   # 144 bases
oligo    = CTGACACTGATGCATCCGAA || bases || TCTGCAACGATCGTACTGAC                       # 184 bases
```

The droplet mask means two fragments with identical droplet data never share their DNA, which keeps read grouping reliable in small pools.

**Before 2.1**, droplets were not masked and the whitening seed was `0x67637031`. Readers try the 2.1 whitening first; if Reed-Solomon fails, they try the old whitening and skip unmasking. Wrong whitening essentially never passes Reed-Solomon, so the two cannot be confused.

The flanking sequences are fixed. The second is the reverse complement of `GTCAGTACGATCGTTGCAGA`.

**Encoder choices (not part of the format).** The reference encoder draws seeds at random and keeps only oligos with 40–60% GC, no run of more than 3 identical bases, and no BsaI or BsmBI site on either strand. It writes about `1.5K + 8` oligos by default. The fixed margin matters for small pools, which compression often produces.

### Decoding

1. For each read, try both strands. A read is usable when it is within one base of 184 long and either flank is within 5 mismatches.
2. Decode the 144-base middle: un-whiten it, RS-correct it and unmask the droplet. If it is one base too long or too short, try every single-base deletion or insertion, and accept a repair that RS confirms with at most one further correction.
3. Group reads that still fail by shared 8-mers, build an alignment consensus per group, and decode that.
4. Take the most common `K`. For each seed, take the most common droplet. Solve the system by peeling, then Gaussian elimination over GF(2), with the precode checks added as equations whose right-hand side is zero.
5. Join the `K` source chunks, read the length prefix, and open the envelope.

## Version 1 (read-only)

Version 1 genes have the same leader and trailer. After the leader comes a 32-byte header with 8 RS parity bytes (240 bases, public alphabet):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version = `1` |
| 1 | 1 | iterations ÷ 10,000 |
| 2 | 1 | body ECC |
| 3 | 1 | `0` |
| 4 | 16 | salt |
| 20 | 12 | nonce |

The body starts at base 252. Keys come from PBKDF2 as in v2 passphrase mode. The labels are `genome-cipher/v1/layout` and `genome-cipher/v1/aa-map`, and the AAD is the 32 header bytes. The frame is `kind (1) || u32 len || name length (1) || name || data || padding`, with no flags byte and no signatures.

## Threat model

**Protects against**

- **Reading without the key:** AES-256-GCM, with memory-hard scrypt (128 MB by default) or X25519 key agreement.
- **Learning the exact number of recipients:** decoy stanzas round it up to a power of two.
- **One person acting alone** (quorum mode): fewer than `k` shares reveal nothing about the key. Bad or tampered shares are detected and outvoted when enough good ones are present.
- **Undetected tampering:** any change that error correction cannot undo fails authentication.
- **Spotting repeated messages:** fresh salt and nonce, random synonymous codons, random padding.
- **Learning exact length:** gene and pool frames are padded to 64 bytes by default.
- **Sender forgery** (when signed): Ed25519 over the header, frame body and the signer's encryption key.
- **Substitutions:** gene mode repairs up to `ecc/2` bad bytes per 255-byte codeword, and the header up to 4 (preamble) and 8 per codeword. Pool mode tolerates lost oligos, substitutions, single insertions or deletions per read, and noisier reads through consensus.

**Does not protect against**

- **Weak passphrases.** scrypt makes guessing slow and memory-hungry, but cannot save a short or common passphrase.
- **Compression side channels.** Compressed size reveals something about content. Padding blunts this; if an attacker can mix chosen text into a message with a secret and observe output sizes, disable compression.
- **Someone who knows the format.** Gene leaders, preambles and trailers are recognisable. Headers reveal the mode, key-stretching cost, ECC level and an upper bound on the number of recipients. The biology is camouflage, not secrecy.
- **Glow-mode detection by statistics.** Synonymous codons are chosen uniformly rather than with a real organism's codon bias, so careful analysis can tell a glowing gene from a natural one. The 64-bit tag also gives weaker forgery resistance than the full 128-bit tag.
- **Insertions and deletions in gene and glow modes.** These shift the reading frame and break decoding.
- **Forward secrecy.** A leaked private key exposes every message encrypted to it.
- **Expiry enforcement.** Expiry dates are advisory. A key holder using modified software can read an expired message.
- **Share collusion.** Any `k` share holders together can open a quorum message; that is the design.
- **Watermark privacy.** It is public by design.

The code has not had an independent security audit. See [SECURITY.md](SECURITY.md).
