"""Glowing-gene mode: a message hidden in synonymous codons of a real protein."""

from __future__ import annotations

import os
import secrets

from .core import AA_TO_CODONS, CODON_TO_AA, GenomeCipherError, pbkdf2, aes_encrypt, aes_decrypt, clean_sequence

EGFP = ("MVSKGEELFTGVVPILVELDGDVNGHKFSVSGEGEGDATYGKLTLKFICTTGKLPVPWPTLVTTLTYGVQCFSRYPDHMKQHDFFKSAMPEGYVQERTIFFKDDGNY"
        "KTRAEVKFEGDTLVNRIELKGIDFKEDGNILGHKLEYNYNSHNVYIMADKQKNGIKVNFKIRHNIEDGSVQLADHYQQNTPIGDGPVLLPDNHYLSTQSALSKDPNEKRD"
        "HMVLLEFVTAAGITLGMDELYK")
PROTEINS = {"EGFP": EGFP}
SALT, TAG = 8, 8
OVERHEAD = SALT + TAG + 1
ITERATIONS = 600_000
SYNONYMS = {aa: sorted(c) for aa, c in AA_TO_CODONS.items()}


def resolve_protein(protein="EGFP") -> str:
    seq = PROTEINS.get(str(protein).strip().upper(), str(protein))
    seq = "".join(ch for ch in seq.upper() if not ch.isspace() and not ch.isdigit() and ch != "*")
    for ch in seq:
        if ch not in "ACDEFGHIKLMNPQRSTVWY":
            raise GenomeCipherError("INPUT", f'"{ch}" is not one of the 20 standard amino acids.')
    if not seq:
        raise GenomeCipherError("INPUT", "Protein sequence is empty.")
    return seq


def _capacity(protein):
    N = 1
    for aa in protein:
        N *= len(SYNONYMS[aa])
    L = 0
    while 256 ** (L + 1) <= N:
        L += 1
    return N, L


def glow_capacity(protein="EGFP") -> int:
    return max(0, _capacity(resolve_protein(protein))[1] - OVERHEAD)


def translate(dna: str) -> str:
    s = clean_sequence(dna).upper()
    out = []
    for i in range(0, len(s) - 2, 3):
        aa = CODON_TO_AA[s[i : i + 3]]
        if aa == "*":
            break
        out.append(aa)
    return "".join(out)


def hide_in_gene(message, passphrase: str, protein="EGFP", iterations=ITERATIONS) -> str:
    if not passphrase:
        raise GenomeCipherError("INPUT", "A non-empty passphrase is required.")
    p = resolve_protein(protein)
    N, L = _capacity(p)
    data = message.encode() if isinstance(message, str) else bytes(message)
    room = L - OVERHEAD
    if room < 0 or len(data) > min(room, 255):
        raise GenomeCipherError("CAPACITY", f"Message is {len(data)} bytes; this protein can hide at most {max(0, min(room, 255))}.")
    frame = bytes([len(data)]) + data + os.urandom(L - SALT - TAG - 1 - len(data))
    salt = os.urandom(SALT)
    key = pbkdf2(passphrase, salt, iterations, 32)
    hidden = salt + aes_encrypt(key, bytes(12), None, frame, TAG)
    base = 256 ** L
    x = int.from_bytes(hidden, "big") + base * secrets.randbelow(max(1, N // base))
    out = []
    for aa in p:
        syn = SYNONYMS[aa]
        x, d = divmod(x, len(syn))
        out.append(syn[d])
    return "".join(out) + "TAA"


def reveal_from_gene(sequence: str, passphrase: str, iterations=ITERATIONS) -> dict:
    if not passphrase:
        raise GenomeCipherError("NEEDS_PASSPHRASE", "This sequence is locked with a passphrase.")
    s = clean_sequence(sequence).upper()
    codons = []
    for i in range(0, len(s) - 2, 3):
        c = s[i : i + 3]
        if CODON_TO_AA[c] == "*":
            break
        codons.append(c)
    protein = "".join(CODON_TO_AA[c] for c in codons)
    if not protein:
        raise GenomeCipherError("FORMAT", "No coding sequence found.")
    _, L = _capacity(protein)
    if L < OVERHEAD:
        raise GenomeCipherError("FORMAT", "This coding sequence is too short to hold a hidden message.")
    x = 0
    for c, aa in zip(reversed(codons), reversed(protein)):
        syn = SYNONYMS[aa]
        x = x * len(syn) + syn.index(c)
    hidden = (x % 256 ** L).to_bytes(L, "big")
    frame = aes_decrypt(pbkdf2(passphrase, hidden[:SALT], iterations, 32), bytes(12), None, hidden[SALT:], TAG)
    if frame[0] + 1 > len(frame):
        raise GenomeCipherError("CORRUPT", "Hidden payload is malformed.")
    data = frame[1 : 1 + frame[0]]
    return {"mode": "glow", "kind": "text", "bytes": data, "text": data.decode(), "protein": protein, "signature": None}
