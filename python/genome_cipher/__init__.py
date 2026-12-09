"""Genome Cipher for Python: reads and writes the same formats as the JavaScript library.

    import genome_cipher as gc
    seq = gc.encode("hello", "my passphrase")          # secret gene
    gc.decode(seq, "my passphrase")                    # -> "hello"
    gc.encode("hi", "pw", mode="glow")                 # hidden in EGFP
    fasta = gc.encode("data", "pw", mode="pool")       # oligo pool
"""

from __future__ import annotations

import re

from .core import (
    Credentials, create_quorum, parse_share, parse_expiry,
    GenomeCipherError, generate_identity, parse_identity, parse_public_key, public_key_of, clean_sequence,
    read_watermark, to_fasta, parse_records, gc_content, reverse_complement, CODON_TO_AA, AA_TO_CODONS,
)
from .gene import encode_gene, decode_gene as _decode_gene, inspect_gene, is_gene
from .glow import hide_in_gene, reveal_from_gene, glow_capacity, translate, PROTEINS
from .pool import encode_pool, decode_pool as _decode_pool, pool_fasta, parse_read, looks_like_pool, prng, degree_cdf, neighbors

__version__ = "2.2.1"


def encode_quorum(data, threshold: int, shares: int, *, mode="gene", **opts):
    """Encrypt so that any `threshold` of `shares` holders can open it. Returns (sequence, share_strings)."""
    if mode == "glow":
        raise GenomeCipherError("INPUT", "Glow mode supports passphrases only.")
    quorum, share_strings = create_quorum(threshold, shares)
    return encode(data, None, mode=mode, quorum=quorum, **opts), share_strings


def encode(data, passphrase=None, *, mode="gene", recipients=None, sign_with=None, **opts) -> str:
    """Encode text or bytes. mode: 'gene' (default), 'glow' or 'pool' (returns FASTA)."""
    if mode == "glow" and opts.get("expires"):
        raise GenomeCipherError("INPUT", "Glow mode cannot carry an expiry date.")
    if mode == "gene":
        return encode_gene(data, passphrase, recipients=recipients, sign_with=sign_with, **opts)
    if mode == "pool":
        return pool_fasta(encode_pool(data, passphrase, recipients=recipients, sign_with=sign_with, **opts))
    if mode == "glow":
        if recipients or sign_with:
            raise GenomeCipherError("INPUT", "Glow mode supports passphrases only.")
        return hide_in_gene(data, passphrase, **opts)
    raise GenomeCipherError("INPUT", f'Unknown mode "{mode}". Use gene, glow or pool.')


def detect_mode(text: str):
    try:
        if looks_like_pool(text):
            return "pool"
        recs = parse_records(text)
        if len(recs) > 1 and any(parse_read(r) for r in recs):
            return "pool"
        s = clean_sequence(text)
        if is_gene(s):
            return "gene"
        if re.match(r"^ATG", s, re.I) and len(s) % 3 == 0 and len(s) >= 120:
            return "glow"
    except GenomeCipherError:
        return None
    return None


def _creds(key, identity, shares):
    if isinstance(key, str) and "GC-SECRET-1-" in key:
        return Credentials(identity=key, shares=shares)
    if isinstance(key, str) and key.split() and all(t.startswith("gcshare1") and len(t) == 76 for t in key.split()):
        return Credentials(shares=key.split())
    if isinstance(key, (list, tuple)):
        return Credentials(shares=key)
    return Credentials(passphrase=key, identity=identity, shares=shares)


def decode_detailed(text: str, key=None, *, identity=None, shares=None, iterations=None, scrypt_log_n=None, kdf=None,
                    mode=None, allow_expired=False) -> dict:
    """`key` is a passphrase, a secret identity (GC-SECRET-1-…), or a list of gcshare1… shares."""
    creds = _creds(key, identity, shares)
    mode = mode or detect_mode(text)
    if mode == "pool":
        r = _decode_pool(text, creds)
    elif mode == "gene":
        r = _decode_gene(text, creds)
    elif mode == "glow":
        g = {k: v for k, v in {"iterations": iterations, "scrypt_log_n": scrypt_log_n, "kdf": kdf}.items() if v}
        return reveal_from_gene(text, creds.passphrase, **g)
    else:
        r = None
    if r is not None:
        if creds.quorum_report:
            r["quorum"] = creds.quorum_report
        if r.get("expired") and not allow_expired:
            raise GenomeCipherError("EXPIRED", f"This message expired on {r['expiresAt']}. Pass allow_expired=True to read it anyway.")
        return r
    raise GenomeCipherError("FORMAT", "This does not look like Genome Cipher output (gene, glowing gene or oligo pool).")


def decode(text: str, key=None, **kw) -> str:
    r = decode_detailed(text, key, **kw)
    return r.get("text") if r.get("text") is not None else r["bytes"].decode(errors="replace")


def decode_bytes(text: str, key=None, **kw) -> bytes:
    return decode_detailed(text, key, **kw)["bytes"]


def inspect(text: str) -> dict:
    mode = detect_mode(text)
    if mode == "pool":
        recs = parse_records(text)
        return {"mode": mode, "records": len(recs)}
    raw = clean_sequence(text)
    info = {"mode": mode, "bases": len(raw), "gcContent": gc_content(raw), "watermark": read_watermark(raw)}
    if mode == "gene":
        info.update(inspect_gene(raw))
    if mode == "glow":
        p = translate(raw)
        info.update(protein=next((k for k, v in PROTEINS.items() if v == p), "unrecognised protein"),
                    aminoAcids=len(p), messageBytes=glow_capacity(p))
    return info


__all__ = [
    "encode", "decode", "decode_detailed", "decode_bytes", "inspect", "detect_mode", "generate_identity",
    "parse_identity", "parse_public_key", "public_key_of", "hide_in_gene", "reveal_from_gene", "glow_capacity",
    "translate", "encode_pool", "decode_pool", "pool_fasta", "to_fasta", "read_watermark", "reverse_complement",
    "GenomeCipherError", "PROTEINS", "encode_quorum", "parse_share", "Credentials", "CODON_TO_AA", "AA_TO_CODONS", "prng", "degree_cdf", "neighbors",
]


def decode_gene(text, key=None, **kw) -> dict:
    """Decode a gene. Same checks as decode_detailed, including expiry."""
    return decode_detailed(text, key, mode="gene", **kw)


def decode_pool(reads, key=None, **kw) -> dict:
    """Decode an oligo pool's reads (text or a list). Same checks as decode_detailed, including expiry."""
    return decode_detailed("\n".join(reads) if isinstance(reads, list) else reads, key, mode="pool", **kw)
