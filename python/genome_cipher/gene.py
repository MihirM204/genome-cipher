"""Secret-gene renderer (format v2) plus read-only support for v1."""

from __future__ import annotations

import os
import re
import struct

from .core import (
    HEADER_ALPHABET, KOZAK, START, STOPS, POLYA, GenomeCipherError, AUTH_MESSAGE,
    keyed_alphabet, bytes_to_codons, codons_to_bytes, keyed_stream, seal, parse_header,
    unlock, open_payload, header_length, apply_watermark, read_watermark, clean_sequence,
    to_fasta, to_payload, pbkdf2, aes_decrypt, gc_content,
)
from .rs import rs_encode, rs_decode, rs_encoded_length, RSError

LEADER = KOZAK + START
PREAMBLE_LEN, PREAMBLE_ECC, HEADER_ECC, TRAILER_LEN = 8, 8, 16, 21
EXON_MIN, EXON_SPAN, INTRON_MIN, INTRON_SPAN = 8, 41, 24, 73


def _exon_len(b):
    return EXON_MIN + b % EXON_SPAN


def _intron_len(b):
    return INTRON_MIN + b % INTRON_SPAN


def _codons(s):
    return [s[i : i + 3] for i in range(0, len(s) - len(s) % 3, 3)]


def _make_intron(length):
    r = os.urandom(length)
    middle = "".join("ACGT"[r[1 + i] & 3] for i in range(length - 23))
    tract = "".join("C" if r[length - 1 - i] & 1 else "T" for i in range(8))
    return "GT" + ("A" if r[0] & 1 else "G") + "AGT" + middle + "TACTAAC" + tract + "AG"


def _public_codons(data, nsym):
    return "".join(bytes_to_codons(rs_encode(data, nsym), HEADER_ALPHABET))


def _read_public(seq, start, n_bytes, nsym):
    bases = rs_encoded_length(n_bytes, nsym) * 6
    if start + bases > len(seq):
        raise GenomeCipherError("FORMAT", "Sequence is too short.")
    raw = codons_to_bytes(_codons(seq[start : start + bases]), HEADER_ALPHABET)
    data, corrected = rs_decode(raw, nsym)
    return data, corrected, start + bases


def encode_gene(data, passphrase=None, *, recipients=None, sign_with=None, ecc=16, iterations=600_000, pad=64,
                watermark="", fasta=False, filename=None, **seal_opts):
    if not (ecc == 0 or (2 <= ecc <= 128 and ecc % 2 == 0)):
        raise GenomeCipherError("INPUT", "ecc must be 0 or an even number from 2 to 128.")
    kind, payload, fname = to_payload(data, filename)
    header, ct, struct_key = seal(kind, payload, fname, passphrase=passphrase, recipients=recipients,
                                  sign_with=sign_with, iterations=iterations, pad=pad, **seal_opts)
    h = parse_header(header)
    preamble = bytes([2, ecc, h["recipients"], 0, 0, 0, 0, 0])
    alphabet = keyed_alphabet(keyed_stream(struct_key, "genome-cipher/v2/aa-map", 17))
    body = bytes_to_codons(rs_encode(ct, ecc), alphabet)
    n = len(body)
    layout = keyed_stream(struct_key, "genome-cipher/v2/layout", 2 * (-(-n // EXON_MIN) + 2))
    parts = [LEADER, _public_codons(preamble, PREAMBLE_ECC), _public_codons(header, HEADER_ECC)]
    ci = k = 0
    while True:
        e = _exon_len(layout[k]); k += 1
        if e >= n - ci:
            parts.append("".join(body[ci:]))
            break
        parts.append("".join(body[ci : ci + e]))
        ci += e
        parts.append(_make_intron(_intron_len(layout[k]))); k += 1
    parts.append(STOPS[os.urandom(1)[0] % 3] + POLYA + "A" * 12)
    raw = "".join(parts)
    if watermark:
        raw = apply_watermark(raw, watermark)
    return to_fasta(raw) if fasta else raw


def _read_body(seq, start, struct_key, label):
    body_bases = len(seq) - start - TRAILER_LEN
    if body_bases <= 0:
        raise GenomeCipherError("FORMAT", "Sequence is too short.")
    layout = keyed_stream(struct_key, label, 2 * (-(-body_bases // (3 * EXON_MIN)) + 2))
    codons, pos, rem, k = [], start, body_bases, 0
    while True:
        if rem <= 0 or k >= len(layout):
            raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE)
        e = _exon_len(layout[k]); k += 1
        take = rem if 3 * e >= rem else 3 * e
        if take % 3:
            raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE)
        codons += _codons(seq[pos : pos + take])
        pos += take
        rem -= take
        if rem == 0:
            break
        i = _intron_len(layout[k]); k += 1
        if i >= rem:
            raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE)
        pos += i
        rem -= i
    if len(codons) % 2:
        raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE)
    return codons


def _preamble(seq):
    try:
        data, corrected, end = _read_public(seq, len(LEADER), PREAMBLE_LEN, PREAMBLE_ECC)
    except (RSError, GenomeCipherError):
        return None
    return (data[1], data[2], corrected, end) if data[0] == 2 else None


def is_gene(seq: str) -> bool:
    s = seq.upper()
    if len(s) < 12 + 96 + TRAILER_LEN:
        return False
    mism = lambda a, b: sum(x != y for x, y in zip(a, b))  # noqa: E731
    # Tolerate point mutations in the fixed leader or poly-A tail.
    return mism(s[:12], LEADER) <= 4 or mism(s[-18:], POLYA + "A" * 12) <= 4


def decode_gene(text, passphrase=None, identity=None) -> dict:
    raw = clean_sequence(text)
    seq = raw.upper()
    if len(seq) < 12 + 96 + TRAILER_LEN:
        raise GenomeCipherError("FORMAT", "Sequence is too short to be a Genome Cipher gene.")
    pre = _preamble(seq)
    if pre is None:
        return _decode_v1(raw, seq, passphrase)
    ecc, n, pre_fixed, end = pre
    try:
        hdr, hdr_fixed, hdr_end = _read_public(seq, end, header_length(n), HEADER_ECC)
    except RSError:
        raise GenomeCipherError("CORRUPT", "The header region is too damaged to read.") from None
    h = parse_header(hdr)
    aes_key, struct_key = unlock(h, passphrase, identity)
    codons = _read_body(seq, hdr_end, struct_key, "genome-cipher/v2/layout")
    alphabet = keyed_alphabet(keyed_stream(struct_key, "genome-cipher/v2/aa-map", 17))
    try:
        body, body_fixed = rs_decode(codons_to_bytes(codons, alphabet), ecc)
    except RSError:
        raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE) from None
    res = open_payload(h, aes_key, body)
    res.update(mode="gene", version=2, encryption=h["mode"], watermark=read_watermark(raw),
               corrected={"header": pre_fixed + hdr_fixed, "body": body_fixed})
    return res


def _decode_v1(raw, seq, passphrase):
    if not passphrase:
        raise GenomeCipherError("NEEDS_PASSPHRASE", "This sequence is locked with a passphrase.")
    try:
        h, hfix, _ = _read_public(seq, len(LEADER), 32, 8)
    except RSError:
        raise GenomeCipherError("CORRUPT", "The header region is too damaged to read.") from None
    if h[0] != 1:
        raise GenomeCipherError("FORMAT", f"Unsupported format version {h[0]}.")
    bits = pbkdf2(passphrase, h[4:20], h[1] * 10_000, 64)
    codons = _read_body(seq, 252, bits[32:], "genome-cipher/v1/layout")
    alphabet = keyed_alphabet(keyed_stream(bits[32:], "genome-cipher/v1/aa-map", 17))
    try:
        body, bfix = rs_decode(codons_to_bytes(codons, alphabet), h[2])
    except RSError:
        raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE) from None
    framed = aes_decrypt(bits[:32], h[20:32], h, body)
    kind = framed[0]
    (length,) = struct.unpack(">I", framed[1:5])
    nl = framed[5]
    data = framed[6 + nl : 6 + nl + length]
    res = {"kind": {1: "text", 2: "file"}.get(kind, "bytes"), "bytes": data,
           "filename": framed[6 : 6 + nl].decode() if nl else None, "signature": None, "mode": "gene",
           "version": 1, "encryption": "passphrase", "watermark": read_watermark(raw),
           "corrected": {"header": hfix, "body": bfix}}
    if res["kind"] == "text":
        res["text"] = data.decode()
    return res


def inspect_gene(seq: str) -> dict:
    s = seq.upper()
    pre = _preamble(s)
    if pre:
        ecc, n, fixed, end = pre
        try:
            hdr, f2, _ = _read_public(s, end, header_length(n), HEADER_ECC)
            h = parse_header(hdr)
            out = {"version": 2, "encryption": h["mode"], "ecc": ecc, "headerRepairs": fixed + f2}
            if h["mode"] == "recipients":
                out["recipientsAtMost"] = h["recipients"]
            elif h["kdf"] == "scrypt":
                out.update(kdf="scrypt", scryptLogN=h["scrypt_log_n"])
            else:
                out.update(kdf="pbkdf2", iterations=h["iterations"])
            return out
        except (RSError, GenomeCipherError) as e:
            return {"version": 2, "error": str(e)}
    try:
        h, f, _ = _read_public(s, len(LEADER), 32, 8)
        return {"version": h[0], "encryption": "passphrase", "kdf": "pbkdf2", "iterations": h[1] * 10_000, "ecc": h[2], "headerRepairs": f}
    except (RSError, GenomeCipherError):
        return {"error": "Header could not be read."}


__all__ = ["encode_gene", "decode_gene", "inspect_gene", "is_gene", "gc_content"]
