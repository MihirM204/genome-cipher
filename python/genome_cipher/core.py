"""Genetic code, crypto primitives, keys, sequence utilities and the v2 envelope."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import unicodedata
import zlib

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class GenomeCipherError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


AUTH_MESSAGE = "Could not decode: wrong passphrase or key, or the sequence was changed beyond repair."

# ------------------------------------------------------------ genetic code

_BASES = "TCAG"
_TABLE = "FFLLSSSSYY**CC*WLLLLPPPPHHQQRRRRIIIMTTTTNNKKSSRRVVVVAAAADDEEGGGG"
CODON_TO_AA: dict[str, str] = {}
AA_TO_CODONS: dict[str, list[str]] = {}
for _i in range(64):
    _c = _BASES[_i >> 4] + _BASES[(_i >> 2) & 3] + _BASES[_i & 3]
    CODON_TO_AA[_c] = _TABLE[_i]
    AA_TO_CODONS.setdefault(_TABLE[_i], []).append(_c)

CARRIER_AAS = list("ACDEFGHIKLNPQRSTVY")
HEADER_ALPHABET = list("ACDEFGHIKLNPQRST")
KOZAK = "GCCGCCACC"
START = "ATG"
STOPS = ["TAA", "TAG", "TGA"]
POLYA = "AATAAA"


def keyed_alphabet(rand: bytes) -> list[str]:
    pool = CARRIER_AAS[:]
    for i in range(len(pool) - 1, 0, -1):
        j = rand[len(pool) - 1 - i] % (i + 1)
        pool[i], pool[j] = pool[j], pool[i]
    return pool[:16]


def bytes_to_codons(data: bytes, alphabet: list[str]) -> list[str]:
    out = []
    r = os.urandom(len(data) * 2)
    for i, b in enumerate(data):
        for h, nib in enumerate((b >> 4, b & 15)):
            syn = AA_TO_CODONS[alphabet[nib]]
            out.append(syn[r[2 * i + h] % len(syn)])
    return out


def codons_to_bytes(codons: list[str], alphabet: list[str]) -> bytes:
    if len(codons) % 2:
        raise ValueError("odd number of codons")
    index = {aa: i for i, aa in enumerate(alphabet)}
    out = bytearray()
    for i in range(0, len(codons), 2):
        hi = index.get(CODON_TO_AA.get(codons[i]), 0)
        lo = index.get(CODON_TO_AA.get(codons[i + 1]), 0)
        out.append((hi << 4) | lo)
    return bytes(out)


# ------------------------------------------------------------ crypto

def pbkdf2(passphrase: str, salt: bytes, iterations: int, length: int) -> bytes:
    pw = unicodedata.normalize("NFC", passphrase).encode()
    return hashlib.pbkdf2_hmac("sha256", pw, salt, iterations, length)


SCRYPT_DEFAULT, SCRYPT_MIN, SCRYPT_MAX = 17, 10, 20
MAX_INFLATE = 256 * 1024 * 1024


def scrypt(passphrase: str, salt: bytes, log_n: int, length: int) -> bytes:
    pw = unicodedata.normalize("NFC", passphrase).encode()
    n = 2**log_n
    return hashlib.scrypt(pw, salt=salt, n=n, r=8, p=1, dklen=length, maxmem=128 * 8 * n + 2**24)


def hkdf(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info.encode()).derive(ikm)


def keyed_stream(struct_key: bytes, label: str, n: int) -> bytes:
    out = bytearray()
    c = 0
    while len(out) < n:
        out += hmac.new(struct_key, label.encode() + struct.pack(">I", c), hashlib.sha256).digest()
        c += 1
    return bytes(out[:n])


def aes_encrypt(key: bytes, nonce: bytes, aad: bytes | None, data: bytes, tag_len: int = 16) -> bytes:
    if tag_len == 16:
        return AESGCM(key).encrypt(nonce, data, aad)
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    if aad:
        enc.authenticate_additional_data(aad)
    ct = enc.update(data) + enc.finalize()
    return ct + enc.tag[:tag_len]


def aes_decrypt(key: bytes, nonce: bytes, aad: bytes | None, data: bytes, tag_len: int = 16) -> bytes:
    try:
        if tag_len == 16:
            return AESGCM(key).decrypt(nonce, data, aad)
        dec = Cipher(algorithms.AES(key), modes.GCM(nonce, data[-tag_len:], min_tag_length=tag_len)).decryptor()
        if aad:
            dec.authenticate_additional_data(aad)
        return dec.update(data[:-tag_len]) + dec.finalize()
    except InvalidTag:
        raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE) from None


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


_DER = serialization.Encoding.DER
_PKCS8 = serialization.PrivateFormat.PKCS8
_RAW = serialization.Encoding.Raw
_RAWPUB = serialization.PublicFormat.Raw


def _x25519_shared(private_pkcs8: bytes, peer_public: bytes) -> bytes:
    priv = serialization.load_der_private_key(private_pkcs8, None)
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_public))
    if shared == bytes(32):
        raise ValueError("invalid public key")
    return shared


# ------------------------------------------------------------ identities

PUB_PREFIX = "gcpub1"
SECRET_PREFIX = "GC-SECRET-1-"


def _fingerprint(x_pub: bytes, ed_pub: bytes) -> str:
    h = hashlib.sha256(x_pub + ed_pub).digest()
    s = "".join("ACGT"[(h[i] >> sh) & 3] for i in range(6) for sh in (6, 4, 2, 0))
    return "-".join(s[i : i + 6] for i in range(0, 24, 6))


def format_public_key(x_pub: bytes, ed_pub: bytes) -> str:
    body = x_pub + ed_pub
    return PUB_PREFIX + b64u(body + hashlib.sha256(body).digest()[:4])


def generate_identity() -> dict:
    x = X25519PrivateKey.generate()
    ed = Ed25519PrivateKey.generate()
    xp = x.private_bytes(_DER, _PKCS8, serialization.NoEncryption())
    ep = ed.private_bytes(_DER, _PKCS8, serialization.NoEncryption())
    xpub = x.public_key().public_bytes(_RAW, _RAWPUB)
    epub = ed.public_key().public_bytes(_RAW, _RAWPUB)
    return {
        "secret": SECRET_PREFIX + b64u(xp + ep + xpub + epub),
        "publicKey": format_public_key(xpub, epub),
        "fingerprint": _fingerprint(xpub, epub),
    }


def parse_identity(secret: str) -> dict:
    line = next((l.strip() for l in str(secret).splitlines() if l.strip().startswith(SECRET_PREFIX)), None)
    if not line:
        raise GenomeCipherError("KEY", "Not a Genome Cipher secret key (expected GC-SECRET-1-…).")
    try:
        b = unb64u(line[len(SECRET_PREFIX) :])
    except Exception:
        raise GenomeCipherError("KEY", "Secret key is not valid base64.") from None
    if len(b) != 160:
        raise GenomeCipherError("KEY", "Secret key has the wrong length.")
    return {"x_priv": b[:48], "ed_priv": b[48:96], "x_pub": b[96:128], "ed_pub": b[128:160]}


def parse_public_key(s: str) -> dict:
    s = str(s).strip()
    if not s.startswith(PUB_PREFIX):
        raise GenomeCipherError("KEY", f'Not a Genome Cipher public key: "{s[:12]}…"')
    try:
        b = unb64u(s[len(PUB_PREFIX) :])
    except Exception:
        raise GenomeCipherError("KEY", "Public key is not valid base64.") from None
    if len(b) != 68:
        raise GenomeCipherError("KEY", "Public key has the wrong length.")
    if not hmac.compare_digest(hashlib.sha256(b[:64]).digest()[:4], b[64:]):
        raise GenomeCipherError("KEY", "Public key checksum failed (typo or truncated?).")
    return {"x_pub": b[:32], "ed_pub": b[32:64]}


def public_key_of(secret: str) -> str:
    i = parse_identity(secret)
    return format_public_key(i["x_pub"], i["ed_pub"])


# ------------------------------------------------------------ sequences

def clean_sequence(text: str) -> str:
    lines = [l for l in str(text).splitlines() if not l.lstrip().startswith((">", ";"))]
    body = "".join("".join(ch for ch in l if not ch.isspace() and not ch.isdigit()) for l in lines)
    for i, ch in enumerate(body):
        if ch not in "ACGTacgt":
            raise GenomeCipherError("FORMAT", f'Unexpected character "{ch}" at base {i + 1}. Only A, C, G and T are allowed.')
    return body


def parse_records(text: str) -> list[str]:
    lines = [l.strip() for l in str(text).splitlines()]
    out: list[str] = []
    if any(l.startswith(">") for l in lines):
        cur = None
        for l in lines:
            if l.startswith(">"):
                if cur is not None:
                    out.append(cur)
                cur = ""
            elif cur is not None and l and not l.startswith(";"):
                cur += "".join(ch for ch in l if not ch.isspace() and not ch.isdigit())
        if cur is not None:
            out.append(cur)
    elif next((l for l in lines if l), "").startswith("@"):
        i = 0
        while i < len(lines):
            if lines[i].startswith("@") and i + 1 < len(lines):
                out.append(lines[i + 1])
                i += 4
            else:
                i += 1
    else:
        out = [l for l in lines if l]
    return [s.upper() for s in out if s]


_COMP = str.maketrans("ACGTacgt", "TGCAtgca")


def reverse_complement(s: str) -> str:
    return s.translate(_COMP)[::-1]


def gc_content(s: str) -> float:
    return sum(ch in "GCgc" for ch in s) / len(s) if s else 0.0


def max_homopolymer(s: str) -> int:
    s = s.upper()
    best = run = 1 if s else 0
    for i in range(1, len(s)):
        run = run + 1 if s[i] == s[i - 1] else 1
        best = max(best, run)
    return best


def has_site(s: str, site: str) -> bool:
    s = s.upper()
    return site in s or reverse_complement(site) in s


def apply_watermark(seq: str, text: str) -> str:
    data = text.encode()
    if len(data) > 255:
        raise GenomeCipherError("INPUT", "Watermark is longer than 255 bytes.")
    pattern = bytes([len(data)]) + data
    if len(pattern) * 8 > len(seq):
        raise GenomeCipherError("INPUT", "Watermark is too long for this sequence.")
    out = []
    for j, ch in enumerate(seq):
        bit = (pattern[(j >> 3) % len(pattern)] >> (7 - (j & 7))) & 1
        out.append(ch.lower() if bit else ch.upper())
    return "".join(out)


def read_watermark(sequence: str):
    s = clean_sequence(sequence)
    if s == s.upper() or s == s.lower():
        return None
    bit = lambda j: 1 if s[j] >= "a" else 0  # noqa: E731

    def byte_at(k):
        v = 0
        for b in range(8):
            v = (v << 1) | bit(k * 8 + b)
        return v

    n = byte_at(0)
    if n == 0 or (n + 1) * 8 > len(s):
        return None
    data = bytes(byte_at(i + 1) for i in range(n))
    if (n + 1) * 16 <= len(s):
        for i in range(n + 1):
            if byte_at(n + 1 + i) != (n if i == 0 else data[i - 1]):
                return None
    try:
        return data.decode()
    except UnicodeDecodeError:
        return None


def to_fasta(sequence: str, label: str | None = None) -> str:
    raw = clean_sequence(sequence)
    head = label or f"seq_{secrets.token_hex(3)} synthetic construct, complete sequence, {len(raw)} bp"
    return ">" + head + "\n" + "\n".join(raw[i : i + 70] for i in range(0, len(raw), 70)) + "\n"


# ------------------------------------------------------------ envelope v2

KIND_BYTES, KIND_TEXT, KIND_FILE = 0, 1, 2
FIXED, STANZA, SIG_BLOCK = 32, 80, 128
ZERO_NONCE = bytes(12)


def header_length(n: int) -> int:
    return FIXED + STANZA * n


def to_payload(data, filename=None):
    if isinstance(data, str):
        return KIND_TEXT, data.encode(), None
    data = bytes(data)
    return (KIND_FILE, data, filename) if filename else (KIND_BYTES, data, None)


def _sig_message(header: bytes, body: bytes) -> bytes:
    return b"genome-cipher/v2/sig" + header + body


def seal(kind: int, data: bytes, filename=None, *, passphrase=None, recipients=None, sign_with=None,
         iterations=600_000, pad=64, kdf="scrypt", scrypt_log_n=SCRYPT_DEFAULT, hide_recipient_count=True,
         compress=True):
    """Returns (header, ciphertext, struct_key)."""
    salt, nonce = os.urandom(16), os.urandom(12)
    if recipients:
        if len(recipients) > 32:
            raise GenomeCipherError("INPUT", "At most 32 recipients.")
        recips = [parse_public_key(r) for r in recipients]
        total = len(recips)
        if hide_recipient_count:
            total = 1
            while total < len(recips):
                total *= 2
        fixed = bytes([2, 2, 0, total]) + salt + nonce
        file_key = os.urandom(32)
        stanzas = []
        for r in recips:
            eph = X25519PrivateKey.generate()
            eph_pub = eph.public_key().public_bytes(_RAW, _RAWPUB)
            shared = eph.exchange(X25519PublicKey.from_public_bytes(r["x_pub"]))
            kek = hkdf(shared, eph_pub + r["x_pub"], "genome-cipher/v2/wrap", 32)
            stanzas.append(eph_pub + AESGCM(kek).encrypt(ZERO_NONCE, file_key, fixed))
        while len(stanzas) < total:
            stanzas.append(os.urandom(STANZA))  # decoys hide the exact recipient count
        secrets.SystemRandom().shuffle(stanzas)
        header = fixed + b"".join(stanzas)
        bits = hkdf(file_key, salt, "genome-cipher/v2/keys", 64)
    else:
        if not passphrase:
            raise GenomeCipherError("INPUT", "A passphrase or at least one recipient is required.")
        if kdf == "pbkdf2":
            units = min(255, max(1, round(iterations / 10_000)))
            header = bytes([2, 1, units, 0]) + salt + nonce
            bits = pbkdf2(passphrase, salt, units * 10_000, 64)
        else:
            if not (SCRYPT_MIN <= scrypt_log_n <= SCRYPT_MAX):
                raise GenomeCipherError("INPUT", f"scrypt_log_n must be from {SCRYPT_MIN} to {SCRYPT_MAX}.")
            header = bytes([2, 3, scrypt_log_n, 0]) + salt + nonce
            bits = scrypt(passphrase, salt, scrypt_log_n, 64)
    aes_key, struct_key = bits[:32], bits[32:]

    name = (filename or "").encode()
    if len(name) > 255:
        raise GenomeCipherError("INPUT", "File name is longer than 255 bytes.")
    signer = parse_identity(sign_with) if sign_with else None
    compressed = False
    if compress and len(data) >= 64:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        z = c.compress(data) + c.flush()
        if len(z) < len(data):
            data, compressed = z, True
    body = bytes([kind, (1 if signer else 0) | (2 if compressed else 0)]) + struct.pack(">I", len(data)) + bytes([len(name)]) + name + data
    frame = body
    if signer:
        priv = serialization.load_der_private_key(signer["ed_priv"], None)
        frame += signer["x_pub"] + signer["ed_pub"] + priv.sign(_sig_message(header, body))
    if pad > 1:
        frame += os.urandom(-len(frame) % pad)
    return header, aes_encrypt(aes_key, nonce, header, frame), struct_key


def parse_header(b: bytes) -> dict:
    if len(b) < FIXED:
        raise GenomeCipherError("FORMAT", "Envelope header is truncated.")
    if b[0] != 2:
        raise GenomeCipherError("FORMAT", f"Unsupported format version {b[0]}.")
    if b[1] not in (1, 2, 3):
        raise GenomeCipherError("FORMAT", "Unknown encryption mode.")
    if b[1] == 3 and not (SCRYPT_MIN <= b[2] <= SCRYPT_MAX):
        raise GenomeCipherError("FORMAT", "Header has an unsupported scrypt cost.")
    n = b[3] if b[1] == 2 else 0
    if n > 32 or (b[1] == 2 and n == 0):
        raise GenomeCipherError("FORMAT", "Invalid recipient count.")
    length = header_length(n)
    if len(b) < length:
        raise GenomeCipherError("FORMAT", "Envelope header is truncated.")
    return {"mode": "recipients" if b[1] == 2 else "passphrase",
            "kdf": {1: "pbkdf2", 3: "scrypt"}.get(b[1]), "iterations": b[2] * 10_000 if b[1] == 1 else None,
            "scrypt_log_n": b[2] if b[1] == 3 else None, "recipients": n,
            "salt": b[4:20], "nonce": b[20:32], "length": length, "bytes": bytes(b[:length])}


def unlock(h: dict, passphrase=None, identity=None):
    """Returns (aes_key, struct_key)."""
    if h["mode"] == "passphrase":
        if not passphrase:
            raise GenomeCipherError("NEEDS_PASSPHRASE", "This sequence is locked with a passphrase.")
        if h["kdf"] == "scrypt":
            bits = scrypt(passphrase, h["salt"], h["scrypt_log_n"], 64)
            return bits[:32], bits[32:]
        if h["iterations"] < 10_000:
            raise GenomeCipherError("FORMAT", "Header has an invalid iteration count.")
        bits = pbkdf2(passphrase, h["salt"], h["iterations"], 64)
        return bits[:32], bits[32:]
    if not identity:
        raise GenomeCipherError("NEEDS_IDENTITY", f"This sequence is encrypted to {h['recipients']} public key(s). Provide your secret key.")
    ident = parse_identity(identity)
    fixed = h["bytes"][:FIXED]
    for i in range(h["recipients"]):
        st = h["bytes"][FIXED + i * STANZA : FIXED + (i + 1) * STANZA]
        try:
            shared = _x25519_shared(ident["x_priv"], st[:32])
            kek = hkdf(shared, st[:32] + ident["x_pub"], "genome-cipher/v2/wrap", 32)
            file_key = AESGCM(kek).decrypt(ZERO_NONCE, st[32:], fixed)
        except (InvalidTag, ValueError):
            continue
        bits = hkdf(file_key, h["salt"], "genome-cipher/v2/keys", 64)
        return bits[:32], bits[32:]
    raise GenomeCipherError("AUTH_FAILED", "This sequence was not encrypted to your key, or it was changed beyond repair.")


def open_payload(h: dict, aes_key: bytes, ciphertext: bytes) -> dict:
    if len(ciphertext) < 16:
        raise GenomeCipherError("AUTH_FAILED", AUTH_MESSAGE)
    buf = aes_decrypt(aes_key, h["nonce"], h["bytes"], ciphertext)
    if len(buf) < 7:
        raise GenomeCipherError("CORRUPT", "Decrypted payload is too short.")
    kind, flags = buf[0], buf[1]
    (length,) = struct.unpack(">I", buf[2:6])
    name_len = buf[6]
    body = 7 + name_len + length
    signed = bool(flags & 1)
    if body + (SIG_BLOCK if signed else 0) > len(buf):
        raise GenomeCipherError("CORRUPT", "Decrypted payload is malformed.")
    res = {"kind": {KIND_TEXT: "text", KIND_FILE: "file"}.get(kind, "bytes"), "bytes": bytes(buf[7 + name_len : body]),
           "filename": buf[7 : 7 + name_len].decode() if name_len else None, "signature": None}
    if flags & 2:
        try:
            d = zlib.decompressobj(-15)
            out = d.decompress(res["bytes"], MAX_INFLATE + 1)
            if len(out) > MAX_INFLATE or d.unconsumed_tail or not d.eof:
                raise zlib.error("too large or truncated")
            res["bytes"] = out
        except zlib.error:
            raise GenomeCipherError("CORRUPT", "Compressed payload could not be expanded (corrupt or over the 256 MB limit).") from None
    if signed:
        blk = buf[body : body + SIG_BLOCK]
        x_pub, ed_pub, sig = blk[:32], blk[32:64], blk[64:]
        try:
            Ed25519PublicKey.from_public_bytes(ed_pub).verify(sig, _sig_message(h["bytes"], buf[:body]))
            valid = True
        except InvalidSignature:
            valid = False
        res["signature"] = {"valid": valid, "publicKey": format_public_key(x_pub, ed_pub), "fingerprint": _fingerprint(x_pub, ed_pub)}
    if res["kind"] == "text":
        res["text"] = res["bytes"].decode()
    return res
