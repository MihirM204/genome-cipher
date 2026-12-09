import pytest

import genome_cipher as gc
from genome_cipher.rs import rs_encode, rs_decode

F = {"iterations": 10_000}


def test_prng_reference_values():
    n = gc.prng(42)
    assert [n(), n(), n()] == [939911724, 3948730756, 321366731]


def test_reed_solomon_repairs():
    import os, random
    msg = os.urandom(400)
    cw = bytearray(rs_encode(msg, 16))
    for block in range(0, len(cw), 255):
        for p in random.sample(range(min(255, len(cw) - block)), 8):
            cw[block + p] ^= 0x5A
    assert rs_decode(bytes(cw), 16)[0] == msg


def test_gene_round_trip_and_wrong_key():
    s = gc.encode("hello", "pw", **F)
    assert gc.decode(s, "pw") == "hello"
    with pytest.raises(gc.GenomeCipherError) as e:
        gc.decode(s, "nope")
    assert e.value.code == "AUTH_FAILED"


def test_binary_and_filename():
    data = bytes(range(256)) * 4
    d = gc.decode_detailed(gc.encode(data, "pw", filename="blob.bin", **F), "pw")
    assert d["bytes"] == data and d["filename"] == "blob.bin"


def test_recipients_and_signatures():
    a, b, e = gc.generate_identity(), gc.generate_identity(), gc.generate_identity()
    s = gc.encode("hi", None, recipients=[b["publicKey"]], sign_with=a["secret"])
    d = gc.decode_detailed(s, b["secret"])
    assert d["text"] == "hi" and d["signature"]["valid"] and d["signature"]["fingerprint"] == a["fingerprint"]
    with pytest.raises(gc.GenomeCipherError):
        gc.decode(s, e["secret"])


def test_glow_keeps_protein():
    s = gc.encode("glow", "pw", mode="glow", **F)
    assert gc.translate(s) == gc.PROTEINS["EGFP"]
    assert gc.decode(s, "pw", **F) == "glow"


def test_pool_with_missing_oligos():
    from genome_cipher.pool import encode_pool, decode_pool
    oligos = encode_pool("pool " * 100, "pw", **F)
    assert decode_pool(oligos[::-1][: int(len(oligos) * 0.9)], "pw")["text"] == "pool " * 100
