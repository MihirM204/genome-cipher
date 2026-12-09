import time

import pytest

import genome_cipher as gc
from genome_cipher.shamir import split, combine, subsets


def test_shamir_subsets():
    import os
    secret = os.urandom(32)
    shares = split(secret, 3, 5)
    assert all(combine([shares[i] for i in pick]) == secret for pick in subsets(5, 3))
    assert combine(shares[:2]) != secret


@pytest.mark.parametrize("mode", ["gene", "pool"])
def test_quorum_round_trip(mode):
    seq, shares = gc.encode_quorum("shared", 3, 5, mode=mode)
    d = gc.decode_detailed(seq, [shares[4], shares[0], shares[2]])
    assert d["text"] == "shared" and d["quorum"]["sharesUsed"] == [1, 3, 5]
    with pytest.raises(gc.GenomeCipherError) as e:
        gc.decode(seq, shares[:2])
    assert e.value.code == "NEEDS_SHARES"


def test_expiry():
    seq = gc.encode("soon", "pw", scrypt_log_n=10, expires=time.time() * 1000 + 1200)
    assert gc.decode_detailed(seq, "pw")["expired"] is False
    time.sleep(1.6)
    with pytest.raises(gc.GenomeCipherError) as e:
        gc.decode(seq, "pw")
    assert e.value.code == "EXPIRED"
    assert gc.decode(seq, "pw", allow_expired=True) == "soon"
