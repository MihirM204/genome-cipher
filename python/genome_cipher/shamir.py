"""Shamir secret sharing over GF(2^8), AES polynomial 0x11b, generator 3 (same as src/shamir.js)."""

import itertools
import os

EXP = [0] * 510
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _y = _x << 1
    if _y & 0x100:
        _y ^= 0x11B
    _x = _y ^ _x
for _i in range(255, 510):
    EXP[_i] = EXP[_i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else EXP[LOG[a] + LOG[b]]


def _div(a, b):
    return 0 if a == 0 else EXP[(LOG[a] - LOG[b]) % 255]


def split(secret: bytes, k: int, n: int):
    if not (2 <= k <= n <= 255):
        raise ValueError("Need 2 <= threshold <= shares <= 255.")
    ys = [bytearray(len(secret)) for _ in range(n)]
    for b, s in enumerate(secret):
        coeffs = [s] + list(os.urandom(k - 1))
        for i in range(n):
            x, v = i + 1, 0
            for c in reversed(coeffs):
                v = _mul(v, x) ^ c
            ys[i][b] = v
    return [(i + 1, bytes(y)) for i, y in enumerate(ys)]


def combine(shares) -> bytes:
    out = bytearray(len(shares[0][1]))
    for i, (xi, yi) in enumerate(shares):
        basis = 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                basis = _mul(basis, _div(xj, xj ^ xi))
        for b in range(len(out)):
            out[b] ^= _mul(yi[b], basis)
    return bytes(out)


def subsets(n, k, limit=5000):
    return itertools.islice(itertools.combinations(range(n), k), limit)
