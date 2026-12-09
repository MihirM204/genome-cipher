"""Reed-Solomon over GF(2^8), primitive polynomial 0x11d (same as src/rs.js)."""

EXP = [0] * 512
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


class RSError(Exception):
    pass


def _mul(x, y):
    return 0 if x == 0 or y == 0 else EXP[LOG[x] + LOG[y]]


def _div(x, y):
    if y == 0:
        raise ZeroDivisionError
    return 0 if x == 0 else EXP[(LOG[x] - LOG[y]) % 255]


def _pow(x, p):
    return EXP[(LOG[x] * p) % 255]


def _inv(x):
    return EXP[255 - LOG[x]]


def _poly_scale(p, x):
    return [_mul(c, x) for c in p]


def _poly_add(p, q):
    r = [0] * max(len(p), len(q))
    for i, c in enumerate(p):
        r[i + len(r) - len(p)] = c
    for i, c in enumerate(q):
        r[i + len(r) - len(q)] ^= c
    return r


def _poly_mul(p, q):
    r = [0] * (len(p) + len(q) - 1)
    for j, b in enumerate(q):
        for i, a in enumerate(p):
            r[i + j] ^= _mul(a, b)
    return r


def _poly_eval(p, x):
    y = p[0]
    for c in p[1:]:
        y = _mul(y, x) ^ c
    return y


def _poly_div(dividend, divisor):
    out = list(dividend)
    for i in range(len(dividend) - (len(divisor) - 1)):
        coef = out[i]
        if coef:
            for j in range(1, len(divisor)):
                if divisor[j]:
                    out[i + j] ^= _mul(divisor[j], coef)
    sep = len(out) - (len(divisor) - 1)
    return out[:sep], out[sep:]


_GEN = {}


def _generator(nsym):
    if nsym not in _GEN:
        g = [1]
        for i in range(nsym):
            g = _poly_mul(g, [1, _pow(2, i)])
        _GEN[nsym] = g
    return _GEN[nsym]


def _encode_block(msg, nsym):
    gen = _generator(nsym)
    _, rem = _poly_div(list(msg) + [0] * (len(gen) - 1), gen)
    return list(msg) + rem


def _syndromes(msg, nsym):
    return [0] + [_poly_eval(msg, _pow(2, i)) for i in range(nsym)]


def _errata_locator(coef_pos):
    loc = [1]
    for i in coef_pos:
        loc = _poly_mul(loc, _poly_add([1], [_pow(2, i), 0]))
    return loc


def _error_evaluator(synd, err_loc, nsym):
    _, rem = _poly_div(_poly_mul(synd, err_loc), [1] + [0] * (nsym + 1))
    return rem


def _correct_errata(msg, synd, err_pos):
    coef_pos = [len(msg) - 1 - p for p in err_pos]
    err_loc = _errata_locator(coef_pos)
    err_eval = list(reversed(_error_evaluator(list(reversed(synd)), err_loc, len(err_loc) - 1)))
    X = [_pow(2, -(255 - c)) for c in coef_pos]
    E = [0] * len(msg)
    for i, Xi in enumerate(X):
        xi_inv = _inv(Xi)
        prime = 1
        for j, Xj in enumerate(X):
            if j != i:
                prime = _mul(prime, 1 ^ _mul(xi_inv, Xj))
        if prime == 0:
            raise RSError("could not correct")
        y = _mul(Xi, _poly_eval(list(reversed(err_eval)), xi_inv))
        E[err_pos[i]] = _div(y, prime)
    return _poly_add(msg, E)


def _find_error_locator(synd, nsym):
    err_loc, old_loc = [1], [1]
    shift = len(synd) - nsym if len(synd) > nsym else 0
    for i in range(nsym):
        K = i + shift
        delta = synd[K]
        for j in range(1, len(err_loc)):
            delta ^= _mul(err_loc[len(err_loc) - 1 - j], synd[K - j])
        old_loc = old_loc + [0]
        if delta:
            if len(old_loc) > len(err_loc):
                new_loc = _poly_scale(old_loc, delta)
                old_loc = _poly_scale(err_loc, _inv(delta))
                err_loc = new_loc
            err_loc = _poly_add(err_loc, _poly_scale(old_loc, delta))
    while err_loc and err_loc[0] == 0:
        err_loc.pop(0)
    if (len(err_loc) - 1) * 2 > nsym:
        raise RSError("too many errors")
    return err_loc


def _find_errors(err_loc_rev, n):
    errs = len(err_loc_rev) - 1
    pos = [n - 1 - i for i in range(n) if _poly_eval(err_loc_rev, _pow(2, i)) == 0]
    if len(pos) != errs:
        raise RSError("could not locate errors")
    return pos


def _decode_block(block, nsym):
    msg = list(block)
    synd = _syndromes(msg, nsym)
    if max(synd) == 0:
        return msg[:-nsym], 0
    err_loc = _find_error_locator(synd, nsym)
    err_pos = _find_errors(list(reversed(err_loc)), len(msg))
    msg = _correct_errata(msg, synd, err_pos)
    if max(_syndromes(msg, nsym)) != 0:
        raise RSError("could not correct")
    return msg[:-nsym], len(err_pos)


def rs_encode(data: bytes, nsym: int) -> bytes:
    if nsym == 0:
        return bytes(data)
    if nsym < 2 or nsym > 128 or nsym % 2:
        raise ValueError("ECC parity must be 0 or an even number from 2 to 128")
    k = 255 - nsym
    out = bytearray()
    for i in range(0, len(data), k):
        out += bytes(_encode_block(data[i : i + k], nsym))
    return bytes(out)


def rs_decode(data: bytes, nsym: int):
    """Returns (data, corrected). Raises RSError if uncorrectable."""
    if nsym == 0:
        return bytes(data), 0
    out = bytearray()
    corrected = 0
    for i in range(0, len(data), 255):
        block = data[i : i + 255]
        if len(block) <= nsym:
            raise RSError("truncated codeword")
        d, c = _decode_block(block, nsym)
        out += bytes(d)
        corrected += c
    return bytes(out), corrected


def rs_encoded_length(n: int, nsym: int) -> int:
    if nsym == 0:
        return n
    return n + -(-n // (255 - nsym)) * nsym
