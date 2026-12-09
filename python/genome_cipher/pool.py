"""DNA-storage mode: fountain-coded oligo pools, read parsing and consensus."""

from __future__ import annotations

import math
import os
import struct

from .core import (
    GenomeCipherError, seal, parse_header, unlock, open_payload, to_payload, reverse_complement,
    parse_records, gc_content, max_homopolymer, has_site,
)
from .rs import rs_encode, rs_decode, RSError

M32 = 0xFFFFFFFF
FWD = "CTGACACTGATGCATCCGAA"
REV = "GTCAGTACGATCGTTGCAGA"
REV_RC = reverse_complement(REV)
CHUNK, PARITY, PAYLOAD_BYTES, PAYLOAD_BASES = 24, 6, 36, 144
OLIGO_LENGTH = 20 + PAYLOAD_BASES + 20


# ------------------------------------------------------------ fountain

def prng(seed: int):
    s = seed & M32

    def nxt():
        nonlocal s
        s = (s + 0x9E3779B9) & M32
        z = s
        z = ((z ^ (z >> 16)) * 0x85EBCA6B) & M32
        z = ((z ^ (z >> 13)) * 0xC2B2AE35) & M32
        return (z ^ (z >> 16)) & M32

    return nxt


def _js_round(x: float) -> int:
    f = math.floor(x)
    return f + 1 if x - f >= 0.5 else f


_CDF = {}


def degree_cdf(K: int) -> list[int]:
    if K in _CDF:
        return _CDF[K]
    c, delta = 0.1, 0.05
    S = max(1.0, c * math.log(K / delta) * math.sqrt(K))
    pivot = max(1, min(K, math.floor(K / S)))
    w = [0.0] * (K + 1)
    for d in range(1, K + 1):
        rho = 1 / K if d == 1 else 1 / (d * (d - 1))
        tau = 0.0
        if d < pivot:
            tau = S / (K * d)
        elif d == pivot:
            tau = (S * math.log(S / delta)) / K
        w[d] = rho + max(0.0, tau)
    total = 0.0
    for v in w:
        total += v
    cdf = [0] * (K + 1)
    acc = 0.0
    for d in range(1, K + 1):
        acc += w[d] / total
        cdf[d] = 4294967296 if d == K else _js_round(_js_round(acc * 1e9) * 4.294967296)
    _CDF[K] = cdf
    return cdf


def neighbors(seed: int, K: int) -> list[int]:
    nxt = prng(seed)
    cdf = degree_cdf(K)
    u = nxt()
    d = 1
    while d < K and cdf[d] <= u:
        d += 1
    out: set[int] = set()
    while len(out) < d:
        out.add(nxt() % K)
    return sorted(out)


DENSE = 4


def _sparse_count(K):
    return -(-K // 20) + 6


def parity_count(K):
    return _sparse_count(K) + DENSE


def checks_of(i, K):
    S = _sparse_count(K)
    nxt = prng((0x50524543 ^ i) & M32)
    out = set()
    while len(out) < 3:
        out.add(nxt() % S)
    dense = nxt()
    for h in range(DENSE):
        if (dense >> h) & 1:
            out.add(S + h)
    return sorted(out)


def intermediate(chunks):
    K = len(chunks)
    parity = [bytearray(len(chunks[0])) for _ in range(parity_count(K))]
    for i, c in enumerate(chunks):
        for j in checks_of(i, K):
            _xor(parity[j], c)
    return list(chunks) + [bytes(p) for p in parity]


def _xor(a: bytearray, b) -> None:
    for i in range(len(a)):
        a[i] ^= b[i]


def make_droplet(chunks, seed):
    idx = neighbors(seed, len(chunks))
    out = bytearray(chunks[idx[0]])
    for i in idx[1:]:
        _xor(out, chunks[i])
    return bytes(out)


def solve(droplets, source_k):
    P = parity_count(source_k)
    K = source_k + P
    chunks = [None] * K
    eqs = [{"idx": set(neighbors(s, K)), "data": bytearray(d)} for s, d in droplets]
    checks = [{source_k + j} for j in range(P)]
    for i in range(source_k):
        for j in checks_of(i, source_k):
            checks[j].add(i)
    chunk_size = len(droplets[0][1]) if droplets else CHUNK
    eqs += [{"idx": c, "data": bytearray(chunk_size)} for c in checks]
    by_chunk = [[] for _ in range(K)]
    for n, e in enumerate(eqs):
        for i in e["idx"]:
            by_chunk[i].append(n)
    solved = 0
    queue = [e for e in eqs if len(e["idx"]) == 1]
    while queue:
        e = queue.pop()
        if len(e["idx"]) != 1:
            continue
        (i,) = e["idx"]
        if chunks[i] is not None:
            continue
        chunks[i] = bytes(e["data"])
        solved += 1
        for n in by_chunk[i]:
            f = eqs[n]
            if f is e or i not in f["idx"]:
                continue
            _xor(f["data"], e["data"])
            f["idx"].discard(i)
            if len(f["idx"]) == 1:
                queue.append(f)
    def done():
        src = chunks[:source_k]
        return src, sum(c is not None for c in src)

    if solved == K:
        return done()
    unknown = [i for i in range(K) if chunks[i] is None]
    col = {i: c for c, i in enumerate(unknown)}
    rows = []
    for e in eqs:
        bits, data = 0, bytearray(e["data"])
        for i in e["idx"]:
            if chunks[i] is not None:
                _xor(data, chunks[i])
            else:
                bits ^= 1 << col[i]
        if bits:
            rows.append([bits, data])
    r = 0
    pivots = {}
    for c in range(len(unknown)):
        m = 1 << c
        p = next((q for q in range(r, len(rows)) if rows[q][0] & m), None)
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        for q in range(len(rows)):
            if q != r and rows[q][0] & m:
                rows[q][0] ^= rows[r][0]
                _xor(rows[q][1], rows[r][1])
        pivots[c] = r
        r += 1
    for c, rr in pivots.items():
        if rows[rr][0] == 1 << c:  # determined only if no free column remains
            chunks[unknown[c]] = bytes(rows[rr][1])
            solved += 1
    return done()


# ------------------------------------------------------------ oligos

def _whitening(seed):
    g = prng(seed)
    return bytes(g() & 255 for _ in range(PAYLOAD_BYTES))


WHITEN = _whitening(0x67637032)
WHITEN_LEGACY = _whitening(0x67637031)  # pools made before droplet masking


def _droplet_mask(seed):
    g = prng((seed ^ 0x6D61736B) & M32)
    return bytes(g() & 255 for _ in range(CHUNK))
_BASE = {"A": 0, "C": 1, "G": 2, "T": 3}


def _to_bases(b: bytes) -> str:
    return "".join("ACGT"[v >> 6] + "ACGT"[(v >> 4) & 3] + "ACGT"[(v >> 2) & 3] + "ACGT"[v & 3] for v in b)


def _to_bytes(s: str):
    try:
        return bytes((_BASE[s[i]] << 6) | (_BASE[s[i + 1]] << 4) | (_BASE[s[i + 2]] << 2) | _BASE[s[i + 3]] for i in range(0, len(s), 4))
    except KeyError:
        return None


def _screen(o, min_gc, max_gc, max_run):
    g = gc_content(o)
    return min_gc <= g <= max_gc and max_homopolymer(o) <= max_run and not has_site(o, "GGTCTC") and not has_site(o, "CGTCTC")


def encode_pool(data, passphrase=None, *, recipients=None, sign_with=None, redundancy=0.5, iterations=600_000, pad=64,
                min_gc=0.4, max_gc=0.6, max_run=3, filename=None, **seal_opts) -> list[str]:
    kind, payload, fname = to_payload(data, filename)
    header, ct, _ = seal(kind, payload, fname, passphrase=passphrase, recipients=recipients, sign_with=sign_with,
                         iterations=iterations, pad=pad, **seal_opts)
    env = header + ct
    stream = struct.pack(">I", len(env)) + env
    stream += bytes(-len(stream) % CHUNK)
    K = len(stream) // CHUNK
    if K > 65535:
        raise GenomeCipherError("INPUT", "Input is too large for one pool (about 1.5 MB maximum).")
    chunks = intermediate([stream[i * CHUNK : (i + 1) * CHUNK] for i in range(K)])
    want = math.ceil(K * (1 + redundancy)) + 8  # small pools need a fixed margin
    oligos, used, tried = [], set(), 0
    while len(oligos) < want:
        tried += 1
        if tried > want * 400:
            raise GenomeCipherError("INPUT", "Could not meet the synthesis constraints.")
        s = int.from_bytes(os.urandom(4), "big")
        if s in used:
            continue
        used.add(s)
        drop = bytes(a ^ b for a, b in zip(make_droplet(chunks, s), _droplet_mask(s)))
        msg = struct.pack(">IH", s, K ^ (s & 0xFFFF)) + drop
        cw = bytes(a ^ b for a, b in zip(rs_encode(msg, PARITY), WHITEN))
        o = FWD + _to_bases(cw) + REV_RC
        if _screen(o, min_gc, max_gc, max_run):
            oligos.append(o)
    return oligos


def pool_fasta(oligos):
    w = len(str(len(oligos)))
    return "".join(f">gc_oligo_{str(i + 1).zfill(w)}\n{o}\n" for i, o in enumerate(oligos))


def _hamming(a, b):
    return sum(x != y for x, y in zip(a, b))


def _decode_payload(seg):
    raw = _to_bytes(seg)
    if raw is None:
        return None
    for whiten, masked in ((WHITEN, True), (WHITEN_LEGACY, False)):
        try:
            data, corrected = rs_decode(bytes(x ^ y for x, y in zip(raw, whiten)), PARITY)
        except RSError:
            continue
        seed, k = struct.unpack(">IH", data[:6])
        drop = data[6:]
        if masked:
            drop = bytes(a ^ b for a, b in zip(drop, _droplet_mask(seed)))
        return {"seed": seed, "K": k ^ (seed & 0xFFFF), "data": drop, "corrected": corrected}
    return None


def parse_read(read: str):
    for r in (read, reverse_complement(read)):
        if abs(len(r) - OLIGO_LENGTH) > 1:
            continue
        if _hamming(r[:20], FWD) > 5 and _hamming(r[-20:], REV_RC) > 5:
            continue
        seg = r[20 : len(r) - 20]
        if len(seg) == PAYLOAD_BASES:
            d = _decode_payload(seg)
            if d:
                return d
        elif len(seg) == PAYLOAD_BASES + 1:
            for i in range(len(seg)):
                d = _decode_payload(seg[:i] + seg[i + 1 :])
                if d and d["corrected"] <= 1:
                    return d
        elif len(seg) == PAYLOAD_BASES - 1:
            for i in range(len(seg) + 1):
                for b in "ACGT":
                    d = _decode_payload(seg[:i] + b + seg[i:])
                    if d and d["corrected"] <= 1:
                        return d
    return None


# ------------------------------------------------------------ consensus

def _kmers(s, k=8):
    return {s[i : i + k] for i in range(len(s) - k + 1)}


def _orient(reads):
    fk = _kmers(FWD, 6)
    rk = _kmers(REV_RC, 6)
    score = lambda r: len(_kmers(r[:30], 6) & fk) + len(_kmers(r[-30:], 6) & rk)  # noqa: E731
    out = []
    for read in reads:
        rc = reverse_complement(read)
        f, b = score(read), score(rc)
        if max(f, b) >= 4:
            out.append(read if f >= b else rc)
    return out


def _cluster(reads, min_shared=0.25):
    index, clusters = {}, []
    for r in reads:
        ks = _kmers(r)
        hits = {}
        for m in ks:
            for c in index.get(m, ()):
                hits[c] = hits.get(c, 0) + 1
        best = max(hits.items(), key=lambda kv: kv[1], default=(None, 0))
        if best[0] is not None and best[1] >= min_shared * len(ks):
            clusters[best[0]].append(r)
        else:
            clusters.append([r])
            for m in ks:
                index.setdefault(m, []).append(len(clusters) - 1)
    return clusters


def _align(draft, read, band=24):
    n, m = len(draft), len(read)
    if abs(n - m) > band:
        return None
    INF = 10**9
    score = {(0, 0): 0}
    move = {}
    for i in range(n + 1):
        for j in range(max(0, i - band), min(m, i + band) + 1):
            if i == 0 and j == 0:
                continue
            best, mv = INF, 0
            if i and j and (i - 1, j - 1) in score:
                v = score[(i - 1, j - 1)] + (draft[i - 1] != read[j - 1])
                if v < best:
                    best, mv = v, 0
            if i and (i - 1, j) in score:
                v = score[(i - 1, j)] + 1
                if v < best:
                    best, mv = v, 1
            if j and (i, j - 1) in score:
                v = score[(i, j - 1)] + 1
                if v < best:
                    best, mv = v, 2
            score[(i, j)] = best
            move[(i, j)] = mv
    cols, ins = ["-"] * n, [""] * (n + 1)
    i, j = n, m
    while i > 0 or j > 0:
        mv = move[(i, j)]
        if i and j and mv == 0:
            cols[i - 1] = read[j - 1]
            i, j = i - 1, j - 1
        elif i and (mv == 1 or j == 0):
            i -= 1
        else:
            ins[i] = read[j - 1] + ins[i]
            j -= 1
    return cols, ins


def _consensus(reads, expected, rounds=3):
    draft = sorted(reads, key=lambda r: abs(len(r) - expected))[0]
    ties = []
    for _ in range(rounds):
        n = len(draft)
        counts = [{"A": 0, "C": 0, "G": 0, "T": 0, "-": 0} for _ in range(n)]
        ins_counts = [{} for _ in range(n + 1)]
        used = 0
        for r in reads:
            a = _align(draft, r)
            if not a:
                continue
            used += 1
            for i, b in enumerate(a[0]):
                counts[i][b] += 1
            for i, s in enumerate(a[1]):
                if s:
                    ins_counts[i][s[0]] = ins_counts[i].get(s[0], 0) + 1
        if not used:
            return None
        nxt, ties = [], []
        for i in range(n + 1):
            if sum(ins_counts[i].values()) * 2 > used:
                nxt.append(max(ins_counts[i].items(), key=lambda kv: kv[1])[0])
            if i == n:
                break
            ranked = sorted(counts[i].items(), key=lambda kv: -kv[1])
            if ranked[0][0] == "-":
                continue
            if ranked[1][1] == ranked[0][1] and ranked[1][0] != "-":
                ties.append((len(nxt), [b for b, c in ranked if c == ranked[0][1] and b != "-"]))
            nxt.append(ranked[0][0])
        nxt = "".join(nxt)
        if nxt == draft:
            break
        draft = nxt
    return draft, ties


def _consensus_droplets(reads):
    out = []
    for c in _cluster(_orient(reads)):
        if len(c) < 2:
            continue
        res = _consensus(c, OLIGO_LENGTH)
        if not res:
            continue
        seq, ties = res
        ties = ties if len(ties) <= 10 else []
        total = 1
        for _, opts in ties:
            total *= len(opts)
        base = list(seq)
        for combo in range(total):
            rest = combo
            for i, opts in ties:
                base[i] = opts[rest % len(opts)]
                rest //= len(opts)
            d = parse_read("".join(base))
            if d:
                out.append(d)
                break
    return out


def decode_pool(reads, passphrase=None, identity=None) -> dict:
    lst = [r.upper() for r in reads] if isinstance(reads, list) else parse_records(reads)
    votes, Ks, failed = {}, {}, []
    report = {"reads": len(lst), "usable": 0, "rejected": 0, "recoveredByConsensus": 0}

    def consider(d):
        Ks[d["K"]] = Ks.get(d["K"], 0) + 1
        v = votes.setdefault((d["seed"], d["K"]), {})
        v[d["data"]] = v.get(d["data"], 0) + 1

    for r in lst:
        d = parse_read(r)
        if d:
            report["usable"] += 1
            consider(d)
        else:
            report["rejected"] += 1
            failed.append(r)
    for d in _consensus_droplets(failed):
        report["recoveredByConsensus"] += 1
        consider(d)
    if not Ks:
        raise GenomeCipherError("CORRUPT", "No usable reads. Are these reads from a Genome Cipher pool?")
    K = max(Ks.items(), key=lambda kv: kv[1])[0]
    droplets = [(seed, max(v.items(), key=lambda kv: kv[1])[0]) for (seed, k), v in votes.items() if k == K]
    chunks, solved = solve(droplets, K)
    report.update(uniqueOligos=len(droplets), chunks=K, chunksRecovered=solved)
    if solved < K:
        raise GenomeCipherError("CORRUPT", f"Recovered {solved} of {K} chunks from {len(droplets)} distinct oligos. More reads (coverage) are needed.")
    stream = b"".join(chunks)
    (n,) = struct.unpack(">I", stream[:4])
    env = stream[4 : 4 + n]
    h = parse_header(env)
    aes_key, _ = unlock(h, passphrase, identity)
    res = open_payload(h, aes_key, env[h["length"] :])
    res.update(mode="pool", encryption=h["mode"], report=report)
    return res


def looks_like_pool(text) -> bool:
    recs = parse_records(text)
    return len(recs) >= 2 and sum(abs(len(r) - OLIGO_LENGTH) <= 3 for r in recs) / len(recs) > 0.5
