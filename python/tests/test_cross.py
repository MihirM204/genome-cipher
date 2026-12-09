"""Cross-language compatibility. Run `node test/cross/js_make.mjs` first (npm run test:cross does it all)."""

import hashlib
import json
import pathlib

import pytest

import genome_cipher as gc
from genome_cipher.pool import degree_cdf, neighbors

OUT = pathlib.Path(__file__).resolve().parents[2] / "test" / "cross" / "out"
JS = OUT / "js.json"
pytestmark = pytest.mark.skipif(not JS.exists(), reason="run node test/cross/js_make.mjs first")


def load():
    return json.loads(JS.read_text())


def test_degree_tables_match_javascript_exactly():
    data = load()
    for K, digest in data["cdf"].items():
        mine = hashlib.sha256(",".join(str(v) for v in degree_cdf(int(K))).encode()).hexdigest()
        assert mine == digest, f"degree CDF differs at K={K}"
    for n in data["neighbors"]:
        assert neighbors(n["seed"], n["K"]) == n["n"]


@pytest.mark.parametrize("i", range(16))
def test_python_decodes_javascript(i):
    cases = load()["cases"]
    if i >= len(cases):
        pytest.skip()
    c = cases[i]
    kw = {k: v for k, v in {"iterations": c.get("iterations"), "scrypt_log_n": c.get("scryptLogN")}.items() if v}
    d = gc.decode_detailed(c["seq"], c["shares"] if c.get("shares") else c["key"], **kw)
    assert d["text"] == c["text"], c["name"]
    if c.get("signer"):
        assert d["signature"]["valid"] and d["signature"]["publicKey"] == c["signer"]


def test_write_cases_for_javascript():
    alice, bob = gc.generate_identity(), gc.generate_identity()
    msg = "Written by Python 🐍 " + "y" * 150
    cases = [
        {"name": "gene passphrase", "key": "pw", "text": msg, "watermark": "py",
         "seq": gc.encode(msg, "pw", scrypt_log_n=10, watermark="py")},
        {"name": "gene recipients + signature", "key": bob["secret"], "signer": alice["publicKey"], "text": msg,
         "seq": gc.encode(msg, None, recipients=[bob["publicKey"]], sign_with=alice["secret"])},
        {"name": "glow", "key": "pw", "scryptLogN": 10, "text": "python glow",
         "seq": gc.encode("python glow", "pw", mode="glow", scrypt_log_n=10)},
        {"name": "quorum 2 of 3 + expiry", "shares": None, "text": msg, "seq": None},
        {"name": "pool", "key": bob["secret"], "text": msg * 2,
         "seq": gc.encode(msg * 2, None, mode="pool", recipients=[bob["publicKey"]])},
    ]
    seq, shares = gc.encode_quorum(msg, 2, 3, expires="30d")
    cases[3].update(seq=seq, shares=[shares[0], shares[2]])
    (OUT / "py.json").write_text(json.dumps({"cases": cases}))
