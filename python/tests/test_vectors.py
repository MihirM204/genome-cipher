"""Every published vector must decode in Python too."""

import json
import pathlib

import pytest

import genome_cipher as gc

VEC = pathlib.Path(__file__).resolve().parents[2] / "test" / "vectors"
CASES = [(f, v) for f in ("legacy.json", "current.json") for v in json.loads((VEC / f).read_text())["vectors"]]


@pytest.mark.parametrize("file,v", CASES, ids=[f"{f}: {v['name']}" for f, v in CASES])
def test_vector(file, v):
    kw = {k: x for k, x in {"iterations": v.get("iterations"), "scrypt_log_n": v.get("scryptLogN")}.items() if x}
    d = gc.decode_detailed(v["sequence"], v["shares"] if v.get("shares") else v["key"], **kw)
    assert d["text"] == v["text"]
    if v.get("signer"):
        assert d["signature"]["valid"] and d["signature"]["publicKey"] == v["signer"]
    if v.get("watermark"):
        assert d["watermark"] == v["watermark"]
    if v.get("expiresAt"):
        assert d["expiresAt"] == v["expiresAt"]
