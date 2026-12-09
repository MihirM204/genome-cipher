"""Regression tests for problems found during the 2.2 re-verification."""
import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

import genome_cipher as gc
from genome_cipher import core

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_cli_never_writes_outside_the_current_folder(tmp_path):
    inner = tmp_path / "inner"
    inner.mkdir()
    (inner / "evil.dna").write_text(gc.encode(b"owned", "pw", filename="../../ESCAPED.txt", scrypt_log_n=10))
    env = {**os.environ, "GENOME_CIPHER_KEY": "pw", "PYTHONPATH": str(ROOT / "python")}
    run = lambda: subprocess.run([sys.executable, "-m", "genome_cipher", "decode", "-i", "evil.dna"], cwd=inner, env=env, capture_output=True, text=True)
    assert run().returncode == 0
    assert (inner / "ESCAPED.txt").read_bytes() == b"owned"
    assert not (tmp_path / "ESCAPED.txt").exists()
    second = run()
    assert second.returncode != 0 and "already exists" in second.stderr


def test_keygen_creates_a_private_key_file(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "python")}
    subprocess.run([sys.executable, "-m", "genome_cipher", "keygen", "-o", "me.key"], cwd=tmp_path, env=env, capture_output=True, check=True)
    assert oct((tmp_path / "me.key").stat().st_mode & 0o777) == "0o600"


def test_cli_opens_a_quorum_message_with_shares(tmp_path):
    seq, shares = gc.encode_quorum("quorum via cli", 2, 3)
    (tmp_path / "q.dna").write_text(seq)
    (tmp_path / "s1").write_text(shares[0])
    env = {**os.environ, "PYTHONPATH": str(ROOT / "python")}
    r = subprocess.run([sys.executable, "-m", "genome_cipher", "decode", "-i", "q.dna", "--share", "s1", "--share", shares[2]],
                       cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "quorum via cli"


def test_exported_decoders_enforce_expiry():
    seq = gc.encode("stale", "pw", scrypt_log_n=10, expires=time.time() * 1000 + 800)
    time.sleep(1.2)
    with pytest.raises(gc.GenomeCipherError) as e:
        gc.decode_gene(seq, "pw")
    assert e.value.code == "EXPIRED"
    assert gc.decode_gene(seq, "pw", allow_expired=True)["text"] == "stale"


def test_signature_binds_the_encryption_key_and_legacy_still_verifies():
    alice, bob = gc.generate_identity(), gc.generate_identity()
    d = gc.decode_detailed(gc.encode("hi", None, recipients=[bob["publicKey"]], sign_with=alice["secret"]), bob["secret"])
    assert d["signature"]["valid"] and not d["signature"]["legacy"]
    v = next(x for x in json.loads((ROOT / "test/vectors/legacy.json").read_text())["vectors"] if x.get("signer"))
    old = gc.decode_detailed(v["sequence"], v["key"])["signature"]
    assert old["valid"] and old["legacy"]


def test_passphrase_starting_like_a_share():
    s = gc.encode("ok", "gcshare1 is how it begins", scrypt_log_n=10)
    assert gc.decode(s, "gcshare1 is how it begins") == "ok"
