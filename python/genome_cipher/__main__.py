"""python -m genome_cipher encode|decode|keygen|inspect"""

import argparse
import getpass
import json
import os
import sys

import genome_cipher as gc


def _key(args, confirm=False):
    if args.identity:
        return open(args.identity).read()
    if os.environ.get("GENOME_CIPHER_KEY"):
        return os.environ["GENOME_CIPHER_KEY"]
    if args.key:
        return args.key
    p = getpass.getpass("Passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != p:
        sys.exit("genome-cipher: passphrases do not match")
    return p


def main(argv=None):
    ap = argparse.ArgumentParser(prog="genome-cipher-py", description="Encryption that lives in DNA.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("encode")
    e.add_argument("text", nargs="?")
    e.add_argument("-i", "--input")
    e.add_argument("-o", "--output")
    e.add_argument("-m", "--mode", default="gene", choices=["gene", "glow", "pool"])
    e.add_argument("-r", "--recipient", action="append", default=[])
    e.add_argument("--sign", help="secret key file to sign with")
    e.add_argument("-k", "--key")
    e.add_argument("--identity", help=argparse.SUPPRESS)
    e.add_argument("--fasta", action="store_true")
    d = sub.add_parser("decode")
    d.add_argument("-i", "--input")
    d.add_argument("-o", "--output")
    d.add_argument("-k", "--key")
    d.add_argument("--identity", help="secret key file")
    d.add_argument("--share", action="append", default=[], help="a quorum share (file or text); repeat for each")
    d.add_argument("--allow-expired", action="store_true", help="read a message even after its expiry date")
    k = sub.add_parser("keygen")
    k.add_argument("-o", "--output", required=True)
    n = sub.add_parser("inspect")
    n.add_argument("-i", "--input")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "keygen":
            ident = gc.generate_identity()
            # Create the file readable by its owner only (0600), and never overwrite.
            fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(f"# Genome Cipher secret key. Keep this private.\n# public: {ident['publicKey']}\n{ident['secret']}\n")
            print(ident["publicKey"])
            print(f"fingerprint: {ident['fingerprint']}", file=sys.stderr)
        elif a.cmd == "encode":
            if a.input:
                data, fname = open(a.input, "rb").read(), os.path.basename(a.input)
            else:
                data, fname = (a.text if a.text is not None else sys.stdin.read()), None
            sign = open(a.sign).read() if a.sign else None
            key = None if a.recipient else _key(a, confirm=True)
            opts = {"fasta": a.fasta} if a.mode == "gene" else {}
            if fname and a.mode != "glow":
                opts["filename"] = fname
            out = gc.encode(data, key, mode=a.mode, recipients=a.recipient or None, sign_with=sign, **opts)
            open(a.output, "w").write(out) if a.output else print(out)
        elif a.cmd == "decode":
            text = open(a.input).read() if a.input else sys.stdin.read()
            if a.share:
                shares = [(open(x).read() if os.path.isfile(x) else x).strip() for x in a.share]
                r = gc.decode_detailed(text, shares, allow_expired=a.allow_expired)
            else:
                r = gc.decode_detailed(text, _key(a), allow_expired=a.allow_expired)
            if r.get("quorum"):
                q = r["quorum"]
                print(f"Opened with shares {', '.join(map(str, q['sharesUsed']))} (needed {q['threshold']}).", file=sys.stderr)
                if q["badShares"]:
                    print(f"Warning: share(s) {', '.join(map(str, q['badShares']))} did not match.", file=sys.stderr)
            if r.get("signature"):
                s = r["signature"]
                print(f"{'Valid' if s['valid'] else 'INVALID'} signature from {s['fingerprint']}", file=sys.stderr)
                if s.get("legacy"):
                    print("  (older signature format: the encryption key shown is not covered by it)", file=sys.stderr)
            if a.output or r["kind"] != "text":
                if a.output:
                    path = a.output
                else:
                    # The name comes from the message: keep only its last part, so a
                    # sender can't write outside this folder, and never overwrite.
                    name = os.path.basename((r.get("filename") or "").replace("\\", "/")) or "decoded.bin"
                    path = "decoded.bin" if name in (".", "..") else name
                    if os.path.exists(path):
                        sys.exit(f"genome-cipher: {path} already exists; choose a path with -o")
                open(path, "wb").write(r["bytes"])
                print(f"Wrote {path}", file=sys.stderr)
            else:
                print(r["text"])
        elif a.cmd == "inspect":
            print(json.dumps(gc.inspect(open(a.input).read() if a.input else sys.stdin.read()), indent=2))
    except gc.GenomeCipherError as err:
        sys.exit(f"genome-cipher: {err}")
    except BrokenPipeError:
        sys.stderr.close()


if __name__ == "__main__":
    main()
