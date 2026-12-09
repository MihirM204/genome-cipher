# genome-cipher (Python)

The Python port of [Genome Cipher](https://github.com/MihirM204/genome-cipher): encryption that lives in DNA. It reads and writes the same formats as the JavaScript library, so a sequence made in one decodes in the other.

```python
import genome_cipher as gc

seq = gc.encode("hello", "my passphrase")
gc.decode(seq, "my passphrase")
```

See the main README for modes, public keys, signatures and the security notes, and SPEC.md for the format.
