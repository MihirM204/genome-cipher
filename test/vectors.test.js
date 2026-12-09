// Every published vector must decode. Old vectors must keep decoding forever.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as gc from '../src/index.js';

for (const file of ['legacy.json', 'current.json']) {
  const { vectors } = JSON.parse(readFileSync(new URL(`./vectors/${file}`, import.meta.url)));
  for (const v of vectors) {
    test(`${file}: ${v.name}`, async () => {
      const key = v.shares ? { shares: v.shares } : v.iterations || v.scryptLogN ? { passphrase: v.key, iterations: v.iterations, scryptLogN: v.scryptLogN } : v.key;
      const d = await gc.decodeDetailed(v.sequence, key);
      assert.equal(d.text, v.text);
      if (v.signer) {
        assert.equal(d.signature.valid, true);
        assert.equal(d.signature.publicKey, v.signer);
      }
      if (v.watermark) assert.equal(d.watermark, v.watermark);
      if (v.expiresAt) assert.equal(d.expiresAt, v.expiresAt);
    });
  }
}
