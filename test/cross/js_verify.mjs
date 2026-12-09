// Decodes the sequences that the Python port wrote.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import * as gc from '../../src/index.js';

const { cases } = JSON.parse(readFileSync(new URL('./out/py.json', import.meta.url)));
for (const c of cases) {
  const d = await gc.decodeDetailed(c.seq, c.shares ? { shares: c.shares } : c.scryptLogN || c.iterations ? { passphrase: c.key, scryptLogN: c.scryptLogN, iterations: c.iterations } : c.key);
  assert.equal(d.text, c.text, c.name);
  if (c.signer) {
    assert.equal(d.signature.valid, true, c.name);
    assert.equal(d.signature.publicKey, c.signer, c.name);
  }
  if (c.watermark) assert.equal(d.watermark, c.watermark, c.name);
  console.log(`ok - JavaScript decoded Python ${c.name}`);
}
