import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rsEncode, rsDecode, rsEncodedLength } from '../src/rs.js';

const rand = (n) => Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256));

test('Reed-Solomon corrects up to nsym/2 errors per codeword', () => {
  for (let t = 0; t < 200; t++) {
    const nsym = [2, 8, 16, 32][t % 4];
    const msg = rand(1 + Math.floor(Math.random() * 600));
    const code = rsEncode(msg, nsym);
    assert.equal(code.length, rsEncodedLength(msg.length, nsym));
    for (let i = 0; i < code.length; i += 255) {
      const len = Math.min(255, code.length - i);
      const hits = new Set();
      const k = Math.floor(Math.random() * (nsym / 2 + 1));
      while (hits.size < k) hits.add(Math.floor(Math.random() * len));
      for (const p of hits) code[i + p] ^= 1 + Math.floor(Math.random() * 255);
    }
    assert.deepEqual(rsDecode(code, nsym).data, msg);
  }
});

test('Reed-Solomon never returns the original message when damage exceeds its capacity', () => {
  // Heavy damage either throws or miscorrects to other data; AES-GCM catches the latter.
  for (let t = 0; t < 50; t++) {
    const msg = rand(100);
    const code = rsEncode(msg, 4);
    for (let i = 0; i < 30; i++) code[i] ^= 1 + (i % 255);
    let same = false;
    try {
      same = rsDecode(code, 4).data.every((b, i) => b === msg[i]);
    } catch {
      same = false;
    }
    assert.equal(same, false);
  }
});

test('ecc 0 passes data through', () => {
  const msg = rand(50);
  assert.deepEqual(rsDecode(rsEncode(msg, 0), 0).data, msg);
});
