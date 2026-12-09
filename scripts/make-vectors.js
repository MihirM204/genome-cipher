// Writes test/vectors/current.json: decryption test vectors for the
// current format. Any implementation must decode every vector to its text.
// Low scrypt cost (logN 10) keeps them quick to check; real use defaults to 17.
import { writeFileSync } from 'node:fs';
import * as gc from '../src/index.js';

const F = { scryptLogN: 10 };
const alice = await gc.generateIdentity();
const bob = await gc.generateIdentity();
const carol = await gc.generateIdentity();
const v = [];
const add = (name, key, text, sequence, extra = {}) => v.push({ name, key, text, sequence, ...extra });

add('gene, scrypt passphrase', 'vector-pass', 'scrypt envelope 🌿', await gc.encode('scrypt envelope 🌿', 'vector-pass', F));
add('gene, scrypt, compressed', 'vector-pass', 'repeat '.repeat(300), await gc.encode('repeat '.repeat(300), 'vector-pass', F));
add('gene, scrypt, watermark "lab-7"', 'vector-pass', 'watermarked', await gc.encode('watermarked', 'vector-pass', { ...F, watermark: 'lab-7' }), { watermark: 'lab-7' });
add('gene, 3 recipients padded to 4, signed by alice', carol.secret, 'for the team', await gc.encode('for the team', null, { recipients: [alice.publicKey, bob.publicKey, carol.publicKey], signWith: alice.secret }), { signer: alice.publicKey });
add('glow (EGFP), scrypt', 'vector-pass', 'glow vector', await gc.encode('glow vector', 'vector-pass', { mode: 'glow', ...F }), { scryptLogN: 10 });
add('pool, scrypt, masked droplets', 'vector-pass', 'pool vector '.repeat(20), await gc.encode('pool vector '.repeat(20), 'vector-pass', { mode: 'pool', ...F, compress: false }));
add('pool, 1 recipient', bob.secret, 'pool for bob', await gc.encode('pool for bob', null, { mode: 'pool', recipients: [bob.publicKey] }));

writeFileSync(new URL('../test/vectors/current.json', import.meta.url), JSON.stringify({
  note: 'Decryption test vectors for format v2 with scrypt, compression, decoy stanzas and masked pool droplets. Secret keys here are for testing only.',
  identities: { alice: alice.publicKey, bob: bob.publicKey, carol: carol.publicKey },
  vectors: v,
}, null, 1));
console.log(`wrote ${v.length} vectors`);
