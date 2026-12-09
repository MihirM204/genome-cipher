#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { basename } from 'node:path';
import { createInterface } from 'node:readline';
import * as gc from '../src/index.js';

const HELP = `genome-cipher — encryption that lives in DNA

Modes (encode --mode)
  gene   one realistic synthetic gene (default)
  glow   hidden in the codons of a real protein (default EGFP); short messages
  pool   a fountain-coded pool of synthesis-ready oligos, for real DNA storage

Commands
  encode [text]          encrypt text, a file (-i) or stdin
  decode                 decrypt any mode (auto-detected) from -i or stdin
  keygen -o <file>       create an identity; prints your public key
  pubkey --identity <f>  print the public key of an identity
  fingerprint <gcpub1…>  show a key's fingerprint and its picture (or --identity <f>)
  inspect                public facts about a sequence (no key needed)
  check                  synthesis report: GC, runs, restriction sites
  capacity [protein]     how many bytes glow mode can hide
  mutate --count N       add N random point mutations
  simulate               simulate sequencing a pool (errors, dropout, coverage)

Encode options
  -m, --mode <gene|glow|pool>
  -r, --recipient <gcpub1…>   encrypt to a public key (repeatable); no passphrase
  -q, --quorum <k>of<n>       split the key into n shares, any k of which open it;
                              shares go to <output>.share1 … (or are printed)
      --expires <when>        refuse to decode after a date (2027-01-31) or duration (7d, 12h)
      --sign <file>           sign with your identity
  -p, --protein <name|seq>    glow carrier (default EGFP)
  -f, --fasta                 gene: FASTA output
      --csv                   pool: CSV for ordering oligos
  -w, --watermark <text>      gene: public case watermark
      --ecc <n> --pad <n> --redundancy <x>
      --scrypt-logn <n>       passphrase strength: scrypt cost 10–20 (default 17 = 128 MB)
      --kdf pbkdf2            use PBKDF2 instead of scrypt (with --iterations <n>)
      --no-compress           never compress before encrypting
      --exact-recipients      don't add decoys that hide the recipient count

Common
  -i, --input <file>   -o, --output <file>
      --identity <file>   your secret key (to decode public-key messages)
      --share <file|str>  a quorum share (repeat for each one you have)
      --allow-expired     read a message even after its expiry date
      --key-file <file> | GENOME_CIPHER_KEY | --key <text> | prompt

Simulate options
  --coverage 5 --sub 0.005 --ins 0.0005 --del 0.0005 --dropout 0.02 --seed N

Examples
  genome-cipher keygen -o me.key
  genome-cipher encode "launch at dawn" -r gcpub1… --sign me.key -o note.dna
  genome-cipher decode -i note.dna --identity me.key
  genome-cipher encode "meet 9pm" --mode glow -o gfp.dna
  genome-cipher encode -i photo.jpg --mode pool --csv -o order.csv
  genome-cipher simulate -i pool.fasta --coverage 8 --sub 0.03 | genome-cipher decode
`;

const { values: o, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    input: { type: 'string', short: 'i' },
    output: { type: 'string', short: 'o' },
    mode: { type: 'string', short: 'm' },
    recipient: { type: 'string', short: 'r', multiple: true },
    quorum: { type: 'string', short: 'q' },
    expires: { type: 'string' },
    share: { type: 'string', multiple: true },
    'allow-expired': { type: 'boolean' },
    sign: { type: 'string' },
    protein: { type: 'string', short: 'p' },
    fasta: { type: 'boolean', short: 'f' },
    csv: { type: 'boolean' },
    watermark: { type: 'string', short: 'w' },
    ecc: { type: 'string' },
    iterations: { type: 'string' },
    pad: { type: 'string' },
    redundancy: { type: 'string' },
    'scrypt-logn': { type: 'string' },
    kdf: { type: 'string' },
    'no-compress': { type: 'boolean' },
    'exact-recipients': { type: 'boolean' },
    count: { type: 'string' },
    identity: { type: 'string' },
    key: { type: 'string' },
    'key-file': { type: 'string' },
    coverage: { type: 'string' },
    sub: { type: 'string' },
    ins: { type: 'string' },
    del: { type: 'string' },
    dropout: { type: 'string' },
    seed: { type: 'string' },
    help: { type: 'boolean', short: 'h' },
  },
});
const [command, ...rest] = positionals;

function fail(msg) {
  process.stderr.write(`genome-cipher: ${msg}\n`);
  process.exit(1);
}
const say = (msg) => process.stderr.write(msg + '\n');

async function readStdin() {
  if (process.stdin.isTTY) return null;
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks);
}

function promptHidden(question) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    rl._writeToOutput = (s) => {
      if (s.includes(question)) process.stderr.write(s);
    };
    rl.question(question, (a) => {
      rl.close();
      process.stderr.write('\n');
      resolve(a);
    });
  });
}

async function passphrase(confirm) {
  if (o['key-file']) return readFileSync(o['key-file'], 'utf8').replace(/\r?\n$/, '');
  if (process.env.GENOME_CIPHER_KEY) return process.env.GENOME_CIPHER_KEY;
  if (o.key) return o.key;
  if (!process.stdin.isTTY) fail('no passphrase: use --key-file, GENOME_CIPHER_KEY or --key when piping input');
  const p = await promptHidden('Passphrase: ');
  if (confirm && (await promptHidden('Repeat passphrase: ')) !== p) fail('passphrases do not match');
  return p;
}

const num = (name, v, int = true) => {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || (int && !Number.isInteger(n))) fail(`--${name} must be a ${int ? 'whole ' : ''}number`);
  return n;
};

function emit(text) {
  if (o.output) {
    writeFileSync(o.output, text);
    say(`Wrote ${o.output}`);
  } else process.stdout.write(text.endsWith('\n') ? text : text + '\n');
}

async function readText() {
  if (o.input) return readFileSync(o.input, 'utf8');
  if (rest.length) return rest.join(' ');
  const s = await readStdin();
  if (!s) fail('nothing given: use -i <file> or pipe it in');
  return s.toString('utf8');
}

const commands = {
  async encode() {
    const mode = o.mode || 'gene';
    let input;
    let filename;
    if (o.input) {
      input = new Uint8Array(readFileSync(o.input));
      filename = basename(o.input);
      if (mode === 'glow') input = Buffer.from(input).toString('utf8');
    } else if (rest.length) input = rest.join(' ');
    else {
      const s = await readStdin();
      if (!s) fail('nothing to encode: give text, -i <file>, or pipe data in');
      input = s.toString('utf8');
    }
    const opts = {
      mode,
      format: mode === 'pool' ? (o.csv ? 'csv' : 'fasta') : o.fasta ? 'fasta' : 'raw',
      watermark: o.watermark || '',
      ecc: num('ecc', o.ecc),
      iterations: num('iterations', o.iterations),
      pad: num('pad', o.pad),
      redundancy: num('redundancy', o.redundancy, false),
      scryptLogN: num('scrypt-logn', o['scrypt-logn']),
      kdf: o.kdf,
      compress: o['no-compress'] ? false : undefined,
      hideRecipientCount: o['exact-recipients'] ? false : undefined,
      protein: o.protein,
      filename: mode === 'glow' ? undefined : filename,
    };
    for (const k of Object.keys(opts)) if (opts[k] === undefined) delete opts[k];
    if (o.sign) opts.signWith = readFileSync(o.sign, 'utf8');
    if (o.expires) opts.expires = o.expires;
    let key = null;
    if (o.quorum) {
      const m = /^(\d+)\s*(?:of|\/)\s*(\d+)$/i.exec(o.quorum);
      if (!m) fail('--quorum takes a value like 3of5');
      opts.quorum = { threshold: Number(m[1]), shares: Number(m[2]) };
    } else if (o.recipient?.length) opts.recipients = o.recipient;
    else key = await passphrase(true);
    const r = await gc.encodeDetailed(input, key, opts);
    emit(r.sequence);
    if (r.shares) {
      if (o.output) {
        r.shares.forEach((sh, i) => writeFileSync(`${o.output}.share${i + 1}`, sh + '\n', { mode: 0o600 }));
        say(`Wrote ${r.shares.length} shares: ${o.output}.share1 … .share${r.shares.length}. Any ${opts.quorum.threshold} open it; give one to each person.`);
      } else {
        say(`\nShares (any ${opts.quorum.threshold} of ${r.shares.length} open it; give one to each person):`);
        r.shares.forEach((sh, i) => say(`  ${i + 1}: ${sh}`));
      }
    }
    if (opts.expires) say(`Expires: ${new Date(gc.parseExpiry(opts.expires) * 1000).toISOString()}`);
    if (mode === 'pool') say(`${r.stats.oligos} oligos × ${r.stats.oligoLength} nt (${r.stats.totalBases.toLocaleString()} bases, ${r.stats.bitsPerBase.toFixed(2)} bits/base)`);
  },

  async decode() {
    const text = await readText();
    const mode = gc.detectMode(text);
    if (!mode) fail('this does not look like Genome Cipher output');
    let creds;
    if (o.share?.length) creds = { shares: o.share.map((s) => (existsSync(s) ? readFileSync(s, 'utf8') : s).trim()) };
    else if (o.identity) creds = { identity: readFileSync(o.identity, 'utf8') };
    else {
      const info = mode === 'gene' ? gc.inspect(text) : {};
      if (info.encryption === 'recipients') fail(`this message is encrypted to public keys; pass --identity <your key file>`);
      if (info.encryption === 'quorum') fail('this message needs quorum shares; pass --share <file> once per share');
      creds = { passphrase: await passphrase(false) };
    }
    if (o['allow-expired']) creds.allowExpired = true;
    if (o.iterations) creds.iterations = num('iterations', o.iterations);
    if (o['scrypt-logn']) creds.scryptLogN = num('scrypt-logn', o['scrypt-logn']);
    let r;
    try {
      r = await gc.decodeDetailed(text, creds);
    } catch (e) {
      if (e.code === 'NEEDS_IDENTITY') fail(`${e.message} Use --identity <file>.`);
      if (e.code === 'NEEDS_SHARES') fail(`${e.message} Use --share <file> once per share.`);
      if (e.code === 'EXPIRED') fail(`${e.message.replace('Pass allowExpired', 'Use --allow-expired')}`);
      if (e.report) say(JSON.stringify(e.report));
      throw e;
    }
    if (r.corrected) {
      const fixed = r.corrected.header + r.corrected.body;
      if (fixed) say(`Repaired ${fixed} damaged byte(s).`);
    }
    if (r.report) say(`Reads: ${r.report.reads} (${r.report.usable} usable, ${r.report.recoveredByConsensus} rescued by consensus) → ${r.report.uniqueOligos} distinct oligos`);
    if (r.signature) {
      say(`${r.signature.valid ? 'Valid' : 'INVALID'} signature from ${r.signature.fingerprint}\n  ${r.signature.publicKey}`);
      if (r.signature.legacy) say('  (older signature format: the encryption key shown is not covered by it; check the fingerprint)');
      say(await gc.fingerprintArt(r.signature.publicKey));
    }
    if (r.quorum) {
      say(`Opened with shares ${r.quorum.sharesUsed.join(', ')} (needed ${r.quorum.threshold}).`);
      if (r.quorum.badShares.length) say(`Warning: share(s) ${r.quorum.badShares.join(', ')} did not match. They may be damaged or tampered with.`);
    }
    if (r.expiresAt) say(r.expired ? `EXPIRED on ${r.expiresAt} (read anyway because of --allow-expired)` : `Expires: ${r.expiresAt}`);
    if (r.watermark) say(`Watermark: ${r.watermark}`);
    if (r.kind === 'text' && !o.output) return process.stdout.write(r.text + '\n');
    const out = o.output || (r.filename ? basename(r.filename) : null);
    if (!out) return process.stdout.write(Buffer.from(r.bytes));
    if (!o.output && existsSync(out)) fail(`${out} already exists; choose a path with -o`);
    writeFileSync(out, r.bytes);
    say(`Wrote ${out}`);
  },

  async keygen() {
    if (!o.output) fail('keygen needs -o <file> for the secret key');
    if (existsSync(o.output)) fail(`${o.output} already exists`);
    const id = await gc.generateIdentity();
    writeFileSync(o.output, `# Genome Cipher secret key. Keep this private.\n# public: ${id.publicKey}\n# fingerprint: ${id.fingerprint}\n${id.secret}\n`, { mode: 0o600 });
    say(`Secret key written to ${o.output}. Fingerprint ${id.fingerprint}`);
    say(await gc.fingerprintArt(id.publicKey));
    process.stdout.write(id.publicKey + '\n');
  },

  async fingerprint() {
    const pub = o.identity ? await gc.publicKeyOf(readFileSync(o.identity, 'utf8')) : (rest[0] || (await readText())).trim();
    const k = await gc.parsePublicKey(pub);
    const { fingerprint } = await import('../src/keys.js');
    process.stdout.write(`${await fingerprint(k.xPublic, k.edPublic)}\n${await gc.fingerprintArt(pub)}\n`);
    if (o.output) {
      writeFileSync(o.output, await gc.fingerprintGlyph(pub, { size: 240, background: '#ffffff' }));
      say(`Wrote ${o.output}`);
    }
  },

  async pubkey() {
    if (!o.identity) fail('pubkey needs --identity <file>');
    process.stdout.write((await gc.publicKeyOf(readFileSync(o.identity, 'utf8'))) + '\n');
  },

  async inspect() {
    process.stdout.write(JSON.stringify(gc.inspect(await readText()), null, 2) + '\n');
  },

  async check() {
    const text = await readText();
    const recs = gc.parseRecords(text);
    const reports = recs.map((r) => gc.checkSynthesis(r));
    const bad = reports.filter((r) => !r.ok);
    if (recs.length === 1) process.stdout.write(JSON.stringify(reports[0], null, 2) + '\n');
    else {
      process.stdout.write(`${recs.length} sequences, ${bad.length} with issues\n`);
      bad.slice(0, 20).forEach((r, i) => process.stdout.write(`  #${recs.indexOf(recs[reports.indexOf(r)]) + 1}: ${r.issues.join('; ')}\n`));
    }
  },

  async capacity() {
    process.stdout.write(JSON.stringify(gc.glowCapacity(rest[0] || o.protein || 'EGFP'), null, 2) + '\n');
  },

  async mutate() {
    const count = num('count', o.count);
    if (count === undefined) fail('mutate needs --count <n>');
    const { sequence } = gc.mutate(await readText(), { count });
    emit(o.fasta ? gc.toFasta(sequence) : sequence);
  },

  async simulate() {
    const oligos = gc.parseRecords(await readText());
    const sim = gc.simulateSequencing(oligos, {
      coverage: num('coverage', o.coverage, false),
      substitution: num('sub', o.sub, false),
      insertion: num('ins', o.ins, false),
      deletion: num('del', o.del, false),
      dropout: num('dropout', o.dropout, false),
      seed: num('seed', o.seed),
      ...{},
    });
    for (const k of Object.keys(sim.stats.config)) if (sim.stats.config[k] === undefined) delete sim.stats.config[k];
    say(`${sim.stats.reads} reads from ${sim.stats.oligos} oligos; ${sim.stats.oligosNeverRead} never read; ${sim.stats.errorsIntroduced} errors introduced`);
    emit(sim.fastq);
  },
};

async function main() {
  if (o.help || !command) return process.stdout.write(HELP);
  const fn = commands[command];
  if (!fn) fail(`unknown command "${command}". Run genome-cipher --help`);
  await fn();
}

// Exit quietly if whatever we're writing to stops reading (e.g. "| head").
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (e) => {
    if (e.code === 'EPIPE') process.exit(0);
    throw e;
  });
}

main().catch((e) => fail(e.message));
