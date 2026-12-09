#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { basename } from 'node:path';
import { createInterface } from 'node:readline';
import * as gc from '../src/index.js';

const HELP = `genome-cipher — encrypt data into a realistic synthetic gene

Usage
  genome-cipher encode [text] [options]     encrypt text, a file (-i) or stdin
  genome-cipher decode [options]            decrypt a sequence from -i or stdin
  genome-cipher inspect [options]           show public header facts (no key)
  genome-cipher mutate --count N [options]  add N random point mutations

Options
  -i, --input <file>       read from a file (encode: stored with its file name)
  -o, --output <file>      write the result to a file
  -f, --fasta              output FASTA instead of a raw sequence
  -w, --watermark <text>   hide public text in letter case ("methylation")
      --ecc <n>            Reed-Solomon parity bytes per codeword (default 16)
      --iterations <n>     PBKDF2 iterations (default 600000)
      --pad <n>            pad plaintext to a multiple of n bytes (default 64)
      --count <n>          mutations to add (mutate)

Passphrase (first match wins)
      --key-file <file>    read the passphrase from a file
      GENOME_CIPHER_KEY    environment variable
      --key <text>         on the command line (visible in shell history)
      (otherwise you are prompted)

Examples
  genome-cipher encode "meet at noon" --fasta -o note.fasta
  genome-cipher decode -i note.fasta
  genome-cipher encode -i report.pdf -o report.dna
`;

const { values: opts, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    input: { type: 'string', short: 'i' },
    output: { type: 'string', short: 'o' },
    fasta: { type: 'boolean', short: 'f' },
    watermark: { type: 'string', short: 'w' },
    ecc: { type: 'string' },
    iterations: { type: 'string' },
    pad: { type: 'string' },
    count: { type: 'string' },
    key: { type: 'string' },
    'key-file': { type: 'string' },
    help: { type: 'boolean', short: 'h' },
  },
});

const [command, ...rest] = positionals;

function fail(msg) {
  process.stderr.write(`genome-cipher: ${msg}\n`);
  process.exit(1);
}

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
    rl.question(question, (answer) => {
      rl.close();
      process.stderr.write('\n');
      resolve(answer);
    });
  });
}

async function passphrase(confirm) {
  if (opts['key-file']) return readFileSync(opts['key-file'], 'utf8').replace(/\r?\n$/, '');
  if (process.env.GENOME_CIPHER_KEY) return process.env.GENOME_CIPHER_KEY;
  if (opts.key) return opts.key;
  if (!process.stdin.isTTY) fail('no passphrase: use --key-file, GENOME_CIPHER_KEY or --key when piping input');
  const p = await promptHidden('Passphrase: ');
  if (confirm && (await promptHidden('Repeat passphrase: ')) !== p) fail('passphrases do not match');
  return p;
}

function int(name, value) {
  if (value === undefined) return undefined;
  const n = Number(value);
  if (!Number.isInteger(n)) fail(`--${name} must be a whole number`);
  return n;
}

function emit(text) {
  if (opts.output) writeFileSync(opts.output, text);
  else process.stdout.write(text.endsWith('\n') ? text : text + '\n');
}

async function readSequence() {
  if (opts.input) return readFileSync(opts.input, 'utf8');
  if (rest.length) return rest.join(' ');
  const s = await readStdin();
  if (!s) fail('no sequence given: use -i <file> or pipe it in');
  return s.toString('utf8');
}

async function main() {
  if (opts.help || !command) return process.stdout.write(HELP);

  if (command === 'encode') {
    let input;
    let filename;
    if (opts.input) {
      input = new Uint8Array(readFileSync(opts.input));
      filename = basename(opts.input);
    } else if (rest.length) {
      input = rest.join(' ');
    } else {
      const s = await readStdin();
      if (!s) fail('nothing to encode: give text, -i <file>, or pipe data in');
      input = s.toString('utf8');
    }
    const key = await passphrase(true);
    const seq = await gc.encode(input, key, {
      format: opts.fasta ? 'fasta' : 'raw',
      watermark: opts.watermark || '',
      ecc: int('ecc', opts.ecc) ?? gc.DEFAULTS.ecc,
      iterations: int('iterations', opts.iterations) ?? gc.DEFAULTS.iterations,
      pad: int('pad', opts.pad) ?? gc.DEFAULTS.pad,
      filename,
    });
    emit(seq);
    if (opts.output) process.stderr.write(`Wrote ${opts.output}\n`);
    return;
  }

  if (command === 'decode') {
    const seq = await readSequence();
    const key = await passphrase(false);
    const r = await gc.decodeDetailed(seq, key);
    const fixed = r.corrected.header + r.corrected.body;
    if (fixed) process.stderr.write(`Repaired ${fixed} damaged byte(s).\n`);
    if (r.kind === 'text' && !opts.output) return process.stdout.write(r.text + '\n');
    const out = opts.output || (r.filename ? basename(r.filename) : null);
    if (!out) return process.stdout.write(Buffer.from(r.bytes));
    if (!opts.output && existsSync(out)) fail(`${out} already exists; choose a path with -o`);
    writeFileSync(out, r.bytes);
    process.stderr.write(`Wrote ${out}\n`);
    return;
  }

  if (command === 'inspect') {
    const info = gc.inspect(await readSequence());
    return process.stdout.write(JSON.stringify(info, null, 2) + '\n');
  }

  if (command === 'mutate') {
    const count = int('count', opts.count);
    if (count === undefined) fail('mutate needs --count <n>');
    const { sequence } = gc.mutate(await readSequence(), { count });
    return emit(opts.fasta ? gc.toFasta(sequence) : sequence);
  }

  fail(`unknown command "${command}". Run genome-cipher --help`);
}

main().catch((e) => fail(e.message));
