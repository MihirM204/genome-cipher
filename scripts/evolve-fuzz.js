#!/usr/bin/env node
// Evolutionary, coverage-guided fuzzer for the decoder.
//
// Inspired by Michael Conrad's EVOLVE (Benyus, "Biomimicry", ch. 6): a
// population of inputs mutates and recombines, and selection keeps the ones
// that reach code no earlier input reached ("new territory"). V8's built-in
// block coverage tells us what each input touched.
//
// A "finding" is any input that makes decoding throw something other than a
// GenomeCipherError, or take too long. Findings are saved to fuzz-findings/.
//
//   node scripts/evolve-fuzz.js [--generations 40] [--seed 1] [--budget-ms 2000]

import { Session } from 'node:inspector/promises';
import { mkdirSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import * as gc from '../src/index.js';

const { values: opt } = parseArgs({
  options: {
    generations: { type: 'string', default: '40' },
    seed: { type: 'string', default: '1' },
    'budget-ms': { type: 'string', default: '2000' },
    population: { type: 'string', default: '24' },
    quiet: { type: 'boolean', default: false },
  },
});
const GENERATIONS = Number(opt.generations);
const BUDGET_MS = Number(opt['budget-ms']);
const POP = Number(opt.population);
const SRC = new URL('../src/', import.meta.url).href;

// ------------------------------------------------------------ randomness

let state = Number(opt.seed) >>> 0 || 1;
const rnd = () => {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return (state >>> 0) / 4294967296;
};
const pick = (n) => Math.floor(rnd() * n);
const choose = (arr) => arr[pick(arr.length)];
const dna = (n) => Array.from({ length: n }, () => 'ACGT'[pick(4)]).join('');

// ------------------------------------------------------------ coverage

const session = new Session();
session.connect();
await session.post('Profiler.enable');
await session.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });

/** Blocks of src/ that ran since the last call, as "file:start-end" strings. */
async function takeCoverage() {
  const { result } = await session.post('Profiler.takePreciseCoverage');
  const hit = new Set();
  for (const script of result) {
    if (!script.url.startsWith(SRC)) continue;
    const file = script.url.slice(SRC.length);
    for (const fn of script.functions) {
      for (const r of fn.ranges) if (r.count > 0) hit.add(`${file}:${r.startOffset}-${r.endOffset}`);
    }
  }
  return hit;
}

// ------------------------------------------------------------ the organisms

const KEY = 'fuzz-pass';
const FAST = { scryptLogN: 10 };
const bob = await gc.generateIdentity();
const q = await gc.encodeDetailed('quorum seed', null, { quorum: { threshold: 2, shares: 3 } });
const seeds = [
  { text: await gc.encode('evolve me '.repeat(8), KEY, FAST), key: KEY },
  { text: await gc.encode('signed, expiring', KEY, { ...FAST, signWith: bob.secret, expires: '30d', watermark: 'wm' }), key: KEY },
  { text: await gc.encode('for bob', null, { recipients: [bob.publicKey] }), key: bob.secret },
  { text: q.sequence, key: { shares: q.shares.slice(0, 2) } },
  { text: await gc.encode('glow', KEY, { mode: 'glow', ...FAST }), key: { passphrase: KEY, ...FAST } },
  { text: await gc.encode('pool seed', KEY, { mode: 'pool', ...FAST }), key: KEY },
  { text: '>x\n' + dna(184) + '\n>y\n' + dna(184), key: KEY },
  { text: dna(400), key: KEY },
];

const MUTATIONS = {
  flip(s) {
    const a = s.split('');
    for (let i = 0; i < 1 + pick(8); i++) a[pick(a.length)] = 'ACGT'[pick(4)];
    return a.join('');
  },
  insert: (s) => {
    const i = pick(s.length);
    return s.slice(0, i) + dna(1 + pick(6)) + s.slice(i);
  },
  delete: (s) => {
    const i = pick(s.length);
    return s.slice(0, i) + s.slice(i + 1 + pick(12));
  },
  duplicate: (s) => {
    const i = pick(s.length);
    const n = 3 * (1 + pick(30));
    return s.slice(0, i) + s.slice(i, i + n) + s.slice(i);
  },
  truncate: (s) => s.slice(0, pick(s.length) + 1),
  lowercase: (s) => {
    const i = pick(s.length);
    return s.slice(0, i) + s.slice(i, i + 40).toLowerCase() + s.slice(i + 40);
  },
  junkChar: (s) => {
    const i = pick(s.length);
    return s.slice(0, i) + choose(['N', '>', '\n', ' ', '9', 'é', '\u0000']) + s.slice(i);
  },
  reverseComplement: (s) => (/^[ACGTacgt\s>]+$/.test(s) ? gc.reverseComplement(s.replace(/[^ACGTacgt]/g, '')) : s),
  splitRecords: (s) => s.replace(/[ACGT]{150,}/g, (m) => m.match(/.{1,184}/g).map((r, i) => `>r${i}\n${r}`).join('\n')),
};

/** Recombination: splice the front of one parent onto the back of another. */
const crossover = (a, b) => a.slice(0, pick(a.length)) + b.slice(pick(b.length));

// ------------------------------------------------------------ selection

const territory = new Set();
const findings = [];
let executions = 0;

async function live(org) {
  executions++;
  await takeCoverage(); // reset counters
  const t0 = performance.now();
  let outcome = 'decoded';
  try {
    await gc.decodeDetailed(org.text, org.key);
    gc.inspect(org.text);
  } catch (e) {
    if (e instanceof gc.GenomeCipherError) outcome = e.code;
    else {
      outcome = 'CRASH';
      findings.push({ kind: 'crash', error: `${e?.name}: ${e?.message}`, stack: e?.stack, input: org.text, key: org.key });
    }
  }
  const ms = performance.now() - t0;
  if (ms > BUDGET_MS) findings.push({ kind: 'slow', ms: Math.round(ms), input: org.text, key: org.key });
  const hit = await takeCoverage();
  let novel = 0;
  for (const h of hit) if (!territory.has(h)) {
    territory.add(h);
    novel++;
  }
  return { ...org, outcome, novel, fitness: novel + (outcome === 'decoded' ? 1 : 0) };
}

let population = [];
for (const s of seeds) population.push(await live(s));
const log = (m) => opt.quiet || console.log(m);
log(`seeded ${population.length} organisms, ${territory.size} code blocks reached`);

for (let g = 1; g <= GENERATIONS; g++) {
  const children = [];
  for (let i = 0; i < POP; i++) {
    // Tournament selection, then mutate (and sometimes recombine).
    const parent = [choose(population), choose(population)].sort((a, b) => b.fitness - a.fitness)[0];
    let text = parent.text;
    if (rnd() < 0.2) text = crossover(text, choose(population).text);
    const ops = Object.keys(MUTATIONS);
    for (let m = 0; m < 1 + pick(3); m++) text = MUTATIONS[choose(ops)](text);
    children.push(await live({ text: text.slice(0, 60_000), key: parent.key }));
  }
  // Survivors: anything that found new territory, plus the fittest of the rest.
  const pioneers = children.filter((c) => c.novel > 0);
  population = [...population, ...pioneers].sort((a, b) => b.fitness - a.fitness).slice(0, 64);
  for (const s of seeds) if (!population.some((p) => p.text === s.text)) population.push({ ...s, fitness: 0 });
  const outcomes = children.reduce((m, c) => ((m[c.outcome] = (m[c.outcome] || 0) + 1), m), {});
  log(`gen ${String(g).padStart(3)}  reached ${territory.size} blocks  +${pioneers.length} pioneers  ${JSON.stringify(outcomes)}`);
}

await session.post('Profiler.stopPreciseCoverage');
session.disconnect();

const summary = { executions, blocksReached: territory.size, findings: findings.length };
if (findings.length) {
  const dir = fileURLToPath(new URL('../fuzz-findings/', import.meta.url));
  mkdirSync(dir, { recursive: true });
  findings.forEach((f, i) => writeFileSync(`${dir}/finding-${Date.now()}-${i}.json`, JSON.stringify(f, null, 1)));
  console.log(`\n${findings.length} finding(s) saved to fuzz-findings/`);
  for (const f of findings.slice(0, 5)) console.log(` - ${f.kind}: ${f.error || f.ms + ' ms'}`);
}
console.log(JSON.stringify(summary));
process.exit(findings.some((f) => f.kind === 'crash') ? 1 : 0);
