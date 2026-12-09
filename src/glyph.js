// Visual key fingerprints. A public key's hash drives a self-avoiding walk on
// a square grid (a "folded chain"), with each bead coloured by two more
// bits of the hash. Different keys give visibly different shapes, so two
// people can compare keys at a glance instead of reading 24 letters.
//
// It is a recognition aid, like SSH's randomart, not a replacement for the
// text fingerprint when the stakes are high.

import { sha256, concat, utf8 } from './crypto.js';
import { parsePublicKey } from './keys.js';

const STEPS = 40;
const DIRS = [
  [1, 0],
  [0, 1],
  [-1, 0],
  [0, -1],
];
export const GLYPH_COLORS = ['#1f9d55', '#2563eb', '#d97706', '#c026d3'];
const SYMBOLS = ['o', 'x', '+', '*'];

async function bitsFor(publicKey) {
  const k = await parsePublicKey(publicKey);
  const h1 = await sha256(concat(utf8('genome-cipher/v2/glyph/0'), k.xPublic, k.edPublic));
  const h2 = await sha256(concat(utf8('genome-cipher/v2/glyph/1'), k.xPublic, k.edPublic));
  const bytes = concat(h1, h2); // 512 bits: 2 per turn, 2 per colour
  let pos = 0;
  return () => {
    const v = (bytes[pos >> 3] >> (6 - (pos & 7))) & 3;
    pos += 2;
    return v;
  };
}

/** The folded chain as a list of beads {x, y, color} (0–3). Deterministic per key. */
export async function glyphPath(publicKey) {
  const take = await bitsFor(publicKey);
  const beads = [{ x: 0, y: 0, color: take() }];
  const seen = new Set(['0,0']);
  let dir = 0;
  for (let i = 1; i < STEPS; i++) {
    // 0: carry on; 1: turn left; 2: turn right; 3: alternate left/right.
    const t = take();
    const turn = t === 0 ? 0 : t === 1 ? 1 : t === 2 ? 3 : i % 2 ? 1 : 3;
    const colour = take();
    // The chosen turn first, then every other direction (backwards is always occupied).
    const tries = [turn, ...[0, 1, 3, 2].filter((x) => x !== turn)].map((x) => (dir + x) % 4);
    const last = beads[beads.length - 1];
    const free = tries.map((d) => ({ d, x: last.x + DIRS[d][0], y: last.y + DIRS[d][1] })).filter((c) => !seen.has(`${c.x},${c.y}`));
    // Avoid walking into a pocket: prefer, in hash order, a cell from which
    // enough open space is reachable for the rest of the chain.
    const need = STEPS - i;
    const reach = (c) => {
      const blocked = new Set(seen);
      blocked.add(`${c.x},${c.y}`);
      const queue = [c];
      let n = 0;
      while (queue.length && n < need) {
        const q = queue.shift();
        for (const [dx, dy] of DIRS) {
          const key = `${q.x + dx},${q.y + dy}`;
          if (!blocked.has(key)) {
            blocked.add(key);
            queue.push({ x: q.x + dx, y: q.y + dy });
            n++;
          }
        }
      }
      return n;
    };
    const scored = free.map((c) => ({ c, r: reach(c) }));
    const next = (scored.find((s) => s.r >= need - 1) || scored.sort((a, b) => b.r - a.r)[0])?.c;
    if (!next) break;
    dir = next.d;
    seen.add(`${next.x},${next.y}`);
    beads.push({ x: next.x, y: next.y, color: colour });
  }
  return beads;
}

/** An SVG drawing of a public key's fingerprint glyph. */
export async function fingerprintGlyph(publicKey, { size = 160, background = 'transparent', stroke = '#64748b' } = {}) {
  const beads = await glyphPath(publicKey);
  const xs = beads.map((b) => b.x);
  const ys = beads.map((b) => b.y);
  const minX = Math.min(...xs);
  const minY = Math.min(...ys);
  const span = Math.max(Math.max(...xs) - minX, Math.max(...ys) - minY, 4);
  const pad = 1;
  const unit = size / (span + 2 * pad);
  const px = (b) => [(b.x - minX + pad + (span - (Math.max(...xs) - minX)) / 2) * unit, (b.y - minY + pad + (span - (Math.max(...ys) - minY)) / 2) * unit];
  const pts = beads.map(px);
  const r = unit * 0.32;
  const line = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = beads
    .map((b, i) => {
      const [x, y] = pts[i];
      const extra = i === 0 ? ` stroke="${stroke}" stroke-width="${(r / 2).toFixed(1)}"` : '';
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(i === 0 ? r * 1.35 : r).toFixed(1)}" fill="${GLYPH_COLORS[b.color]}"${extra}/>`;
    })
    .join('');
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="Key fingerprint glyph">` +
    `<rect width="${size}" height="${size}" rx="${(size / 10).toFixed(0)}" fill="${background}"/>` +
    `<polyline points="${line}" fill="none" stroke="${stroke}" stroke-width="${(r / 2.2).toFixed(1)}" stroke-linejoin="round" stroke-linecap="round"/>` +
    dots +
    `</svg>`
  );
}

/** A plain-text version for terminals: S marks the start, E the end. */
export async function fingerprintArt(publicKey) {
  const beads = await glyphPath(publicKey);
  const xs = beads.map((b) => b.x);
  const ys = beads.map((b) => b.y);
  const minX = Math.min(...xs);
  const minY = Math.min(...ys);
  const w = Math.max(...xs) - minX + 1;
  const h = Math.max(...ys) - minY + 1;
  const grid = Array.from({ length: h }, () => Array(w).fill(' '));
  beads.forEach((b, i) => {
    grid[b.y - minY][b.x - minX] = i === 0 ? 'S' : i === beads.length - 1 ? 'E' : SYMBOLS[b.color];
  });
  const border = '+' + '-'.repeat(w * 2 + 1) + '+';
  return [border, ...grid.map((row) => '| ' + row.join(' ') + ' |'), border].join('\n');
}
