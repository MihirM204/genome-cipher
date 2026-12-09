// Bundle the library into a single, self-contained docs/index.html
// (ready for GitHub Pages: Settings → Pages → Deploy from branch → /docs).
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const result = await build({
  entryPoints: [join(root, 'src/index.js')],
  bundle: true,
  format: 'iife',
  globalName: 'GenomeCipher',
  minify: true,
  write: false,
  target: ['es2020'],
});
const lib = result.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');

const template = readFileSync(join(root, 'demo/template.html'), 'utf8');
if (!template.includes('<!--BUNDLE-->')) throw new Error('template is missing <!--BUNDLE-->');
const html = template.replace('<!--BUNDLE-->', () => `<script id="gc-lib">${lib}</script>`);

mkdirSync(join(root, 'docs'), { recursive: true });
writeFileSync(join(root, 'docs/index.html'), html);
console.log(`docs/index.html written (${(html.length / 1024).toFixed(1)} KB)`);
