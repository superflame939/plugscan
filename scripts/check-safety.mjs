// Safety lint, run in CI.
// 1. plugscan's own source must never execute code: no eval, Function, vm or child_process in src/.
// 2. Nothing may import or require the inert samples in test/fixtures/inert/.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

function walk(dir) {
  const out = [];
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (/\.(ts|js|mjs|cjs)$/.test(e)) out.push(p);
  }
  return out;
}

const EXEC = [
  [/\beval\s*\(/, 'eval('],
  [/\bnew\s+Function\s*\(/, 'new Function('],
  [/(^|[^\w.$'"`])Function\s*\(/, 'Function('],
];
// Module names are checked on the raw text, since they live inside strings.
const MODULES = [
  [/require\(\s*['"](node:)?(vm|child_process)['"]\s*\)/, 'require of vm/child_process'],
  [/^\s*import\b[^;]*from\s+['"](node:)?(vm|child_process)['"]/, 'import of vm/child_process'],
  [/import\(\s*['"](node:)?(vm|child_process)['"]\s*\)/, 'dynamic import of vm/child_process'],
];
const FIXTURE_IMPORT = /(from\s+['"][^'"]*fixtures\/inert|require\(\s*['"][^'"]*fixtures\/inert|import\(\s*['"][^'"]*fixtures\/inert)/;

// Blank out comments and the insides of string literals, keeping line breaks, so that rule
// descriptions and docs that mention eval don't trip the check.
function codeOnly(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(['"`])(?:\\.|(?!\1)[^\\\n])*\1/g, (m) => m[0] + ' '.repeat(m.length - 2) + m[0])
    .replace(/\/\/.*$/gm, '');
}

let bad = 0;
for (const f of walk('src')) {
  const lines = codeOnly(readFileSync(f, 'utf8')).split('\n');
  lines.forEach((code, i) => {
    for (const [re, what] of EXEC) {
      if (re.test(code)) { console.error(`${f}:${i + 1}: ${what} is not allowed in src/`); bad++; }
    }
  });
  readFileSync(f, 'utf8').split('\n').forEach((l, i) => {
    for (const [re, what] of MODULES) {
      if (re.test(l)) { console.error(`${f}:${i + 1}: ${what} is not allowed in src/`); bad++; }
    }
  });
}
for (const f of [...walk('src'), ...walk('test'), ...walk('scripts')]) {
  const lines = readFileSync(f, 'utf8').split('\n');
  lines.forEach((l, i) => {
    if (FIXTURE_IMPORT.test(l)) { console.error(`${f}:${i + 1}: test/fixtures/inert must be read as text, never imported`); bad++; }
  });
}
if (bad) { console.error(`${bad} safety problem(s)`); process.exit(1); }
console.log('safety check passed: no code execution in src/, no imports of inert samples');
