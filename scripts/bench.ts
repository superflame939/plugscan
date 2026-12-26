// Scan every cached corpus file and print false-positive counts. Files are read, never run.
//   npm run bench              prints counts and flagged files, writes corpus-results.json
//   npm run bench -- main      only the entries of one set (npm, main, held-out, store)
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { scanText } from '../src/analyze.js';
import { decode } from '../src/scan.js';
import { type Manifest, sha256 } from './corpus-lib.js';

const m = JSON.parse(readFileSync('test/corpus/manifest.json', 'utf8')) as Manifest;
const only = process.argv[2];
const entries = m.entries.filter((e) => !only || e.set === only);
const rows: Array<{ name: string; group: string; set: string; verdict: string; rules: string[]; ms: number }> = [];
let missing = 0;
for (const e of entries) {
  const p = join('corpus-cache', e.file);
  if (!existsSync(p)) { missing++; continue; }
  const buf = readFileSync(p);
  if (e.sha256 && sha256(buf) !== e.sha256) { console.warn(`sha256 mismatch, skipped: ${e.name}`); missing++; continue; }
  const type = e.file.endsWith('.css') ? 'css-theme' : 'bd-plugin';
  const t0 = Date.now();
  const { report } = scanText(decode(buf).text, { path: e.file, type }, decode(buf).issues);
  rows.push({
    name: e.name, group: e.group, set: e.set, verdict: report.verdict, ms: Date.now() - t0,
    rules: [...new Set(report.findings.filter((f) => f.severity !== 'info').map((f) => f.ruleId))].sort(),
  });
}
const corpusHash = sha256(entries.map((e) => e.sha256).join('\n'));
const out: string[] = [`Corpus hash ${corpusHash.slice(0, 16)}, ${rows.length} files scanned, ${missing} missing.`, ''];
for (const key of new Set(rows.map((x) => `${x.set}/${x.group}`))) {
  const r = rows.filter((x) => `${x.set}/${x.group}` === key);
  const c = (v: string) => r.filter((x) => x.verdict === v).length;
  out.push(`${key}: ${r.length} files, ${c('clean')} clean, ${c('suspicious')} suspicious, ${c('dangerous')} dangerous`);
}
out.push('', '| Flagged file | Set | Group | Verdict | Rules above info |', '| --- | --- | --- | --- | --- |');
for (const r of rows.filter((x) => x.verdict !== 'clean')) out.push(`| ${r.name} | ${r.set} | ${r.group} | ${r.verdict} | ${r.rules.join(', ') || '-'} |`);
const slow = rows.reduce((a, b) => (b.ms > a.ms ? b : a), rows[0]);
if (slow) out.push('', `Slowest file: ${slow.name}, ${slow.ms} ms.`);
console.log(out.join('\n'));
writeFileSync('corpus-results.json', JSON.stringify({ date: new Date().toISOString().slice(0, 10), corpusHash, rows }, null, 2));
