import { parseJs } from '../src/parse/js.js';
import { deobfuscate } from '../src/deob/index.js';
import { generate } from '../src/babel.js';
import { scanText } from '../src/analyze.js';
import type { Report } from '../src/types.js';

export function clean(src: string, only?: string[]): string {
  const { ast } = parseJs(src);
  if (!ast) throw new Error('parse failed');
  deobfuscate(ast, src, { only });
  return generate(ast, { comments: true }).code;
}

export function scanJs(src: string, rules?: string[]): Report {
  return scanText(src, { path: 'test.plugin.js', type: 'bd-plugin', rules }).report;
}

export function ruleIds(r: Report, includeInfo = false): string[] {
  return [...new Set(r.findings.filter((f) => includeInfo || f.severity !== 'info').map((f) => f.ruleId))].sort();
}
