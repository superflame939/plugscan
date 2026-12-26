import type { ErrorReport, Report } from '../types.js';

const pad = (s: string, n: number) => (s.length >= n ? `${s} ` : s + ' '.repeat(n - s.length));

export function toText(r: Report | ErrorReport, opts: { showCleaned?: boolean } = {}): string {
  if ('error' in r) return `${r.target.path}  ERROR\n  ${r.error}\n`;
  const out: string[] = [];
  const head = r.verdict === 'clean' ? 'clean: no known patterns found' : r.verdict.toUpperCase();
  out.push(`${r.target.path}  ${head}`);
  for (const f of r.findings) {
    const loc = `orig L${f.original.line}${f.cleaned ? `  cleaned L${f.cleaned.line}` : ''}`;
    const sev = f.severity === 'info' ? ' (info)' : '';
    out.push(`  ${f.ruleId} ${f.reason}${sev}`);
    out.push(`        ${pad(loc, 24)}${f.original.snippet}`);
    if (f.cleaned && (opts.showCleaned ?? true) && f.cleaned.snippet !== f.original.snippet) {
      out.push(`        ${pad('cleaned', 24)}${f.cleaned.snippet}`);
    }
    if (f.layer > 0) out.push(`        found in eval layer ${f.layer}`);
  }
  for (const c of r.combinations) out.push(`  combination: ${c.reason} (${c.findings.join(' + ')}) -> ${c.verdict}`);
  for (const i of r.issues.filter((x) => x.kind !== 'unresolved')) out.push(`  note: ${i.message}`);
  const d = r.deobfuscation;
  if (d) {
    out.push(`  deobfuscation: ${d.stringTables} string table${d.stringTables === 1 ? '' : 's'}, ${d.evalLayers} eval layer${d.evalLayers === 1 ? '' : 's'}, ${d.unresolved} unresolved`);
  }
  return out.join('\n') + '\n';
}
