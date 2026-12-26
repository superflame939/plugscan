import { readFileSync, writeFileSync } from 'node:fs';
import { RULES } from './rules/index.js';
import { ScanError, decode, detectType, errorReport, expandPaths, isError, scanFile, MAX_BYTES } from './scan.js';
import { parseJs } from './parse/js.js';
import { deobfuscate } from './deob/index.js';
import { generate } from './babel.js';
import { toJson } from './report/json.js';
import { toText } from './report/text.js';
import { VERSION } from './version.js';
import type { ErrorReport, Report, Verdict } from './types.js';

const HELP = `plugscan ${VERSION} - static scanner for BetterDiscord plugins and themes. It never runs the code it reads.

Usage:
  plugscan scan <path...> [--format text|json] [--out report.json]
                          [--rules PS001,PS004] [--max-layers 3] [--show-cleaned]
  plugscan deob <file> [--side-by-side] [--out cleaned.js]
  plugscan rules

Exit codes: 0 clean, 1 suspicious, 2 dangerous, 3 error.
"clean" only means nothing known was found. It is not a guarantee that a file is safe.
`;

interface Args { cmd: string; positional: string[]; flags: Map<string, string | true> }

function parseArgs(argv: string[]): Args {
  const [cmd = 'help', ...rest] = argv;
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const VALUED = new Set(['--format', '--out', '--rules', '--max-layers']);
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a.startsWith('--')) {
      const [k, v] = a.split('=', 2);
      if (v !== undefined) flags.set(k, v);
      else if (VALUED.has(k)) flags.set(k, rest[++i] ?? '');
      else flags.set(k, true);
    } else positional.push(a);
  }
  return { cmd, positional, flags };
}

const EXIT: Record<Verdict, number> = { clean: 0, suspicious: 1, dangerous: 2 };

function cmdScan(args: Args): number {
  if (!args.positional.length) { process.stderr.write(HELP); return 3; }
  const format = (args.flags.get('--format') as string | undefined) ?? 'text';
  if (!['text', 'json'].includes(format)) { process.stderr.write(`unknown format: ${format}\n`); return 3; }
  const maxLayers = Number(args.flags.get('--max-layers') ?? 3);
  const rulesFlag = args.flags.get('--rules');
  const rules = typeof rulesFlag === 'string' ? rulesFlag.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean) : undefined;
  if (rules) {
    const unknown = rules.filter((r) => !RULES.some((x) => x.id === r));
    if (unknown.length) { process.stderr.write(`unknown rule: ${unknown.join(', ')}\n`); return 3; }
  }
  let files: string[];
  try { files = expandPaths(args.positional); } catch (e) { process.stderr.write(`${(e as Error).message}\n`); return 3; }
  if (!files.length) { process.stderr.write('no *.plugin.js or *.css files found\n'); return 3; }

  const reports: Array<Report | ErrorReport> = [];
  for (const f of files) {
    const r = scanFile(f, { maxLayers: Number.isFinite(maxLayers) ? maxLayers : 3, rules });
    reports.push(isError(r) ? r : r.report);
  }
  let exit = 0;
  for (const r of reports) exit = Math.max(exit, 'error' in r ? 3 : EXIT[r.verdict]);

  const out = format === 'json'
    ? JSON.stringify(reports.length === 1 ? toJson(reports[0]) : reports.map(toJson), null, 2) + '\n'
    : reports.map((r) => toText(r, { showCleaned: args.flags.has('--show-cleaned') || true })).join('\n');
  const outFile = args.flags.get('--out');
  if (typeof outFile === 'string' && outFile) {
    writeFileSync(outFile, format === 'json' ? out : out);
    if (format === 'text') process.stdout.write(out);
  } else process.stdout.write(out);
  return exit;
}

function cmdDeob(args: Args): number {
  const file = args.positional[0];
  if (!file) { process.stderr.write(HELP); return 3; }
  try {
    detectType(file);
    const buf = readFileSync(file);
    if (buf.length > MAX_BYTES) throw new ScanError('file is larger than 5 MB; refusing');
    const { text } = decode(buf);
    const parsed = parseJs(text);
    if (!parsed.ast) throw new ScanError(`does not parse: ${parsed.errors[0]}`);
    const r = deobfuscate(parsed.ast, text, { maxLayers: Number(args.flags.get('--max-layers') ?? 3) });
    const cleaned = generate(parsed.ast, { comments: true }).code;
    let out = cleaned + '\n';
    if (args.flags.has('--side-by-side')) {
      const a = text.split(/\r?\n/), b = cleaned.split(/\r?\n/);
      const w = 60;
      const rows = Math.max(a.length, b.length);
      const lines = [`${'original'.padEnd(w)} | cleaned`, `${'-'.repeat(w)}-+-${'-'.repeat(w)}`];
      for (let i = 0; i < rows; i++) {
        const l = (a[i] ?? '').replace(/\t/g, '  ');
        lines.push(`${(l.length > w ? l.slice(0, w - 1) + '…' : l).padEnd(w)} | ${b[i] ?? ''}`);
      }
      out = lines.join('\n') + '\n';
    }
    const s = r.stats;
    process.stderr.write(`passes: ${s.passes.join(',') || 'none'}; rounds ${s.rounds}; string tables ${s.stringTables}; eval layers ${s.evalLayers}; unresolved ${s.unresolved}\n`);
    const outFile = args.flags.get('--out');
    if (typeof outFile === 'string' && outFile) writeFileSync(outFile, out);
    else process.stdout.write(out);
    return 0;
  } catch (e) {
    process.stderr.write(toText(errorReport(file, (e as Error).message)));
    return 3;
  }
}

function cmdRules(): number {
  for (const r of RULES) process.stdout.write(`${r.id}  ${r.name}  [${r.capability}, alone: ${r.alone}]\n      ${r.description}\n`);
  return 0;
}

export function main(argv: string[]): number {
  const args = parseArgs(argv);
  switch (args.cmd) {
    case 'scan': return cmdScan(args);
    case 'deob': return cmdDeob(args);
    case 'rules': return cmdRules();
    case '--version': case '-v': process.stdout.write(`${VERSION}\n`); return 0;
    default: process.stdout.write(HELP); return args.cmd === 'help' || args.cmd === '--help' || args.cmd === '-h' ? 0 : 3;
  }
}


