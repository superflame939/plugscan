import { createHash } from 'node:crypto';
import type * as t from '@babel/types';
import { traverse, generate, type NodePath } from './babel.js';
import { parseJs } from './parse/js.js';
import { parseCss } from './parse/css.js';
import { parseMeta } from './parse/meta.js';
import { deobfuscate } from './deob/index.js';
import type { DeobContext } from './deob/context.js';
import { RULES, type Rule } from './rules/index.js';
import type { Emit, Facts } from './rules/types.js';
import { netCall, netHost, sendsToDiscord } from './rules/net.js';
import { WEBHOOK } from './rules/ps002-webhook.js';
import { reaches, sentWith } from './flow.js';
import { describe, groupOf, layerOf } from './rules/util.js';
import { score } from './score.js';
import { VERSION } from './version.js';
import type { DeobStats, FileIssue, Finding, Report, TargetType } from './types.js';

export interface ScanOptions {
  path?: string;
  type: TargetType;
  maxLayers?: number;
  rules?: string[];
}

const SNIP = 200;

function snippet(lines: string[], line: number, column: number): string {
  const text = lines[line - 1] ?? '';
  if (text.length <= SNIP) return text.trim();
  const start = Math.max(0, column - 40);
  return text.slice(start, start + SNIP).trim();
}

/** Maps a position in the cleaned code back to the original, using the generator's source map. */
class LineMap {
  private byLine = new Map<number, Array<{ col: number; line: number; ocol: number }>>();
  constructor(raw: ReadonlyArray<{ generated: { line: number; column: number }; original?: { line: number; column: number } }>) {
    for (const m of raw) {
      if (!m.original) continue;
      const arr = this.byLine.get(m.generated.line) ?? [];
      arr.push({ col: m.generated.column, line: m.original.line, ocol: m.original.column });
      this.byLine.set(m.generated.line, arr);
    }
    for (const arr of this.byLine.values()) arr.sort((a, b) => a.col - b.col);
  }
  lookup(line: number, col: number): { line: number; column: number } {
    for (let l = line; l >= 1; l--) {
      const arr = this.byLine.get(l);
      if (!arr || !arr.length) continue;
      if (l === line) {
        let best = arr[0];
        for (const m of arr) if (m.col <= col) best = m;
        return { line: best.line, column: best.ocol };
      }
      const last = arr[arr.length - 1];
      return { line: last.line, column: last.ocol };
    }
    return { line: 1, column: 0 };
  }
}

const FS_WRITE = /^mod:(fs|original-fs|fs\/promises|fs-extra|graceful-fs)(\.promises)?\.(writeFile|writeFileSync|appendFile|appendFileSync|rename|renameSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|copyFile|copyFileSync|createWriteStream|cp|cpSync|outputFile|outputFileSync|remove|removeSync|symlink|symlinkSync)$/;

function collectFacts(ast: t.File): Facts {
  const facts: Facts = { net: [], netGroups: new Set(), remote: new Set(), fsWrites: [] };
  traverse(ast, {
    NewExpression(p) {
      const c = p.node.callee;
      if (c.type === 'Identifier' && (c.name === 'XMLHttpRequest' || c.name === 'WebSocket') && !p.scope.hasBinding(c.name, true)) facts.remote.add(p.node);
    },
    'CallExpression|OptionalCallExpression'(p) {
      const path = p as NodePath<t.CallExpression>;
      const c = netCall(path);
      if (c) { facts.net.push(c); facts.netGroups.add(groupOf(path)); facts.remote.add(path.node); }
      const api = describe(path.get('callee') as NodePath);
      const m = FS_WRITE.exec(api);
      if (m) {
        (path.node as { __method?: string }).__method = m[3];
        facts.fsWrites.push(path);
      }
    },
  });
  return facts;
}

/** Pairs of findings (token read, send) where the token was followed into the request. */
function tokenFlows(findings: Finding[], nodes: Map<string, t.Node>, facts: Facts, emitSend: ((p: NodePath, e: Emit) => void) | null): Array<[string, string]> {
  const reads = new Map<t.Node, string>();
  const lookups = new Map<t.Node, string>();
  for (const f of findings) {
    const node = nodes.get(f.id);
    if (f.ruleId === 'PS001' && node) (f.tags?.includes('lookup') ? lookups : reads).set(node, f.id);
  }
  // The module a lookup finds holds more than the token, so it only counts when nothing reads the token itself.
  const sources = reads.size ? reads : lookups;
  if (!sources.size) return [];
  const known = new Set(sources.keys());
  const flows: Array<[string, string]> = [];
  for (const c of facts.net) {
    const webhook = c.url !== null && WEBHOOK.test(c.url);
    if (!webhook && sendsToDiscord(c)) continue;
    let hit: t.Node | null = null;
    for (const p of sentWith(c)) if ((hit = reaches(p, known, facts.remote))) break;
    if (!hit) continue;
    const isSend = (f: Finding) => (webhook ? f.ruleId === 'PS002' : f.ruleId === 'PS003' && nodes.get(f.id) === c.path.node);
    if (!webhook && !findings.some(isSend) && netHost(c)) emitSend?.(c.path, { severity: 'info', reason: `Sends data with ${c.api} to ${netHost(c)}` });
    const send = findings.find(isSend);
    if (send) flows.push([sources.get(hit)!, send.id]);
  }
  return flows;
}

function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

function selectRules(kind: 'js' | 'css', only?: string[]): Rule[] {
  return RULES.filter((r) => r.appliesTo === kind && (!only || only.includes(r.id)));
}

function baseReport(text: string, opts: ScanOptions): Report {
  return {
    schemaVersion: '1',
    tool: { name: 'plugscan', version: VERSION },
    target: { path: opts.path ?? '<input>', type: opts.type, sha256: sha256(text), meta: parseMeta(text) },
    verdict: 'clean',
    analysisComplete: true,
    findings: [],
    combinations: [],
    deobfuscation: null,
    issues: [],
  };
}

export interface ScanResult {
  report: Report;
  cleanedCode: string | null;
}

/** Scan text that is already decoded. Nothing in the input is ever executed. */
export function scanText(text: string, opts: ScanOptions, extraIssues: FileIssue[] = []): ScanResult {
  const report = baseReport(text, opts);
  report.issues.push(...extraIssues);
  if (opts.type === 'css-theme') {
    scanCss(text, report, opts);
    return { report, cleanedCode: null };
  }
  const cleaned = scanJs(text, report, opts);
  return { report, cleanedCode: cleaned };
}

function scanCss(text: string, report: Report, opts: ScanOptions): void {
  const { refs, error } = parseCss(text);
  if (error) {
    report.issues.push({ kind: 'parse-error', message: error });
    report.analysisComplete = false;
  }
  const lines = text.split(/\r?\n/);
  let n = 0;
  for (const rule of selectRules('css', opts.rules)) {
    rule.runCss?.({
      kind: 'css',
      refs,
      emitAt(at, e) {
        report.findings.push({
          id: `f${++n}`, ruleId: rule.id, severity: e.severity, capability: rule.capability, reason: e.reason,
          layer: 0, original: { line: at.line, column: at.column, snippet: snippet(lines, at.line, at.column) }, cleaned: null,
        });
      },
    });
  }
  const s = score({ findings: report.findings, issues: report.issues, downloads: [] });
  report.verdict = s.verdict;
  report.combinations = s.combinations;
}

function scanJs(text: string, report: Report, opts: ScanOptions): string | null {
  if (!report.target.meta) report.issues.push({ kind: 'missing-header', message: 'No BetterDiscord @name header found' });
  // Missing header is informational only; it does not raise the verdict.
  const floorIssues = (): FileIssue[] => report.issues.filter((i) => i.kind !== 'missing-header');

  let parsed: ReturnType<typeof parseJs>;
  try {
    parsed = parseJs(text);
  } catch (e) {
    parsed = { ast: null, errors: [(e as Error).message] };
  }
  if (!parsed.ast) {
    report.issues.push({ kind: 'parse-error', message: parsed.errors[0] ?? 'parse failed' });
    report.analysisComplete = false;
    report.verdict = 'suspicious';
    return null;
  }
  if (parsed.errors.length) report.issues.push({ kind: 'parse-error', message: `recovered from ${parsed.errors.length} syntax error(s): ${parsed.errors[0]}` });

  const ast = parsed.ast;
  const deob = deobfuscate(ast, text, { maxLayers: opts.maxLayers ?? 3 });
  const stats: DeobStats = deob.stats;
  report.deobfuscation = stats;
  for (const u of deob.ctx.unresolved) report.issues.push({ kind: 'unresolved', message: `line ${u.line}: ${u.reason}` });

  const gen = generate(ast, { sourceMaps: true, sourceFileName: 'input.js', comments: true }, text);
  const cleanedCode = gen.code;
  const map = new LineMap((gen as unknown as { rawMappings: ConstructorParameters<typeof LineMap>[0] }).rawMappings ?? []);
  const reparsed = parseJs(cleanedCode);
  const useAst = reparsed.ast && reparsed.errors.length === 0 ? reparsed.ast : ast;
  const mapped = useAst !== ast;
  const origLines = text.split(/\r?\n/);
  const cleanLines = cleanedCode.split(/\r?\n/);

  const facts = collectFacts(useAst);
  let n = 0;
  const groupIds = new Map<t.Node | 'program', string>();
  const gid = (g: t.Node | 'program') => {
    if (!groupIds.has(g)) groupIds.set(g, `g${groupIds.size}`);
    return groupIds.get(g)!;
  };
  const nodes = new Map<string, t.Node>(); // finding id -> where it is in the cleaned code
  const emitFor = (rule: Rule) => (path: NodePath | null, e: Emit, at?: { line: number; column: number }): void => {
    let original: Finding['original'];
    let cleaned: Finding['cleaned'] = null;
    let layer = 0;
    let group = 'program';
    if (path && path.node.loc) {
      const cl = path.node.loc.start;
      const o = mapped ? map.lookup(cl.line, cl.column) : { line: cl.line, column: cl.column };
      original = { line: o.line, column: o.column, snippet: snippet(origLines, o.line, o.column) };
      if (mapped && deob.ctx.touchedLines.has(o.line)) cleaned = { line: cl.line, snippet: snippet(cleanLines, cl.line, cl.column) };
      layer = layerOf(path);
      group = gid(groupOf(path));
    } else {
      const o = at ?? { line: 1, column: 0 };
      original = { line: o.line, column: o.column, snippet: snippet(origLines, o.line, o.column) };
    }
    // One finding per rule per original spot and reason.
    if (report.findings.some((f) => f.ruleId === rule.id && f.original.line === original.line &&
        f.original.column === original.column && f.reason === e.reason)) return;
    const id = `f${++n}`;
    if (path) nodes.set(id, path.node);
    report.findings.push({
      id, ruleId: rule.id, severity: e.severity, capability: rule.capability, reason: e.reason,
      layer, original, cleaned, group, tags: e.tags,
    });
  };
  const rules = selectRules('js', opts.rules);
  for (const rule of rules) {
    rule.runJs?.({ kind: 'js', ast: useAst, originalSource: text, deob: deob.ctx as DeobContext, facts, emit: emitFor(rule) });
  }
  const ps003 = rules.find((r) => r.id === 'PS003');
  const flows = tokenFlows(report.findings, nodes, facts, ps003 ? emitFor(ps003) : null);
  const downloads = facts.net.map((c) => ({ line: mapped && c.path.node.loc ? map.lookup(c.path.node.loc.start.line, c.path.node.loc.start.column).line : c.path.node.loc?.start.line ?? 0, group: gid(groupOf(c.path)) }));
  const s = score({ findings: report.findings, issues: floorIssues(), downloads, flows });
  report.verdict = s.verdict;
  report.combinations = s.combinations;
  if (report.issues.some((i) => i.kind === 'parse-error')) report.analysisComplete = false;
  if (stats.unresolved > 0) report.analysisComplete = false;
  return cleanedCode;
}
