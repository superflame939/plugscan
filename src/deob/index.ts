import type * as t from '@babel/types';
import { type DeobContext, newContext } from './context.js';
import { d1Literals } from './passes/d1-literals.js';
import { d2Decoders } from './passes/d2-decoders.js';
import { d3Fold } from './passes/d3-fold.js';
import { d4StringArray } from './passes/d4-string-array.js';
import { d5Proxy } from './passes/d5-proxy.js';
import { d6DeadCode } from './passes/d6-deadcode.js';
import { d7Unwrap, finalUnresolved } from './passes/d7-unwrap.js';
import type { DeobStats } from '../types.js';

export const MAX_ROUNDS = 10;

const PASSES: Array<[string, (ast: t.File, ctx: DeobContext) => number]> = [
  ['D1', d1Literals],
  ['D2', d2Decoders],
  ['D3', d3Fold],
  ['D4', d4StringArray],
  ['D5', d5Proxy],
  ['D6', d6DeadCode],
  ['D7', d7Unwrap],
];

export interface DeobResult {
  ast: t.File;
  ctx: DeobContext;
  stats: DeobStats;
  changes: number;
}

/** Run passes D1–D7 in order, repeating until nothing changes, capped at 10 rounds. Mutates ast. */
export function deobfuscate(ast: t.File, source: string, opts: { maxLayers?: number; only?: string[] } = {}): DeobResult {
  const ctx = newContext(source, opts.maxLayers ?? 3);
  let rounds = 0;
  let changes = 0;
  for (; rounds < MAX_ROUNDS; ) {
    rounds++;
    let n = 0;
    for (const [id, pass] of PASSES) {
      if (opts.only && !opts.only.includes(id)) continue;
      const c = pass(ast, ctx);
      if (c > 0) ctx.passesUsed.add(id);
      n += c;
    }
    changes += n;
    if (n === 0) break;
  }
  finalUnresolved(ast, ctx);
  for (const tbl of ctx.stringTables) {
    if (!tbl.resolved) ctx.unresolved.push({ line: tbl.line, column: tbl.column, reason: `string table ${tbl.reason ?? 'not resolved'}` });
  }
  const stats: DeobStats = {
    passes: PASSES.map(([id]) => id).filter((id) => ctx.passesUsed.has(id)),
    rounds,
    stringTables: ctx.stringTables.length,
    stringTablesUnresolved: ctx.stringTables.filter((x) => !x.resolved).length,
    evalLayers: ctx.evalSites.reduce((m, s) => Math.max(m, s.layer), 0),
    unresolved: ctx.unresolved.length,
  };
  return { ast, ctx, stats, changes };
}
