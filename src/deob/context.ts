import * as t from '@babel/types';

export interface UnresolvedSpot {
  line: number;
  column: number;
  reason: string;
}

export interface StringTableInfo {
  name: string;
  line: number;
  column: number;
  resolved: boolean;
  reason?: string;
}

export interface DeobContext {
  source: string;
  maxLayers: number;
  touchedLines: Set<number>;
  unresolved: UnresolvedSpot[];
  stringTables: StringTableInfo[];
  evalSites: Array<{ line: number; column: number; layer: number; trivial: boolean; bareRequire?: string }>;
  passesUsed: Set<string>;
  /** Nodes already reported as unresolved, so repeated rounds don't count them twice. */
  seen: WeakSet<t.Node>;
  seenTables: Set<string>;
}

export function newContext(source: string, maxLayers = 3): DeobContext {
  return {
    source,
    maxLayers,
    touchedLines: new Set(),
    unresolved: [],
    stringTables: [],
    evalSites: [],
    passesUsed: new Set(),
    seen: new WeakSet(),
    seenTables: new Set(),
  };
}

export const LAYER_MARK = 'plugscan:layer';

/** Copy the original location onto a replacement so findings still point at the real line. */
export function keepLoc<T extends t.Node>(from: t.Node, to: T, ctx: DeobContext): T {
  if (from.loc) {
    to.loc = from.loc;
    to.start = from.start;
    to.end = from.end;
    const a = from.loc.start.line;
    const b = Math.min(from.loc.end.line, a + 50);
    for (let l = a; l <= b; l++) ctx.touchedLines.add(l);
  }
  return to;
}

/** Give every node in a subtree the same location (used for code unwrapped from eval). */
export function stampLoc(root: t.Node, from: t.Node): void {
  t.traverseFast(root, (n) => {
    n.loc = from.loc ?? null;
    n.start = from.start ?? null;
    n.end = from.end ?? null;
  });
}

export function unresolved(ctx: DeobContext, node: t.Node, reason: string): void {
  if (ctx.seen.has(node)) return;
  ctx.seen.add(node);
  ctx.unresolved.push({ line: node.loc?.start.line ?? 0, column: node.loc?.start.column ?? 0, reason });
}
