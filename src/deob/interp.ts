// The restricted interpreter used by D4 to undo obfuscator.io string tables without running code.
// It understands array literals, push/shift rotation, parseInt, arithmetic and string indexing,
// and nothing else: no globals, require, timers, network or file system. It has a step cap.
import type * as t from '@babel/types';
import { evalConst, type ConstVal, type Eval } from './const.js';

export const STEP_CAP = 100_000;

export type Encoding = 'plain' | 'base64';

export interface Table {
  strings: string[];
  offset: number;
  encoding: Encoding;
}

const OBF_B64 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';

/** obfuscator.io's base64 uses a lowercase-first alphabet; swapping case gives standard base64. */
export function obfBase64(s: string): string | null {
  if (![...s].every((c) => OBF_B64.includes(c))) return null;
  const std = [...s].map((c) => (c >= 'a' && c <= 'z' ? c.toUpperCase() : c >= 'A' && c <= 'Z' ? c.toLowerCase() : c)).join('');
  return Buffer.from(std, 'base64').toString('utf8');
}

export function lookup(table: Table, index: ConstVal): string | undefined {
  const i = Number(index) - table.offset;
  if (!Number.isInteger(i) || i < 0 || i >= table.strings.length) return undefined;
  const raw = table.strings[i];
  if (table.encoding === 'plain') return raw;
  return obfBase64(raw) ?? undefined;
}

export interface Wrapper {
  params: string[];
  call: t.CallExpression;
  node: t.Node;
}

export interface Resolver {
  table: Table;
  decoders: Set<string>;
  wrappers: Map<string, Wrapper>;
  budget: { steps: number };
}

/** Evaluate a decoder or wrapper call with constant arguments. */
export function resolveCall(r: Resolver, name: string, args: ConstVal[], depth = 0): Eval {
  if (depth > 20 || --r.budget.steps < 0) return { ok: false };
  if (r.decoders.has(name)) {
    const s = lookup(r.table, args[0]);
    return s === undefined ? { ok: false } : { ok: true, value: s };
  }
  const w = r.wrappers.get(name);
  if (!w || w.call.callee.type !== 'Identifier') return { ok: false };
  const env = new Map<string, ConstVal>();
  w.params.forEach((p, i) => env.set(p, args[i]));
  const inner: ConstVal[] = [];
  for (const a of w.call.arguments) {
    const e = evalConst(a as t.Expression, {
      budget: r.budget,
      resolveIdent: (n) => (env.has(n) ? { ok: true, value: env.get(n) } : { ok: false }),
    });
    if (!e.ok) return { ok: false };
    inner.push(e.value);
  }
  return resolveCall(r, w.call.callee.name, inner, depth + 1);
}

/** Evaluate an expression that may call decoders, e.g. the rotation loop's checksum. */
export function evalWith(r: Resolver, node: t.Node): Eval {
  return evalConst(node, {
    budget: r.budget,
    resolveCall: (call, args) =>
      call.callee.type === 'Identifier' ? resolveCall(r, call.callee.name, args) : { ok: false },
  });
}

/**
 * Run the rotation loop: rotate the table (push(shift())) until the checksum equals the target,
 * the way obfuscator.io's self-check loop does. Returns false if it never matches within the cap.
 */
export function rotateUntil(r: Resolver, checksum: t.Expression, target: number): boolean {
  const n = r.table.strings.length;
  for (let i = 0; i <= n; i++) {
    const e = evalWith(r, checksum);
    if (r.budget.steps < 0) return false;
    if (e.ok && e.value === target) return true;
    r.table.strings.push(r.table.strings.shift()!);
  }
  return false;
}
