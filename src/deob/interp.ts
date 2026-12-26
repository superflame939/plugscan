// The restricted interpreter used by D4 to undo obfuscator.io string tables without running code.
// It understands array literals, push/shift rotation, parseInt, arithmetic, string indexing
// and the table's own base64 and RC4 encodings,
// and nothing else: no globals, require, timers, network or file system. It has a step cap.
import type * as t from '@babel/types';
import { evalConst, type ConstVal, type Eval } from './const.js';
import { obfBase64, obfRc4 } from './rc4.js';

export const STEP_CAP = 100_000;
/** Characters one table may decode in total, so that huge strings with many calls can't stall a scan. */
export const DECODE_CAP = 20_000_000;

export type Encoding = 'plain' | 'base64' | 'rc4';

/** How one decoder function reads the table. A table can have one decoder per encoding. */
export interface Decoder {
  offset: number;
  encoding: Encoding;
}

/** The string a decoder returns for these arguments: (index), or (index, key) for RC4. */
export function lookup(r: Resolver, d: Decoder, index: ConstVal, key: ConstVal): string | undefined {
  const i = Number(index) - d.offset;
  if (!Number.isInteger(i) || i < 0 || i >= r.strings.length) return undefined;
  const raw = r.strings[i];
  if (d.encoding === 'plain') return raw;
  r.budget.chars -= raw.length + (d.encoding === 'rc4' ? 256 : 0);
  if (r.budget.chars < 0) return undefined;
  if (d.encoding === 'base64') return obfBase64(raw) ?? undefined;
  return typeof key === 'string' ? obfRc4(raw, key) ?? undefined : undefined;
}

export interface Wrapper {
  params: string[];
  call: t.CallExpression;
  node: t.Node;
}

export interface Resolver {
  strings: string[];
  decoders: Map<string, Decoder>;
  wrappers: Map<string, Wrapper>;
  budget: { steps: number; chars: number };
}

/** Evaluate a decoder or wrapper call with constant arguments. */
export function resolveCall(r: Resolver, name: string, args: ConstVal[], depth = 0): Eval {
  if (depth > 20 || --r.budget.steps < 0) return { ok: false };
  const d = r.decoders.get(name);
  if (d) {
    const s = lookup(r, d, args[0], args[1]);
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
  const n = r.strings.length;
  for (let i = 0; i <= n; i++) {
    const e = evalWith(r, checksum);
    if (r.budget.steps < 0) return false;
    if (e.ok && e.value === target) return true;
    r.strings.push(r.strings.shift()!);
  }
  return false;
}
