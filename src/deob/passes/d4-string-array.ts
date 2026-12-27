// D4: find obfuscator.io-style string tables, their rotation loop and decoder, then replace each
// decoder call with its string. The rotation loop and decoder are read with the restricted
// interpreter in ../interp.ts. Anything outside its subset leaves the table unresolved.
import * as t from '@babel/types';
import { traverse, generate, type NodePath } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';
import { evalConst } from '../const.js';
import { type Decoder, type Resolver, type Wrapper, DECODE_CAP, STEP_CAP, resolveCall, rotateUntil } from '../interp.js';

interface Candidate {
  name: string; // function returning the array, or the array variable itself
  strings: string[];
  node: t.Node;
  path: NodePath;
}

function stringArray(n: t.Node | null | undefined): string[] | null {
  if (!n || n.type !== 'ArrayExpression' || n.elements.length === 0) return null;
  const out: string[] = [];
  for (const el of n.elements) {
    if (!el || el.type !== 'StringLiteral') return null;
    out.push(el.value);
  }
  return out;
}

function findCandidates(ast: t.File): Candidate[] {
  const out: Candidate[] = [];
  const legacy: Candidate[] = [];
  traverse(ast, {
    FunctionDeclaration(path) {
      // function _0xabc(){ const a = ['...']; _0xabc = function(){ return a; }; return _0xabc(); }
      const fn = path.node;
      if (!fn.id) return;
      for (const s of fn.body.body) {
        if (s.type !== 'VariableDeclaration') continue;
        for (const d of s.declarations) {
          const arr = stringArray(d.init);
          if (arr && arr.length >= 3) {
            const src = generate(fn).code;
            if (src.includes(`${fn.id.name} = function`) || src.includes(`${fn.id.name}=function`)) {
              out.push({ name: fn.id.name, strings: arr, node: fn, path });
              return;
            }
          }
        }
      }
    },
    VariableDeclarator(path) {
      // Older style: var _0x1a2b = ['...', '...'];
      const { id, init } = path.node;
      if (id.type !== 'Identifier') return;
      const arr = stringArray(init);
      if (arr && arr.length >= 5 && /^_0x[0-9a-f]+$/i.test(id.name)) legacy.push({ name: id.name, strings: arr, node: path.node, path });
    },
  });
  // An array inside a table function belongs to that table; it is not a second table.
  const fnNodes = new Set(out.map((c) => c.node));
  for (const c of legacy) if (!c.path.findParent((p) => fnNodes.has(p.node))) out.push(c);
  return out;
}

interface DecoderInfo {
  name: string;
  how: Decoder;
  /** The function shifts its index first (i = i - 0x74), as every obfuscator.io decoder does. */
  shifts: boolean;
  path: NodePath;
}

/** The functions that read the table. With mixed encodings there is one decoder per encoding. */
function findDecoders(ast: t.File, table: Candidate): DecoderInfo[] {
  const found: DecoderInfo[] = [];
  let around: DecoderInfo | null = null; // a function the table sits inside, such as a bundle's outer one
  const consider = (name: string, fnNode: t.Function, path: NodePath) => {
    if (name === table.name || found.some((d) => d.name === name)) return;
    const code = generate(fnNode).code;
    if (!new RegExp(`\\b${table.name}\\b`).test(code)) return;
    if (!/\[\s*[\w$]+\s*\]/.test(code)) return;
    let offset = 0;
    const m = /([\w$]+)\s*=\s*\1\s*-\s*(0x[0-9a-fA-F]+|\d+)/.exec(code) ?? /([\w$]+)\s*-=\s*(0x[0-9a-fA-F]+|\d+)/.exec(code);
    if (m) offset = Number(m[2]);
    let encoding: Decoder['encoding'] = 'plain';
    if (code.includes('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=')) {
      encoding = /0x100|256/.test(code) && /\^/.test(code) ? 'rc4' : 'base64';
    }
    const info = { name, how: { offset, encoding }, shifts: m !== null, path };
    if (table.path.findParent((p) => p.node === fnNode)) around ??= info;
    else found.push(info);
  };
  traverse(ast, {
    FunctionDeclaration(path) {
      if (path.node.id && path.node.params.length >= 1) consider(path.node.id.name, path.node, path);
    },
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (id.type === 'Identifier' && init && (init.type === 'FunctionExpression' || init.type === 'ArrowFunctionExpression') && init.params.length >= 1) {
        consider(id.name, init, path);
      }
    },
  });
  const sure = found.filter((d) => d.shifts);
  if (sure.length) return sure;
  return found.length ? found.slice(0, 1) : around ? [around] : [];
}

/** Names that are plain aliases of a decoder (const _0x11 = _0x3c4d) and wrapper functions. */
function collectAliases(ast: t.File, found: DecoderInfo[]): { decoders: Map<string, Decoder>; wrappers: Map<string, Wrapper> } {
  const decoders = new Map(found.map((d) => [d.name, d.how]));
  const wrappers = new Map<string, Wrapper>();
  const known = (n: string) => decoders.has(n) || wrappers.has(n);
  const asWrapper = (fn: t.Function): Wrapper | null => {
    if (!fn.params.every((p) => p.type === 'Identifier')) return null;
    let ret: t.Expression | null = null;
    if (fn.body.type === 'BlockStatement') {
      if (fn.body.body.length === 1 && fn.body.body[0].type === 'ReturnStatement') ret = fn.body.body[0].argument ?? null;
    } else ret = fn.body;
    if (!ret || ret.type !== 'CallExpression' || ret.callee.type !== 'Identifier' || !known(ret.callee.name)) return null;
    return { params: (fn.params as t.Identifier[]).map((p) => p.name), call: ret, node: fn };
  };
  for (let round = 0; round < 5; round++) {
    let added = 0;
    traverse(ast, {
      VariableDeclarator(path) {
        const { id, init } = path.node;
        if (id.type !== 'Identifier' || !init || known(id.name)) return;
        if (init.type === 'Identifier' && known(init.name)) {
          if (wrappers.has(init.name)) wrappers.set(id.name, wrappers.get(init.name)!);
          else decoders.set(id.name, decoders.get(init.name)!);
          added++;
        } else if (init.type === 'FunctionExpression' || init.type === 'ArrowFunctionExpression') {
          const w = asWrapper(init);
          if (w) { wrappers.set(id.name, w); added++; }
        }
      },
      FunctionDeclaration(path) {
        const id = path.node.id;
        if (!id || known(id.name)) return;
        const w = asWrapper(path.node);
        if (w) { wrappers.set(id.name, w); added++; }
      },
    });
    if (!added) break;
  }
  return { decoders, wrappers };
}

type Rotation = { kind: 'none' } | { kind: 'checksum'; expr: t.Expression; target: number; path: NodePath }
  | { kind: 'count'; n: number; path: NodePath } | { kind: 'unknown'; path: NodePath };

function findRotation(ast: t.File, table: Candidate): Rotation {
  let rot: Rotation = { kind: 'none' };
  traverse(ast, {
    CallExpression(path) {
      if (rot.kind !== 'none') return;
      const { callee, arguments: args } = path.node;
      if (callee.type !== 'FunctionExpression' && callee.type !== 'ArrowFunctionExpression') return;
      if (args.length < 2 || args[0].type !== 'Identifier' || args[0].name !== table.name) return;
      const tgt = evalConst(args[1] as t.Expression);
      if (!tgt.ok || typeof tgt.value !== 'number') return;
      const stmtPath = path.parentPath.isExpressionStatement() ? path.parentPath : path.parentPath.isUnaryExpression() && path.parentPath.parentPath?.isExpressionStatement() ? path.parentPath.parentPath : path;
      const code = generate(callee).code;
      if (!/push/.test(code) || !/shift/.test(code)) return;
      // Modern: while(true){ try { const c = <checksum>; if (c === target) break; else rotate } catch { rotate } }
      let expr: t.Expression | null = null;
      t.traverseFast(callee, (n) => {
        if (expr || n.type !== 'TryStatement') return;
        for (const s of n.block.body) {
          if (s.type === 'VariableDeclaration' && s.declarations.length === 1 && s.declarations[0].init) {
            const next = n.block.body[n.block.body.indexOf(s) + 1];
            if (next && next.type === 'IfStatement' && next.test.type === 'BinaryExpression' && next.test.operator === '===') {
              expr = s.declarations[0].init;
              return;
            }
          }
        }
      });
      if (expr) { rot = { kind: 'checksum', expr, target: tgt.value, path: stmtPath }; return; }
      // Older: var f = function(k){ while(--k){ a.push(a.shift()) } }; f(++n);
      if (/\+\+/.test(code) && /while\s*\(\s*--/.test(code)) {
        rot = { kind: 'count', n: tgt.value, path: stmtPath };
        return;
      }
      rot = { kind: 'unknown', path: stmtPath };
    },
  });
  return rot;
}

function referencedOutside(ast: t.File, name: string, inside: t.Node[]): boolean {
  let used = false;
  const insideSet = new Set<t.Node>();
  for (const n of inside) t.traverseFast(n, (x) => { insideSet.add(x); });
  traverse(ast, {
    Identifier(path) {
      if (used || path.node.name !== name || insideSet.has(path.node)) return;
      const key = path.key;
      const pp = path.parentPath;
      if (path.isReferencedIdentifier() || (pp !== null && pp.node.type === 'AssignmentExpression' && key === 'left')) used = true;
    },
  });
  return used;
}

function removeStatementOf(path: NodePath): void {
  if (path.removed) return;
  if (path.isVariableDeclarator()) {
    const decl = path.parentPath;
    if (decl && decl.isVariableDeclaration() && decl.node.declarations.length === 1) decl.remove();
    else path.remove();
    return;
  }
  path.remove();
}

export function d4StringArray(ast: t.File, ctx: DeobContext): number {
  let total = 0;
  for (const table of findCandidates(ast)) {
    if (ctx.seenTables.has(table.name)) continue;
    const info = { name: table.name, line: table.node.loc?.start.line ?? 0, column: table.node.loc?.start.column ?? 0 };
    const found = findDecoders(ast, table);
    if (!found.length) { ctx.seenTables.add(table.name); ctx.stringTables.push({ ...info, resolved: false, reason: 'no decoder found' }); continue; }
    const { decoders, wrappers } = collectAliases(ast, found);
    const r: Resolver = {
      strings: [...table.strings],
      decoders, wrappers, budget: { steps: STEP_CAP, chars: DECODE_CAP },
    };
    const rot = findRotation(ast, table);
    let ok = true;
    if (rot.kind === 'checksum') ok = rotateUntil(r, rot.expr, rot.target);
    else if (rot.kind === 'count') {
      const k = rot.n % r.strings.length;
      for (let i = 0; i < k; i++) r.strings.push(r.strings.shift()!);
    } else if (rot.kind === 'unknown') ok = false;
    ctx.seenTables.add(table.name);
    if (!ok) { ctx.stringTables.push({ ...info, resolved: false, reason: 'rotation loop not understood' }); continue; }

    let replaced = 0;
    let failed = 0;
    const machineryFns = new Set<t.Node>([...found.map((d) => d.path.node), ...[...wrappers.values()].map((w) => w.node)]);
    traverse(ast, {
      CallExpression: {
        exit(path) {
          const c = path.node.callee;
          if (c.type !== 'Identifier' || !(decoders.has(c.name) || wrappers.has(c.name))) return;
          if (rot.kind !== 'none' && 'path' in rot && path.findParent((p) => p.node === rot.path.node)) return;
          // Calls inside the decoder or a wrapper are the machinery itself, not uses of it.
          if (path.findParent((p) => machineryFns.has(p.node))) return;
          const args = [];
          for (const a of path.node.arguments) {
            const e = evalConst(a as t.Expression);
            if (!e.ok) { failed++; return; }
            args.push(e.value);
          }
          r.budget.steps = STEP_CAP;
          const v = resolveCall(r, c.name, args);
          if (!v.ok || typeof v.value !== 'string') { failed++; return; }
          path.replaceWith(keepLoc(path.node, t.stringLiteral(v.value), ctx));
          replaced++;
        },
      },
    });
    total += replaced;
    ctx.stringTables.push({ ...info, resolved: failed === 0, reason: failed ? `${failed} decoder calls not resolved` : undefined });
    if (failed === 0) {
      // Remove the machinery once nothing outside it refers to the decoder any more.
      const machinery: NodePath[] = [table.path, ...found.map((d) => d.path)];
      if (rot.kind !== 'none') machinery.push(rot.path);
      const nodes = machinery.map((p) => p.node);
      const names = [table.name, ...decoders.keys(), ...wrappers.keys()];
      if (!names.some((nm) => referencedOutside(ast, nm, nodes.concat(aliasNodes(ast, names))))) {
        for (const p of machinery) removeStatementOf(p);
        removeAliases(ast, names);
        total++;
      }
    }
  }
  return total;
}

function aliasNodes(ast: t.File, names: string[]): t.Node[] {
  const set = new Set(names);
  const out: t.Node[] = [];
  traverse(ast, {
    VariableDeclarator(p) { if (p.node.id.type === 'Identifier' && set.has(p.node.id.name)) out.push(p.node); },
    FunctionDeclaration(p) { if (p.node.id && set.has(p.node.id.name)) out.push(p.node); },
  });
  return out;
}

function removeAliases(ast: t.File, names: string[]): void {
  const set = new Set(names);
  traverse(ast, {
    VariableDeclarator(p) { if (p.node.id.type === 'Identifier' && set.has(p.node.id.name)) removeStatementOf(p); },
    FunctionDeclaration(p) { if (p.node.id && set.has(p.node.id.name)) p.remove(); },
  });
}
