// D7: when eval, Function or new Function receives one constant string, parse that string as code
// and put it in place of the call, marked with its layer. The string is parsed, never run.
import * as t from '@babel/types';
import { traverse, type NodePath } from '../../babel.js';
import { type DeobContext, LAYER_MARK, keepLoc, stampLoc, unresolved } from '../context.js';
import { evalConst } from '../const.js';
import { parseJs } from '../../parse/js.js';

export const LAYER_KEY = '__plugscanLayer';

/** The global-object idiom Function('return this') used by lodash and many bundlers. */
const TRIVIAL = /^\s*(['"]use strict['"];?\s*)?return this;?\s*$/;

/** eval('require("fs")'), used by bundled plugins to keep the bundler away from Node modules. */
const BARE_REQUIRE = /^\s*require\((['"])[\w@/.:-]+\1\);?\s*$/;

function calleeName(c: t.Node): string | null {
  if (c.type === 'Identifier') return c.name;
  if (c.type === 'SequenceExpression') return calleeName(c.expressions[c.expressions.length - 1]);
  if (c.type === 'MemberExpression' && c.object.type === 'Identifier' &&
      ['window', 'globalThis', 'self', 'global'].includes(c.object.name)) {
    if (!c.computed && c.property.type === 'Identifier') return c.property.name;
    if (c.property.type === 'StringLiteral') return c.property.value;
  }
  return null;
}

export function layerOf(path: NodePath): number {
  let p: NodePath | null = path;
  while (p) {
    const l = (p.node as unknown as Record<string, unknown>)[LAYER_KEY];
    if (typeof l === 'number') return l;
    p = p.parentPath;
  }
  return 0;
}

function mark(node: t.Node, layer: number): void {
  (node as unknown as Record<string, unknown>)[LAYER_KEY] = layer;
  t.addComment(node, 'leading', ` ${LAYER_MARK} ${layer} `);
}

function isGlobal(path: NodePath, name: string): boolean {
  return !path.scope.hasBinding(name, true);
}

export function d7Unwrap(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  const handle = (path: NodePath<t.CallExpression> | NodePath<t.NewExpression>) => {
    const node = path.node;
    const name = calleeName(node.callee);
    if (name !== 'eval' && name !== 'Function') return;
    if (node.callee.type === 'Identifier' && !isGlobal(path, name)) return;
    if (name === 'eval' && node.type === 'NewExpression') return;
    const args = node.arguments;
    if (args.length === 0) return;
    const vals: string[] = [];
    for (const a of args) {
      const e = a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder'
        ? { ok: false as const } : evalConst(a);
      // Not constant (yet). Later rounds may fold it; finalUnresolved() reports what is left.
      if (!e.ok || typeof e.value !== 'string') return;
      vals.push(e.value);
    }
    const layer = layerOf(path) + 1;
    if (layer > ctx.maxLayers) {
      unresolved(ctx, node, `more than ${ctx.maxLayers} eval layers`);
      return;
    }
    if (name === 'eval') {
      const parsed = parseJs(vals[0]);
      if (!parsed.ast || parsed.errors.length) { unresolved(ctx, node, 'eval string does not parse'); return; }
      const body = parsed.ast.program.body;
      for (const s of body) stampLoc(s, node);
      keepLoc(node, node, ctx);
      ctx.evalSites.push({ line: node.loc?.start.line ?? 0, column: node.loc?.start.column ?? 0, layer, trivial: TRIVIAL.test(vals[0]), bareRequire: BARE_REQUIRE.test(vals[0]) ? vals[0].trim() : undefined });
      n++;
      if (path.parentPath.isExpressionStatement()) {
        const block = t.blockStatement(body);
        stampLoc(block, node);
        mark(block, layer);
        path.parentPath.replaceWith(block);
      } else if (body.length === 1 && body[0].type === 'ExpressionStatement') {
        const ex = body[0].expression;
        mark(ex, layer);
        path.replaceWith(ex);
      } else {
        const fn = t.arrowFunctionExpression([], t.blockStatement(body));
        const call = t.callExpression(fn, []);
        stampLoc(call, node);
        mark(call, layer);
        path.replaceWith(call);
      }
      return;
    }
    const params = vals.slice(0, -1).join(',');
    const src = `(function (${params}) {\n${vals[vals.length - 1]}\n})`;
    const parsed = parseJs(src);
    const st = parsed.ast?.program.body[0];
    if (!parsed.ast || parsed.errors.length || !st || st.type !== 'ExpressionStatement') {
      unresolved(ctx, node, 'Function body does not parse');
      return;
    }
    let fn = st.expression;
    if (fn.type === 'ParenthesizedExpression') fn = fn.expression;
    stampLoc(fn, node);
    mark(fn, layer);
    keepLoc(node, node, ctx);
    ctx.evalSites.push({ line: node.loc?.start.line ?? 0, column: node.loc?.start.column ?? 0, layer, trivial: TRIVIAL.test(vals[vals.length - 1]) });
    n++;
    path.replaceWith(fn);
  };
  traverse(ast, {
    CallExpression: { exit: handle },
    NewExpression: { exit: handle },
  });
  return n;
}

/** After the last round: report every eval/Function call whose code could not be recovered. */
export function finalUnresolved(ast: t.File, ctx: DeobContext): void {
  const check = (path: NodePath<t.CallExpression> | NodePath<t.NewExpression>) => {
    const node = path.node;
    const name = calleeName(node.callee);
    if (name !== 'eval' && name !== 'Function') return;
    if (node.callee.type === 'Identifier' && !isGlobal(path, name)) return;
    if (name === 'eval' && node.type === 'NewExpression') return;
    if (node.arguments.length === 0) return;
    unresolved(ctx, node, `${name} argument is not a constant string`);
  };
  traverse(ast, { CallExpression: check, NewExpression: check });
}
