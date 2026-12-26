// D5: inline proxy objects whose properties only hold strings or forward to another function,
// as produced by obfuscator.io's object-key and call-proxy transforms.
import * as t from '@babel/types';
import { traverse, type NodePath } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';

type Proxy =
  | { kind: 'string'; value: string }
  | { kind: 'binary'; op: string; logical: boolean; swap: boolean }
  | { kind: 'call'; arity: number };

function keyOf(p: t.ObjectProperty): string | null {
  if (p.computed) return p.key.type === 'StringLiteral' ? p.key.value : null;
  if (p.key.type === 'Identifier') return p.key.name;
  if (p.key.type === 'StringLiteral') return p.key.value;
  return null;
}

function returned(fn: t.FunctionExpression | t.ArrowFunctionExpression): t.Expression | null {
  if (fn.body.type !== 'BlockStatement') return fn.body;
  if (fn.body.body.length !== 1) return null;
  const s = fn.body.body[0];
  return s.type === 'ReturnStatement' && s.argument ? s.argument : null;
}

function analyseFn(fn: t.FunctionExpression | t.ArrowFunctionExpression): Proxy | null {
  if (!fn.params.every((p) => p.type === 'Identifier')) return null;
  const params = (fn.params as t.Identifier[]).map((p) => p.name);
  const r = returned(fn);
  if (!r) return null;
  if ((r.type === 'BinaryExpression' || r.type === 'LogicalExpression') && params.length === 2 &&
      r.left.type === 'Identifier' && r.right.type === 'Identifier') {
    const l = r.left.name, rr = r.right.name;
    if (l === params[0] && rr === params[1]) return { kind: 'binary', op: r.operator, logical: r.type === 'LogicalExpression', swap: false };
    if (l === params[1] && rr === params[0]) return { kind: 'binary', op: r.operator, logical: r.type === 'LogicalExpression', swap: true };
  }
  if (r.type === 'CallExpression' && r.callee.type === 'Identifier' && r.callee.name === params[0] &&
      r.arguments.length === params.length - 1 &&
      r.arguments.every((a, i) => a.type === 'Identifier' && a.name === params[i + 1])) {
    return { kind: 'call', arity: params.length };
  }
  return null;
}

function memberKey(m: t.MemberExpression): string | null {
  if (!m.computed && m.property.type === 'Identifier') return m.property.name;
  if (m.property.type === 'StringLiteral') return m.property.value;
  return null;
}

export function d5Proxy(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  traverse(ast, {
    VariableDeclarator(path) {
      const { id, init } = path.node;
      if (id.type !== 'Identifier' || !init || init.type !== 'ObjectExpression' || init.properties.length === 0) return;
      const map = new Map<string, Proxy>();
      for (const p of init.properties) {
        if (p.type !== 'ObjectProperty' || p.shorthand) return;
        const k = keyOf(p);
        if (k === null) return;
        const v = p.value;
        if (v.type === 'StringLiteral') map.set(k, { kind: 'string', value: v.value });
        else if (v.type === 'FunctionExpression' || v.type === 'ArrowFunctionExpression') {
          const a = analyseFn(v);
          if (!a) return;
          map.set(k, a);
        } else return;
      }
      const binding = path.scope.getBinding(id.name);
      if (!binding || !binding.constant) return;
      const refs = binding.referencePaths;
      // Every use must be a read of a known key; otherwise the object is used as data.
      const plan: Array<{ ref: NodePath; key: string }> = [];
      for (const ref of refs) {
        const parent = ref.parentPath;
        if (!parent || !parent.isMemberExpression() || ref.key !== 'object') return;
        const k = memberKey(parent.node);
        if (k === null || !map.has(k)) return;
        const gp = parent.parentPath;
        if (gp && ((gp.isAssignmentExpression() && parent.key === 'left') || gp.isUpdateExpression() ||
            gp.isUnaryExpression({ operator: 'delete' }))) return;
        const proxy = map.get(k)!;
        if (proxy.kind !== 'string' && !(gp && gp.isCallExpression() && parent.key === 'callee')) return;
        plan.push({ ref, key: k });
      }
      let done = 0;
      // Innermost first, so replacing an outer call never invalidates an inner path.
      plan.sort((a, b) => (b.ref.node.start ?? 0) - (a.ref.node.start ?? 0));
      for (const { ref, key } of plan) {
        if (ref.removed || !ref.parentPath || ref.parentPath.removed) continue;
        const member = ref.parentPath!;
        const proxy = map.get(key)!;
        if (proxy.kind === 'string') {
          member.replaceWith(keepLoc(member.node, t.stringLiteral(proxy.value), ctx));
          done++;
          continue;
        }
        const call = member.parentPath! as NodePath<t.CallExpression>;
        const args = call.node.arguments;
        if (args.some((a) => a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder')) continue;
        const ex = args as t.Expression[];
        if (proxy.kind === 'binary') {
          if (ex.length !== 2) continue;
          const [a, b] = proxy.swap ? [ex[1], ex[0]] : [ex[0], ex[1]];
          const out = proxy.logical
            ? t.logicalExpression(proxy.op as '&&', a, b)
            : t.binaryExpression(proxy.op as '+', a, b);
          call.replaceWith(keepLoc(call.node, out, ctx));
          done++;
        } else {
          if (ex.length !== proxy.arity) continue;
          call.replaceWith(keepLoc(call.node, t.callExpression(ex[0], ex.slice(1)), ctx));
          done++;
        }
      }
      if (done > 0) {
        n += done;
        path.scope.crawl();
        const b2 = path.scope.getBinding(id.name);
        if (b2 && b2.referencePaths.length === 0) {
          keepLoc(path.node, path.node, ctx);
          path.remove();
        }
      }
    },
  });
  return n;
}
