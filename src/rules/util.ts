import * as t from '@babel/types';
import type { NodePath } from '../babel.js';
import { evalConst, type Eval } from '../deob/const.js';
import { LAYER_MARK } from '../deob/context.js';

export function propName(n: t.Node): string | null {
  if (n.type !== 'MemberExpression' && n.type !== 'OptionalMemberExpression') return null;
  if (!n.computed && n.property.type === 'Identifier') return n.property.name;
  if (n.property.type === 'StringLiteral') return n.property.value;
  return null;
}

const REQUIRE_NAMES = new Set(['require', '__non_webpack_require__']);

/** If node is require('x') (or window.require('x')), return 'x'. */
export function requiredModule(n: t.Node | null | undefined): string | null {
  if (!n || (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression')) return null;
  const c = n.callee;
  const isReq = (c.type === 'Identifier' && REQUIRE_NAMES.has(c.name)) ||
    ((c.type === 'MemberExpression') && propName(c) === 'require');
  if (!isReq || n.arguments.length < 1) return null;
  const e = evalConst(n.arguments[0] as t.Expression);
  if (!e.ok || typeof e.value !== 'string') return null;
  return e.value.replace(/^node:/, '');
}

/**
 * Describe where an expression's value comes from, as a dotted path:
 * fs.writeFileSync, require:fs.writeFileSync, BdApi.Webpack.getModule, mod:child_process.exec.
 * Identifiers bound to require('x') become mod:x; members destructured from it become mod:x.name.
 */
export function describe(path: NodePath, depth = 0): string {
  const n = path.node;
  if (depth > 8) return '?';
  const mod = requiredModule(n);
  if (mod) return `mod:${mod}`;
  if (n.type === 'Identifier') {
    const b = path.scope.getBinding(n.name);
    if (b && b.path.isVariableDeclarator()) {
      const decl = b.path as NodePath<t.VariableDeclarator>;
      const init = decl.get('init');
      if (init.node && decl.node.id.type === 'Identifier') {
        const d = describe(init as NodePath, depth + 1);
        if (d.startsWith('mod:')) return d;
      }
      if (init.node && decl.node.id.type === 'ObjectPattern') {
        const d = describe(init as NodePath, depth + 1);
        if (d.startsWith('mod:')) {
          for (const p of decl.node.id.properties) {
            if (p.type === 'ObjectProperty' && p.value.type === 'Identifier' && p.value.name === n.name) {
              const k = p.key.type === 'Identifier' ? p.key.name : p.key.type === 'StringLiteral' ? p.key.value : '?';
              return `${d}.${k}`;
            }
          }
        }
      }
    }
    return n.name;
  }
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression') {
    const p = propName(n) ?? '[?]';
    return `${describe(path.get('object') as NodePath, depth + 1)}.${p}`;
  }
  if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
    const lazy = lazyModule(path.get('callee') as NodePath, depth);
    return lazy ?? `${describe(path.get('callee') as NodePath, depth + 1)}()`;
  }
  if (n.type === 'ParenthesizedExpression') return describe(path.get('expression') as NodePath, depth + 1);
  if (n.type === 'SequenceExpression') {
    const exprs = path.get('expressions') as NodePath[];
    return describe(exprs[exprs.length - 1], depth + 1);
  }
  return '?';
}

/** For a call to a local wrapper such as `const fs = () => require('fs')`, the module it returns. */
function lazyModule(callee: NodePath, depth: number): string | null {
  if (!callee.isIdentifier()) return null;
  const b = callee.scope.getBinding(callee.node.name);
  if (!b) return null;
  const fn = b.path.isVariableDeclarator() ? (b.path as NodePath<t.VariableDeclarator>).get('init') as NodePath : b.path as NodePath;
  if (!fn.node || !fn.isFunction()) return null;
  let ret = fn.get('body') as NodePath;
  if (ret.isBlockStatement()) {
    const last = ret.get('body').at(-1);
    if (!last?.isReturnStatement() || !last.node.argument) return null;
    ret = last.get('argument') as NodePath;
  }
  const d = describe(ret, depth + 1);
  return d.startsWith('mod:') ? d : null;
}

/** Evaluate to a constant, following const-like variable bindings a few levels deep. */
export function constValue(path: NodePath, depth = 0): Eval {
  const scope = path.scope;
  return evalConst(path.node, {
    resolveIdent: (name) => {
      if (depth > 3) return { ok: false };
      const b = scope.getBinding(name);
      if (!b || !b.constant || !b.path.isVariableDeclarator()) return { ok: false };
      const init = (b.path as NodePath<t.VariableDeclarator>).get('init');
      if (!init.node || (b.path.node as t.VariableDeclarator).id.type !== 'Identifier') return { ok: false };
      return constValue(init as NodePath, depth + 1);
    },
  });
}

export function constString(path: NodePath): string | null {
  const e = constValue(path);
  return e.ok && typeof e.value === 'string' ? e.value : null;
}

/**
 * Every string that could take part in an expression's value: its literals, template parts and
 * the literals in the initialisers of variables it uses (followed `depth` levels). Used for
 * "does this path mention X" checks, not for exact values.
 */
export function stringsIn(path: NodePath, depth = 2): string[] {
  const out: string[] = [];
  const seen = new Set<t.Node>();
  const walk = (p: NodePath, d: number) => {
    if (seen.has(p.node)) return;
    seen.add(p.node);
    const c = constString(p);
    if (c !== null) { out.push(c); return; }
    p.traverse({
      StringLiteral(s) { out.push(s.node.value); },
      TemplateElement(s) { if (s.node.value.cooked) out.push(s.node.value.cooked); },
      MemberExpression(m) { const pn = propName(m.node); if (pn) out.push(`.${pn}`); },
      Identifier(i) {
        if (d <= 0 || !i.isReferencedIdentifier()) return;
        out.push(`#${i.node.name}`);
        const b = i.scope.getBinding(i.node.name);
        if (b && b.path.isVariableDeclarator()) {
          const init = (b.path as NodePath<t.VariableDeclarator>).get('init');
          if (init.node) walk(init as NodePath, d - 1);
        }
      },
    });
    if (p.isIdentifier()) {
      out.push(`#${p.node.name}`);
      const b = p.scope.getBinding(p.node.name);
      if (b && b.path.isVariableDeclarator() && d > 0) {
        const init = (b.path as NodePath<t.VariableDeclarator>).get('init');
        if (init.node) walk(init as NodePath, d - 1);
      }
    }
    if (p.isMemberExpression()) { const pn = propName(p.node); if (pn) out.push(`.${pn}`); }
  };
  walk(path, depth);
  return out;
}

const CALLBACK_PROPS = /^on[a-z]+$/;

/**
 * Group key for "same function or callback chain": the nearest enclosing function that is not
 * itself a callback (passed as an argument, or assigned to an on* handler).
 */
export function groupOf(path: NodePath): t.Node | 'program' {
  let fn = path.getFunctionParent();
  while (fn) {
    const parent = fn.parentPath;
    const isCallback =
      (parent && (parent.isCallExpression() || parent.isNewExpression() || parent.isOptionalCallExpression()) && fn.listKey === 'arguments') ||
      (parent && parent.isAssignmentExpression() && fn.key === 'right' && CALLBACK_PROPS.test(propName(parent.node.left) ?? '')) ||
      (parent && parent.isCallExpression() && fn.key === 'callee'); // IIFE
    if (!isCallback) return fn.node;
    const up = parent!.getFunctionParent();
    if (!up) return 'program';
    fn = up;
  }
  return 'program';
}

/** Eval layer of a node in the cleaned code: read from plugscan:layer comments on it or its ancestors. */
export function layerOf(path: NodePath): number {
  let p: NodePath | null = path;
  while (p) {
    for (const c of p.node.leadingComments ?? []) {
      const m = new RegExp(`${LAYER_MARK} (\\d+)`).exec(c.value);
      if (m) return Number(m[1]);
    }
    p = p.parentPath;
  }
  return 0;
}

export function hostOf(url: string): string | null {
  const m = /^(?:https?:|wss?:)?\/\/([^/?#:\s]+)/i.exec(url.trim());
  return m ? m[1].toLowerCase() : null;
}

export function hostMatches(host: string, domains: string[]): boolean {
  return domains.some((d) => (d.startsWith('*.') ? host.endsWith(d.slice(1)) || host === d.slice(2) : host === d || host.endsWith(`.${d}`)));
}

export const DISCORD_HOSTS = ['discord.com', 'discordapp.com', 'discordapp.net', 'discord.gg', 'discord.media', 'discordcdn.com'];
