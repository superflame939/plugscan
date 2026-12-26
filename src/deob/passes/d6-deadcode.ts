// D6: remove if/ternary/&&/|| branches whose test is a constant.
import * as t from '@babel/types';
import { traverse } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';
import { evalConst } from '../const.js';

function constTest(n: t.Node): { ok: true; truthy: boolean } | { ok: false } {
  if (!t.isLiteral(n) || n.type === 'TemplateLiteral' || n.type === 'RegExpLiteral') {
    if (!(n.type === 'UnaryExpression' && n.operator === '-' && n.argument.type === 'NumericLiteral')) {
      if (!(n.type === 'Identifier' && n.name === 'undefined')) return { ok: false };
    }
  }
  const e = evalConst(n);
  if (!e.ok) return { ok: false };
  return { ok: true, truthy: Array.isArray(e.value) ? true : Boolean(e.value) };
}

function hasBlockScopedDecl(b: t.BlockStatement): boolean {
  return b.body.some((s) =>
    (s.type === 'VariableDeclaration' && s.kind !== 'var') || s.type === 'ClassDeclaration' || s.type === 'FunctionDeclaration');
}

export function d6DeadCode(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  traverse(ast, {
    // A bare literal left behind as a statement (e.g. after folding `!1 && f()`) does nothing.
    ExpressionStatement: {
      exit(path) {
        const e = path.node.expression;
        if (e.type === 'BooleanLiteral' || e.type === 'NumericLiteral' || e.type === 'NullLiteral') {
          keepLoc(path.node, path.node, ctx);
          path.remove();
          n++;
        }
      },
    },
    IfStatement: {
      exit(path) {
        const c = constTest(path.node.test);
        if (!c.ok) return;
        const keep = c.truthy ? path.node.consequent : path.node.alternate;
        keepLoc(path.node, path.node, ctx);
        n++;
        if (!keep) { path.remove(); return; }
        if (keep.type === 'BlockStatement' && !hasBlockScopedDecl(keep)) path.replaceWithMultiple(keep.body);
        else path.replaceWith(keep);
      },
    },
    ConditionalExpression: {
      exit(path) {
        const c = constTest(path.node.test);
        if (!c.ok) return;
        const keep = c.truthy ? path.node.consequent : path.node.alternate;
        path.replaceWith(keepLoc(path.node, keep, ctx));
        n++;
      },
    },
    LogicalExpression: {
      exit(path) {
        const { operator, left, right } = path.node;
        if (operator === '??') return;
        const c = constTest(left);
        if (!c.ok) return;
        const takeRight = operator === '&&' ? c.truthy : !c.truthy;
        n++;
        keepLoc(path.node, path.node, ctx);
        if (takeRight) { path.replaceWith(right); return; }
        if (path.parentPath.isExpressionStatement()) path.parentPath.remove();
        else path.replaceWith(left);
      },
    },
  });
  return n;
}
