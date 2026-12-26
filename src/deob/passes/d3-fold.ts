// D3: constant folding of string and number arithmetic, constant template literals and pure
// string/array methods on literals. Also turns obj["name"] into obj.name for readability.
import * as t from '@babel/types';
import { traverse, type NodePath } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';
import { evalConst, toLiteral } from '../const.js';

const FOLDABLE = new Set([
  'BinaryExpression', 'UnaryExpression', 'LogicalExpression', 'ConditionalExpression',
  'TemplateLiteral', 'CallExpression', 'MemberExpression', 'SequenceExpression', 'ParenthesizedExpression',
]);

const IDENT = /^[A-Za-z_$][\w$]*$/;

function isLhs(path: NodePath): boolean {
  const p = path.parentPath;
  if (!p) return false;
  if (p.isAssignmentExpression() && path.key === 'left') return true;
  if (p.isUpdateExpression()) return true;
  if ((p.isForInStatement() || p.isForOfStatement()) && path.key === 'left') return true;
  if (p.isUnaryExpression({ operator: 'delete' })) return true;
  if (p.isTaggedTemplateExpression()) return true;
  return false;
}

function alreadyLiteral(n: t.Node): boolean {
  return n.type === 'UnaryExpression' && n.operator === '-' && n.argument.type === 'NumericLiteral';
}

export function d3Fold(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  traverse(ast, {
    exit(path) {
      const node = path.node;
      if (FOLDABLE.has(node.type) && !alreadyLiteral(node) && !isLhs(path) && path.isExpression()) {
        // A call result is only folded when it is a known pure method on a literal (evalConst
        // refuses everything else), so side effects can't be dropped.
        const r = evalConst(node);
        if (r.ok) {
          const lit = toLiteral(r.value);
          if (lit && !(node.type === 'SequenceExpression')) {
            path.replaceWith(keepLoc(node, lit, ctx));
            n++;
            return;
          }
        }
      }
      if ((node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') && node.computed &&
          node.property.type === 'StringLiteral' && IDENT.test(node.property.value)) {
        node.property = t.identifier(node.property.value);
        node.computed = false;
        keepLoc(node, node, ctx);
        n++;
      }
      // Quoted keys: { 'method': x } -> { method: x }, ['start']() {} -> start() {}
      if ((node.type === 'ObjectProperty' || node.type === 'ObjectMethod' || node.type === 'ClassMethod' ||
           node.type === 'ClassProperty') && node.key.type === 'StringLiteral' && IDENT.test(node.key.value) &&
          !(node.type === 'ClassMethod' && node.key.value === 'constructor')) {
        node.key = t.identifier(node.key.value);
        node.computed = false;
        keepLoc(node, node, ctx);
        n++;
      }
    },
  });
  return n;
}
