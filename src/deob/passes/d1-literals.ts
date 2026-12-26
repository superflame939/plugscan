// D1: normalise escaped string literals and numbers written in odd bases.
import type * as t from '@babel/types';
import { traverse } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';

const ESCAPE = /\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|[0-7]{1,3})/;
const ODD_NUM = /^(0[xXoObB]|0\d|.*_|.*[eE])/;

function readable(s: string): boolean {
  // Don't "decode" into control characters; keep those escaped.
  return !/[\u0000-\u0008\u000e-\u001f\u007f-\u009f]/.test(s);
}

export function d1Literals(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  traverse(ast, {
    StringLiteral(path) {
      const raw = (path.node.extra as { raw?: string } | undefined)?.raw;
      if (raw && ESCAPE.test(raw) && readable(path.node.value)) {
        delete path.node.extra;
        keepLoc(path.node, path.node, ctx);
        n++;
      }
    },
    NumericLiteral(path) {
      const raw = (path.node.extra as { raw?: string } | undefined)?.raw;
      if (raw && ODD_NUM.test(raw) && Number.isSafeInteger(path.node.value)) {
        delete path.node.extra;
        keepLoc(path.node, path.node, ctx);
        n++;
      }
    },
    TemplateElement(path) {
      const { raw, cooked } = path.node.value;
      if (cooked != null && ESCAPE.test(raw) && readable(cooked)) {
        path.node.value = { raw: cooked.replace(/\\/g, '\\\\').replace(/`/g, '\\`').replace(/\$\{/g, '\\${'), cooked };
        keepLoc(path.node, path.node, ctx);
        n++;
      }
    },
  });
  return n;
}
