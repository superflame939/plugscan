// D2: decode String.fromCharCode, atob and Buffer.from(...,'base64') when every argument is a
// literal. Decoding is done by our own code; the input's functions are never called.
import * as t from '@babel/types';
import { traverse } from '../../babel.js';
import { type DeobContext, keepLoc } from '../context.js';
import { evalConst } from '../const.js';

function isName(n: t.Node, name: string): boolean {
  if (n.type === 'Identifier') return n.name === name;
  if (n.type === 'MemberExpression' && n.object.type === 'Identifier' &&
      ['window', 'globalThis', 'self'].includes(n.object.name)) {
    return (!n.computed && n.property.type === 'Identifier' && n.property.name === name) ||
      (n.property.type === 'StringLiteral' && n.property.value === name);
  }
  return false;
}

function propName(m: t.MemberExpression): string | null {
  if (!m.computed && m.property.type === 'Identifier') return m.property.name;
  if (m.property.type === 'StringLiteral') return m.property.value;
  return null;
}

const B64 = /^[A-Za-z0-9+/=\s]*$/;

function decodeBase64(s: string): string | null {
  if (!B64.test(s)) return null;
  return Buffer.from(s, 'base64').toString('utf8');
}

function constArgs(args: t.CallExpression['arguments']): unknown[] | null {
  const out: unknown[] = [];
  for (const a of args) {
    if (a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder') return null;
    const e = evalConst(a);
    if (!e.ok) return null;
    out.push(e.value);
  }
  return out;
}

/** Recognise Buffer.from(<lit>, <enc>) and return the decoded bytes as a string. */
function bufferFrom(node: t.Node, outEnc: string): string | null {
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return null;
  const c = node.callee;
  if (!(c.object.type === 'Identifier' && c.object.name === 'Buffer' && propName(c) === 'from')) return null;
  const args = constArgs(node.arguments);
  if (!args || args.length === 0) return null;
  const enc = args.length > 1 ? String(args[1]) : 'utf8';
  let buf: Buffer;
  if (typeof args[0] === 'string') {
    if (!['base64', 'hex', 'utf8', 'utf-8', 'latin1', 'binary', 'ascii', 'base64url'].includes(enc)) return null;
    buf = Buffer.from(args[0], enc as BufferEncoding);
  } else if (Array.isArray(args[0]) && args[0].every((x) => typeof x === 'number')) {
    buf = Buffer.from(args[0] as number[]);
  } else return null;
  if (!['utf8', 'utf-8', 'latin1', 'binary', 'ascii', 'hex', 'base64'].includes(outEnc)) return null;
  return buf.toString(outEnc as BufferEncoding);
}

export function d2Decoders(ast: t.File, ctx: DeobContext): number {
  let n = 0;
  traverse(ast, {
    CallExpression: {
      exit(path) {
        const node = path.node;
        const callee = node.callee;
        let out: string | null = null;
        if (callee.type === 'MemberExpression') {
          const name = propName(callee);
          if (name === 'fromCharCode' && callee.object.type === 'Identifier' && callee.object.name === 'String') {
            const args = constArgs(node.arguments);
            if (args && args.every((a) => typeof a === 'number')) out = String.fromCharCode(...(args as number[]));
          } else if (name === 'toString') {
            const args = constArgs(node.arguments);
            if (args) out = bufferFrom(callee.object, args.length ? String(args[0]) : 'utf8');
          }
        } else if (isName(callee, 'atob') || isName(callee, 'decodeURIComponent')) {
          const args = constArgs(node.arguments);
          if (args && args.length === 1 && typeof args[0] === 'string') {
            if (isName(callee, 'atob')) {
              if (B64.test(args[0])) out = Buffer.from(args[0], 'base64').toString('latin1');
            } else {
              try { out = decodeURIComponent(args[0]); } catch { out = null; }
            }
          }
        }
        if (out !== null && out.length <= 1_000_000) {
          path.replaceWith(keepLoc(node, t.stringLiteral(out), ctx));
          n++;
        }
      },
    },
  });
  return n;
}

export { decodeBase64 };
