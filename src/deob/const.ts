// A small constant evaluator. It reads literal values out of the AST and combines them with
// our own TypeScript code. It never hands input code to a JavaScript engine.
import * as t from '@babel/types';

export type ConstVal = string | number | boolean | null | undefined | ConstVal[];
export type Eval = { ok: true; value: ConstVal } | { ok: false };

const NO: Eval = { ok: false };
const MAX_STR = 1_000_000;
const MAX_ARR = 100_000;

function ok(value: ConstVal): Eval {
  if (typeof value === 'string' && value.length > MAX_STR) return NO;
  if (Array.isArray(value) && value.length > MAX_ARR) return NO;
  return { ok: true, value };
}

export function toStr(v: ConstVal): string {
  if (Array.isArray(v)) return v.map((x) => (x === null || x === undefined ? '' : toStr(x))).join(',');
  return String(v);
}

function toNum(v: ConstVal): number {
  if (Array.isArray(v)) {
    if (v.length === 0) return 0;
    if (v.length === 1) return toNum(v[0]);
    return NaN;
  }
  if (v === null) return 0;
  if (v === undefined) return NaN;
  if (typeof v === 'string') return v.trim() === '' ? 0 : Number(v);
  return Number(v);
}

function truthy(v: ConstVal): boolean {
  if (Array.isArray(v)) return true;
  return Boolean(v);
}

function looseEq(a: ConstVal, b: ConstVal): boolean | undefined {
  if (Array.isArray(a) || Array.isArray(b)) return undefined;
  if (a === null || a === undefined) return b === null || b === undefined;
  if (b === null || b === undefined) return false;
  if (typeof a === typeof b) return a === b;
  return toNum(a) === toNum(b);
}

function add(a: ConstVal, b: ConstVal): ConstVal {
  const ap = Array.isArray(a) ? toStr(a) : a;
  const bp = Array.isArray(b) ? toStr(b) : b;
  if (typeof ap === 'string' || typeof bp === 'string') return toStr(ap) + toStr(bp);
  return toNum(ap) + toNum(bp);
}

function binary(op: string, a: ConstVal, b: ConstVal): Eval {
  switch (op) {
    case '+': return ok(add(a, b));
    case '-': return ok(toNum(a) - toNum(b));
    case '*': return ok(toNum(a) * toNum(b));
    case '/': return ok(toNum(a) / toNum(b));
    case '%': return ok(toNum(a) % toNum(b));
    case '**': return ok(toNum(a) ** toNum(b));
    case '|': return ok(toNum(a) | toNum(b));
    case '&': return ok(toNum(a) & toNum(b));
    case '^': return ok(toNum(a) ^ toNum(b));
    case '<<': return ok(toNum(a) << toNum(b));
    case '>>': return ok(toNum(a) >> toNum(b));
    case '>>>': return ok(toNum(a) >>> toNum(b));
    case '===': return Array.isArray(a) || Array.isArray(b) ? NO : ok(a === b);
    case '!==': return Array.isArray(a) || Array.isArray(b) ? NO : ok(a !== b);
    case '==': { const r = looseEq(a, b); return r === undefined ? NO : ok(r); }
    case '!=': { const r = looseEq(a, b); return r === undefined ? NO : ok(!r); }
    case '<': case '>': case '<=': case '>=': {
      if (Array.isArray(a) || Array.isArray(b)) return NO;
      if (typeof a === 'string' && typeof b === 'string') {
        return ok(op === '<' ? a < b : op === '>' ? a > b : op === '<=' ? a <= b : a >= b);
      }
      const x = toNum(a), y = toNum(b);
      return ok(op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y);
    }
    default: return NO;
  }
}

const STRING_METHODS = new Set([
  'split', 'slice', 'substring', 'substr', 'concat', 'charAt', 'charCodeAt', 'toLowerCase',
  'toUpperCase', 'trim', 'replace', 'replaceAll', 'indexOf', 'repeat', 'padStart', 'padEnd',
]);
const ARRAY_METHODS = new Set(['join', 'reverse', 'slice', 'concat', 'indexOf']);

function callMethod(recv: ConstVal, name: string, args: ConstVal[]): Eval {
  if (typeof recv === 'string') {
    if (!STRING_METHODS.has(name)) return NO;
    const s = args.map((a) => (Array.isArray(a) ? NaN : a));
    switch (name) {
      case 'split': {
        if (args.length === 0) return ok([recv]);
        if (typeof args[0] !== 'string') return NO;
        return ok(recv.split(args[0]));
      }
      case 'slice': return ok(recv.slice(toNum(s[0] ?? 0), s[1] === undefined ? undefined : toNum(s[1])));
      case 'substring': return ok(recv.substring(toNum(s[0] ?? 0), s[1] === undefined ? undefined : toNum(s[1])));
      case 'substr': return ok(recv.substr(toNum(s[0] ?? 0), s[1] === undefined ? undefined : toNum(s[1])));
      case 'concat': return ok(recv.concat(...args.map(toStr)));
      case 'charAt': return ok(recv.charAt(toNum(s[0] ?? 0)));
      case 'charCodeAt': return ok(recv.charCodeAt(toNum(s[0] ?? 0)));
      case 'toLowerCase': return ok(recv.toLowerCase());
      case 'toUpperCase': return ok(recv.toUpperCase());
      case 'trim': return ok(recv.trim());
      case 'indexOf': return ok(recv.indexOf(toStr(args[0] as ConstVal)));
      case 'replace': case 'replaceAll':
        if (typeof args[0] !== 'string' || typeof args[1] !== 'string') return NO;
        // Literal replacement only: '$' patterns are taken literally.
        return ok(name === 'replace'
          ? recv.replace(args[0], () => args[1] as string)
          : recv.split(args[0]).join(args[1]));
      case 'repeat': {
        const n = toNum(s[0] ?? 0);
        if (!(n >= 0) || recv.length * n > MAX_STR) return NO;
        return ok(recv.repeat(n));
      }
      case 'padStart': case 'padEnd': {
        const n = toNum(s[0] ?? 0);
        if (!(n >= 0) || n > MAX_STR) return NO;
        const fill = args[1] === undefined ? ' ' : toStr(args[1]);
        return ok(name === 'padStart' ? recv.padStart(n, fill) : recv.padEnd(n, fill));
      }
    }
    return NO;
  }
  if (Array.isArray(recv)) {
    if (!ARRAY_METHODS.has(name)) return NO;
    switch (name) {
      case 'join': return ok(recv.map((x) => (x === null || x === undefined ? '' : toStr(x))).join(args[0] === undefined ? ',' : toStr(args[0])));
      case 'reverse': return ok([...recv].reverse());
      case 'slice': return ok(recv.slice(toNum(args[0] ?? 0), args[1] === undefined ? undefined : toNum(args[1])));
      case 'concat': return ok(recv.concat(...args.map((a) => (Array.isArray(a) ? a : [a]))));
      case 'indexOf': return ok(recv.indexOf(args[0] as ConstVal));
    }
  }
  return NO;
}

export interface EvalOptions {
  /** Resolve an identifier to a constant (used by the D4 interpreter). */
  resolveIdent?: (name: string) => Eval;
  /** Resolve a call (used by the D4 interpreter for decoder calls). */
  resolveCall?: (node: t.CallExpression, args: ConstVal[]) => Eval;
  /** Step budget shared across one evaluation. */
  budget?: { steps: number };
}

/** Evaluate an expression made only of literals. Returns {ok:false} for anything else. */
export function evalConst(node: t.Node | null | undefined, opts: EvalOptions = {}): Eval {
  if (!node) return NO;
  if (opts.budget) {
    if (--opts.budget.steps < 0) return NO;
  }
  switch (node.type) {
    case 'StringLiteral': return ok(node.value);
    case 'NumericLiteral': return ok(node.value);
    case 'BooleanLiteral': return ok(node.value);
    case 'NullLiteral': return ok(null);
    case 'ParenthesizedExpression': return evalConst(node.expression, opts);
    case 'Identifier': {
      if (node.name === 'undefined') return ok(undefined);
      if (node.name === 'NaN') return ok(NaN);
      if (node.name === 'Infinity') return ok(Infinity);
      return opts.resolveIdent ? opts.resolveIdent(node.name) : NO;
    }
    case 'TemplateLiteral': {
      let s = '';
      for (let i = 0; i < node.quasis.length; i++) {
        const cooked = node.quasis[i].value.cooked;
        if (cooked === undefined || cooked === null) return NO;
        s += cooked;
        if (i < node.expressions.length) {
          const e = evalConst(node.expressions[i] as t.Expression, opts);
          if (!e.ok) return NO;
          s += toStr(e.value);
          if (s.length > MAX_STR) return NO;
        }
      }
      return ok(s);
    }
    case 'ArrayExpression': {
      const out: ConstVal[] = [];
      for (const el of node.elements) {
        if (el === null) { out.push(undefined); continue; }
        if (el.type === 'SpreadElement') return NO;
        const e = evalConst(el, opts);
        if (!e.ok) return NO;
        out.push(e.value);
      }
      return ok(out);
    }
    case 'UnaryExpression': {
      if (node.operator === 'void') return ok(undefined);
      const a = evalConst(node.argument, opts);
      if (!a.ok) return NO;
      switch (node.operator) {
        case '!': return ok(!truthy(a.value));
        case '-': return ok(-toNum(a.value));
        case '+': return ok(toNum(a.value));
        case '~': return ok(~toNum(a.value));
        case 'typeof': {
          const v = a.value;
          return ok(Array.isArray(v) || v === null ? 'object' : typeof v);
        }
      }
      return NO;
    }
    case 'BinaryExpression': {
      if (node.left.type === 'PrivateName') return NO;
      const a = evalConst(node.left, opts);
      if (!a.ok) return NO;
      const b = evalConst(node.right, opts);
      if (!b.ok) return NO;
      return binary(node.operator, a.value, b.value);
    }
    case 'LogicalExpression': {
      const a = evalConst(node.left, opts);
      if (!a.ok) return NO;
      if (node.operator === '&&') return truthy(a.value) ? evalConst(node.right, opts) : a;
      if (node.operator === '||') return truthy(a.value) ? a : evalConst(node.right, opts);
      if (node.operator === '??') return a.value === null || a.value === undefined ? evalConst(node.right, opts) : a;
      return NO;
    }
    case 'ConditionalExpression': {
      const c = evalConst(node.test, opts);
      if (!c.ok) return NO;
      return evalConst(truthy(c.value) ? node.consequent : node.alternate, opts);
    }
    case 'SequenceExpression': {
      let last: Eval = NO;
      for (const e of node.expressions) { last = evalConst(e, opts); if (!last.ok) return NO; }
      return last;
    }
    case 'MemberExpression': {
      const obj = evalConst(node.object, opts);
      if (!obj.ok) return NO;
      let key: ConstVal;
      if (node.computed) {
        const k = evalConst(node.property, opts);
        if (!k.ok) return NO;
        key = k.value;
      } else if (node.property.type === 'Identifier') key = node.property.name;
      else return NO;
      const v = obj.value;
      if (typeof v === 'string' || Array.isArray(v)) {
        if (key === 'length') return ok(v.length);
        const idx = typeof key === 'number' ? key : typeof key === 'string' && /^\d+$/.test(key) ? Number(key) : NaN;
        if (Number.isInteger(idx)) return idx >= 0 && idx < v.length ? ok(v[idx]) : ok(undefined);
      }
      return NO;
    }
    case 'CallExpression': {
      const args: ConstVal[] = [];
      for (const a of node.arguments) {
        if (a.type === 'SpreadElement' || a.type === 'ArgumentPlaceholder') return NO;
        const e = evalConst(a, opts);
        if (!e.ok) return NO;
        args.push(e.value);
      }
      const callee = node.callee;
      if (callee.type === 'MemberExpression') {
        const name = !callee.computed && callee.property.type === 'Identifier'
          ? callee.property.name
          : callee.property.type === 'StringLiteral' ? callee.property.value : null;
        if (name !== null) {
          // String.fromCharCode with literal args is handled here too, so D4 can use it.
          if (callee.object.type === 'Identifier' && callee.object.name === 'String' && name === 'fromCharCode') {
            if (!args.every((a) => typeof a === 'number')) return NO;
            return ok(String.fromCharCode(...(args as number[])));
          }
          if (callee.object.type === 'Identifier' && callee.object.name === 'JSON' && name === 'stringify' &&
              args.length === 1 && (typeof args[0] === 'string' || typeof args[0] === 'number' || typeof args[0] === 'boolean')) {
            return ok(JSON.stringify(args[0]));
          }
          const recv = evalConst(callee.object, opts);
          if (recv.ok) return callMethod(recv.value, name, args);
        }
      }
      if (callee.type === 'Identifier') {
        if (callee.name === 'parseInt' && args.length >= 1) {
          return ok(parseInt(toStr(args[0]), args[1] === undefined ? undefined : toNum(args[1])));
        }
        if (callee.name === 'parseFloat' && args.length >= 1) return ok(parseFloat(toStr(args[0])));
        if (callee.name === 'String' && args.length === 1) return ok(toStr(args[0]));
        if (callee.name === 'Number' && args.length === 1) return ok(toNum(args[0]));
      }
      return opts.resolveCall ? opts.resolveCall(node, args) : NO;
    }
    default:
      return NO;
  }
}

/** Turn a constant into an AST literal, or null if it has no simple literal form. */
export function toLiteral(v: ConstVal): t.Expression | null {
  if (typeof v === 'string') return t.stringLiteral(v);
  if (typeof v === 'boolean') return t.booleanLiteral(v);
  if (v === null) return t.nullLiteral();
  if (typeof v === 'number') {
    if (Number.isNaN(v) || !Number.isFinite(v)) return null;
    if (v < 0 || Object.is(v, -0)) return t.unaryExpression('-', t.numericLiteral(-v));
    return t.numericLiteral(v);
  }
  return null;
}
