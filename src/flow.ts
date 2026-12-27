// Follows values through the cleaned code, to tell whether something read in one place (the token,
// a download) is what ends up in another (a request, eval). It walks backwards from the end point:
// through variables, object fields, arguments, return values and callbacks, across functions.
//
// It reads the syntax tree only. It can miss a link, for example through a computed property or a
// class instance, so "no link found" is never treated as proof that there is none.
import type * as t from '@babel/types';
import type { NodePath } from './babel.js';
import type { NetCall } from './rules/net.js';
import { propName } from './rules/util.js';

const MAX_STEPS = 20_000;

/** Calls that put their arguments into the object they are called on. */
const FILLS = new Set(['push', 'unshift', 'splice', 'append', 'set', 'add']);
/** Calls that answer a question about a value rather than passing it on. */
const ASKS = new Set(['includes', 'indexOf', 'lastIndexOf', 'test', 'startsWith', 'endsWith', 'has', 'hasOwnProperty', 'some', 'every', 'isArray', 'localeCompare', 'search']);
/** With a function as first argument, these give back what that function returns. */
const MAPS = new Set(['then', 'map', 'flatMap', 'reduce']);
const PASSES_ON = new Set(['+', '-', '*', '/', '%', '**', '|', '&', '^', '<<', '>>', '>>>']);

type Fn = NodePath<t.Function>;
type Container = NodePath<t.ClassBody> | NodePath<t.ObjectExpression>;

const list = (p: NodePath, key: string): NodePath[] => {
  const g = p.get(key) as unknown as NodePath | NodePath[];
  return (Array.isArray(g) ? g : [g]).filter((x) => !!x.node);
};
const isCall = (p: NodePath | null | undefined): p is NodePath<t.CallExpression> =>
  !!p && (p.isCallExpression() || p.isOptionalCallExpression());
const isMember = (p: NodePath | null | undefined): p is NodePath<t.MemberExpression> =>
  !!p && (p.isMemberExpression() || p.isOptionalMemberExpression());
const isThisField = (p: NodePath): boolean => isMember(p) && p.node.object.type === 'ThisExpression';

/** The first of `sources` whose value can end up in the expression at `start`, or null. */
export function reaches(start: NodePath, sources: ReadonlySet<t.Node>, stops?: ReadonlySet<t.Node>): t.Node | null {
  if (!sources.size) return null;
  const seen = new Set<t.Node>();
  const todo: NodePath[] = [start];
  for (let i = 0; i < todo.length && i < MAX_STEPS; i++) {
    const p = todo[i];
    if (!p.node || seen.has(p.node)) continue;
    seen.add(p.node);
    if (sources.has(p.node)) return p.node;
    if (stops?.has(p.node)) continue;
    todo.push(...origins(p, sources));
  }
  return null;
}

/** The expressions a value is made from, one step back. */
function origins(p: NodePath, sources: ReadonlySet<t.Node>): NodePath[] {
  const n = p.node;
  switch (n.type) {
    case 'Identifier': return variableOrigins(p, sources);
    case 'MemberExpression': case 'OptionalMemberExpression': return memberOrigins(p);
    case 'CallExpression': case 'OptionalCallExpression': return callOrigins(p as NodePath<t.CallExpression>);
    case 'NewExpression': {
      const args = list(p, 'arguments');
      if (n.callee.type === 'Identifier' && n.callee.name === 'Promise' && args[0]?.isFunction()) return calledWith(args[0] as Fn, 0, 0);
      return args.filter((a) => !a.isFunction());
    }
    case 'AwaitExpression': case 'YieldExpression': case 'SpreadElement': return list(p, 'argument');
    case 'UnaryExpression': return n.operator === '-' || n.operator === '+' || n.operator === '~' ? list(p, 'argument') : [];
    case 'BinaryExpression': return PASSES_ON.has(n.operator) ? [...list(p, 'left'), ...list(p, 'right')] : [];
    case 'LogicalExpression': return [...list(p, 'left'), ...list(p, 'right')];
    case 'ConditionalExpression': return [...list(p, 'consequent'), ...list(p, 'alternate')];
    case 'AssignmentExpression': return [...(n.operator === '=' ? [] : list(p, 'left')), ...list(p, 'right')];
    case 'SequenceExpression': return list(p, 'expressions').slice(-1);
    case 'ParenthesizedExpression': return list(p, 'expression');
    case 'TemplateLiteral': return list(p, 'expressions');
    case 'TaggedTemplateExpression': return list(p, 'quasi');
    case 'ArrayExpression': return list(p, 'elements');
    case 'ObjectExpression': return list(p, 'properties').flatMap((x) => (x.isObjectProperty() ? list(x, 'value') : x.isSpreadElement() ? [x] : []));
    default: return [];
  }
}

/** What is put into a variable or field at one place it is mentioned: `x = v`, `x.a = v`, `x.push(v)`. */
function putInto(ref: NodePath): NodePath[] {
  const pp = ref.parentPath;
  if (pp?.isAssignmentExpression() && ref.key === 'left') return list(pp, 'right');
  if (isCall(pp) && ref.key === 0 && ref.listKey === 'arguments' && isMember(pp.get('callee') as NodePath) && propName(pp.node.callee) === 'assign') {
    return list(pp, 'arguments').slice(1);
  }
  let top = ref;
  let method: string | null = null;
  while (isMember(top.parentPath) && top.key === 'object') {
    top = top.parentPath;
    method = propName(top.node);
  }
  if (top === ref) return [];
  const use = top.parentPath;
  if (use?.isAssignmentExpression() && top.key === 'left') return list(use, 'right');
  if (isCall(use) && top.key === 'callee' && method !== null && FILLS.has(method)) return list(use, 'arguments').filter((a) => !a.isFunction());
  return [];
}

function variableOrigins(p: NodePath, sources: ReadonlySet<t.Node>): NodePath[] {
  const b = p.scope.getBinding((p.node as t.Identifier).name);
  if (!b) return [];
  const out: NodePath[] = [];
  const declared = (d: NodePath) => {
    if (d.isVariableDeclarator()) {
      out.push(...list(d, 'init'));
      const loop = d.parentPath?.parentPath;
      if (loop && (loop.isForOfStatement() || loop.isForInStatement()) && d.parentPath?.key === 'left') out.push(...list(loop, 'right'));
    } else if (d.isAssignmentExpression()) out.push(...list(d, 'right'));
    else if (d.isForOfStatement() || d.isForInStatement()) out.push(...list(d, 'right'));
  };
  if (b.kind === 'param') {
    const fn = b.path.parentPath;
    if (fn?.isFunction() && b.path.listKey === 'params') {
      if (b.path.isAssignmentPattern()) out.push(...list(b.path, 'right'));
      out.push(...paramOrigins(fn as Fn, b.path.key as number, b.path.isRestElement(), sources));
    }
  } else declared(b.path);
  for (const v of b.constantViolations) declared(v);
  for (const r of b.referencePaths) out.push(...putInto(r));
  return out;
}

function memberOrigins(p: NodePath): NodePath[] {
  const name = propName(p.node);
  if (name === 'length') return [];
  const obj = p.get('object') as NodePath;
  if (obj.isThisExpression()) {
    const c = thisContainer(p);
    return c && name !== null ? [...members(c, name).flatMap(valueOf), ...fieldRefs(c, name).flatMap(putInto)] : [];
  }
  if (name !== null && obj.isIdentifier()) {
    const c = namedContainer(obj);
    if (c) {
      const own = members(c, name);
      const puts = (obj.scope.getBinding(obj.node.name)?.referencePaths ?? [])
        .filter((r) => isMember(r.parentPath) && r.key === 'object' && propName(r.parentPath.node) === name)
        .flatMap((r) => putInto(r));
      if (own.length || puts.length) return [...own.flatMap(valueOf), ...puts, ...fieldRefs(c, name).flatMap(putInto)];
    }
  }
  return [obj];
}

function valueOf(m: NodePath): NodePath[] {
  if (!m.isFunction()) return [m];
  return (m.isClassMethod() || m.isObjectMethod()) && m.node.kind === 'get' ? returnsOf(m as Fn) : [];
}

function callOrigins(p: NodePath<t.CallExpression>): NodePath[] {
  const callee = p.get('callee') as NodePath;
  const fn = localFunction(callee);
  if (fn) return returnsOf(fn);
  const name = propName(callee.node);
  if (name !== null && ASKS.has(name)) return [];
  const out: NodePath[] = [];
  const first = list(p, 'arguments')[0];
  const mapped = name !== null && MAPS.has(name) && !!first && localFunction(first) !== null;
  if (isMember(callee) && !mapped) out.push(callee.get('object') as NodePath);
  if (callee.isIdentifier()) out.push(callee); // const { getToken } = store; getToken()
  for (const a of list(p, 'arguments')) {
    if (a.isFunction()) out.push(...returnsOf(a as Fn));
    else out.push(a, ...namedReturns(a));
  }
  return out;
}

/** For a function passed by name, as in `.then(toText)`: what it returns. */
function namedReturns(a: NodePath): NodePath[] {
  const fn = a.isIdentifier() || isMember(a) ? localFunction(a) : null;
  return fn ? returnsOf(fn) : [];
}

function returnsOf(fn: Fn): NodePath[] {
  const body = fn.get('body') as NodePath;
  if (!body.isBlockStatement()) return [body];
  const out: NodePath[] = [];
  body.traverse({
    Function: { enter(f) { f.skip(); } },
    ReturnStatement(r) { out.push(...list(r, 'argument')); },
  });
  return out;
}

/** The function a callee stands for, when it is defined in this file. */
function localFunction(callee: NodePath): Fn | null {
  if (callee.isFunction()) return callee as Fn;
  if (callee.isIdentifier()) {
    const b = callee.scope.getBinding(callee.node.name);
    if (!b || !b.constant) return null;
    if (b.path.isFunctionDeclaration()) return b.path as Fn;
    const init = b.path.isVariableDeclarator() ? (b.path.get('init') as NodePath) : null;
    return init?.node && init.isFunction() ? (init as Fn) : null;
  }
  if (!isMember(callee)) return null;
  const name = propName(callee.node);
  const obj = callee.get('object') as NodePath;
  const c = obj.isThisExpression() ? thisContainer(callee) : obj.isIdentifier() ? namedContainer(obj) : null;
  const m = c && name !== null ? members(c, name) : [];
  return m.length === 1 && m[0].isFunction() ? (m[0] as Fn) : null;
}

/** The class body or object literal that `this` refers to at a place in the code. */
function thisContainer(p: NodePath): Container | null {
  let from: NodePath = p;
  for (;;) {
    const owner = from.findParent((x) => x.isFunction() || x.isClassProperty() || x.isClassBody());
    if (!owner) return null;
    if (owner.isClassProperty()) return owner.parentPath as Container;
    if (owner.isClassBody()) return owner as Container;
    if (owner.isClassMethod() || owner.isObjectMethod()) return owner.parentPath as Container;
    if (owner.isArrowFunctionExpression()) { from = owner; continue; }
    const pp = owner.parentPath;
    return pp && (pp.isObjectProperty() || pp.isClassProperty()) ? (pp.parentPath as Container) : null;
  }
}

/** For a name bound to an object literal or a class: that object or class body. */
function namedContainer(id: NodePath<t.Identifier>): Container | null {
  const b = id.scope.getBinding(id.node.name);
  if (!b || !b.constant) return null;
  if (b.path.isClassDeclaration()) return b.path.get('body') as Container;
  if (!b.path.isVariableDeclarator() || b.path.node.id.type !== 'Identifier') return null;
  const init = b.path.get('init') as NodePath;
  if (!init.node) return null;
  if (init.isClassExpression()) return init.get('body') as Container;
  return init.isObjectExpression() && !init.node.properties.some((x) => x.type === 'SpreadElement') ? (init as Container) : null;
}

const keyName = (k: t.Node): string | null => (k.type === 'Identifier' ? k.name : k.type === 'StringLiteral' ? k.value : null);

/** Methods (as functions) and field values called `name` in a class body or object literal. */
function members(c: Container, name: string): NodePath[] {
  const out: NodePath[] = [];
  for (const m of list(c, c.isClassBody() ? 'body' : 'properties')) {
    if (m.isClassMethod() || m.isObjectMethod()) {
      if (!m.node.computed && keyName(m.node.key) === name) out.push(m);
    } else if (m.isClassProperty() || m.isObjectProperty()) {
      if (!m.node.computed && keyName(m.node.key) === name) out.push(...list(m, 'value'));
    }
  }
  return out;
}

const refIndex = new WeakMap<t.Node, Map<string, NodePath[]>>();

/** Every `this.name` that refers to this class or object. */
function fieldRefs(c: Container, name: string): NodePath[] {
  let index = refIndex.get(c.node);
  if (!index) {
    index = new Map();
    const all = index;
    (c as NodePath).traverse({
      'MemberExpression|OptionalMemberExpression'(m) {
        if (!isThisField(m)) return;
        const k = propName(m.node);
        if (k === null || thisContainer(m)?.node !== c.node) return;
        const at = all.get(k);
        if (at) at.push(m); else all.set(k, [m]);
      },
    });
    refIndex.set(c.node, index);
  }
  return index.get(name) ?? [];
}

/** Every expression that stands for this function. */
function mentions(fn: Fn): NodePath[] {
  const named = (p: NodePath, name: string): NodePath[] => p.scope.getBinding(name)?.referencePaths ?? [];
  if (fn.isFunctionDeclaration()) return fn.node.id && fn.parentPath ? named(fn.parentPath, fn.node.id.name) : [];
  let owner: NodePath | null = null;
  let key: t.Node | null = null;
  const pp = fn.parentPath;
  if (fn.isClassMethod() || fn.isObjectMethod()) { owner = pp; key = fn.node.computed ? null : fn.node.key; }
  else if (pp && (pp.isObjectProperty() || pp.isClassProperty())) { owner = pp.parentPath; key = pp.node.computed ? null : pp.node.key; }
  else if (pp?.isVariableDeclarator() && pp.node.id.type === 'Identifier') return named(pp, pp.node.id.name);
  else return [fn];
  const name = key ? keyName(key) : null;
  if (!owner || name === null || !(owner.isClassBody() || owner.isObjectExpression())) return [];
  const out = [...fieldRefs(owner as Container, name)];
  // const Api = { send(x) {} }; Api.send(1)
  const holder = owner.isClassBody() ? owner.parentPath : owner;
  const decl = holder?.parentPath;
  const id = holder?.isClassDeclaration() ? holder.node.id?.name
    : decl?.isVariableDeclarator() && decl.node.id.type === 'Identifier' ? decl.node.id.name : null;
  if (id && holder) {
    for (const r of named(holder, id)) if (isMember(r.parentPath) && r.key === 'object' && propName(r.parentPath.node) === name) out.push(r.parentPath);
  }
  return out;
}

const argAt = (call: NodePath, i: number, rest = false): NodePath[] => {
  const args = list(call, 'arguments');
  const spread = args.findIndex((a) => a.isSpreadElement());
  if (spread >= 0 && spread <= i) return [args[spread]];
  return rest ? args.slice(i) : args.slice(i, i + 1);
};

/** Argument `j` of every call that `fn` makes to its own parameter `i`, as in `new Promise(done => done(x))`. */
function calledWith(fn: Fn, i: number, j: number): NodePath[] {
  const param = list(fn, 'params')[i];
  if (!param?.isIdentifier()) return [];
  const refs = fn.scope.getBinding(param.node.name)?.referencePaths ?? [];
  return refs.flatMap((r) => (isCall(r.parentPath) && r.key === 'callee' ? argAt(r.parentPath, j) : []));
}

/** What a function's parameter can hold: arguments at its calls, or what a callback is handed. */
function paramOrigins(fn: Fn, i: number, rest: boolean, sources: ReadonlySet<t.Node>): NodePath[] {
  const out: NodePath[] = [];
  for (const m of mentions(fn)) {
    let use: NodePath = m;
    // this.handle.bind(this)
    if (isMember(use.parentPath) && use.key === 'object' && propName(use.parentPath.node) === 'bind' && isCall(use.parentPath.parentPath)) use = use.parentPath.parentPath;
    const pp = use.parentPath;
    if (!pp) continue;
    if ((isCall(pp) || pp.isNewExpression()) && use.key === 'callee') out.push(...argAt(pp, i, rest));
    else if (isCall(pp) && use.listKey === 'arguments') {
      const callee = pp.get('callee') as NodePath;
      const target = localFunction(callee);
      if (target) out.push(...calledWith(target, use.key as number, i));
      else {
        // promise.then(x => ...), list.map(x => ...), https.get(url, res => ...), fs.readFile(p, (e, d) => ...)
        if (sources.has(pp.node)) out.push(pp);
        else if (isMember(callee)) out.push(callee.get('object') as NodePath);
      }
    } else if (pp.isAssignmentExpression() && use.key === 'right' && /^on[a-z]+$/.test(propName(pp.node.left) ?? '')) {
      out.push(pp.get('left.object') as NodePath); // socket.onmessage = e => ...
    }
  }
  return out;
}

/** The object `x` in `x.send(...)`: where it is made, and the arguments of its other calls. */
function carrier(call: NodePath): { made: NodePath; calls: Array<{ name: string; args: NodePath[] }>; contained: boolean } | null {
  const callee = call.get('callee') as NodePath;
  const obj = isMember(callee) ? (callee.get('object') as NodePath) : null;
  if (!obj?.isIdentifier()) return null;
  const b = obj.scope.getBinding(obj.node.name);
  if (!b?.path.isVariableDeclarator()) return null;
  const calls: Array<{ name: string; args: NodePath[] }> = [];
  let contained = b.constant;
  for (const r of b.referencePaths) {
    const m = r.parentPath;
    if (!isMember(m) || r.key !== 'object') { contained = false; continue; }
    const name = propName(m.node);
    if (name === null) contained = false;
    else if (isCall(m.parentPath) && m.key === 'callee') calls.push({ name, args: list(m.parentPath, 'arguments') });
  }
  return { made: b.path.get('init') as NodePath, calls, contained };
}

/** Every expression whose value leaves with a request: address, headers and body. */
export function sentWith(c: NetCall): NodePath[] {
  const out = list(c.path, 'arguments');
  if (c.api === 'XMLHttpRequest.send' || c.api === 'WebSocket.send') {
    const x = carrier(c.path);
    if (x) {
      out.push(...list(x.made, 'arguments'));
      for (const k of x.calls) if (k.name === 'open' || k.name === 'setRequestHeader') out.push(...k.args);
    }
  } else if (c.api.startsWith('mod:')) {
    // const req = https.request(...); req.write(data); req.end(data)
    const pp = c.path.parentPath;
    if (pp?.isVariableDeclarator() && pp.node.id.type === 'Identifier') {
      for (const r of pp.scope.getBinding(pp.node.id.name)?.referencePaths ?? []) {
        const m = r.parentPath;
        if (isMember(m) && r.key === 'object' && isCall(m.parentPath) && m.key === 'callee' && /^(write|end|send|setHeader)$/.test(propName(m.node) ?? '')) {
          out.push(...list(m.parentPath, 'arguments'));
        }
      }
    } else if (isMember(pp) && isCall(pp.parentPath) && /^(write|end|send)$/.test(propName(pp.node) ?? '')) out.push(...list(pp.parentPath, 'arguments'));
  }
  return out.filter((a) => !a.isFunction());
}

/** True only for values written out in the file: text, numbers, and plain objects made of them. */
function isFixed(p: NodePath, depth = 0): boolean {
  const n = p.node;
  if (depth > 20) return false;
  const all = (ps: NodePath[]) => ps.every((x) => isFixed(x, depth + 1));
  switch (n.type) {
    case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': return true;
    case 'TemplateLiteral': return all(list(p, 'expressions'));
    case 'UnaryExpression': return n.operator !== 'delete' && all(list(p, 'argument'));
    case 'BinaryExpression': case 'LogicalExpression': return all([...list(p, 'left'), ...list(p, 'right')]);
    case 'ConditionalExpression': return all([...list(p, 'test'), ...list(p, 'consequent'), ...list(p, 'alternate')]);
    case 'ArrayExpression': return all(list(p, 'elements'));
    case 'ObjectExpression': return list(p, 'properties').every((x) => x.isObjectProperty() && !x.node.computed && all(list(x, 'value')));
    case 'Identifier': {
      const b = p.scope.getBinding(n.name);
      if (!b) return n.name === 'undefined';
      if (!b.constant || !b.path.isVariableDeclarator() || b.path.node.id.type !== 'Identifier') return false;
      const init = b.path.get('init') as NodePath;
      // Objects and arrays can be changed after they are made, so only plain values count here.
      return !!init.node && !init.isObjectExpression() && !init.isArrayExpression() && !init.isLogicalExpression() && !init.isConditionalExpression() && isFixed(init, depth + 1);
    }
    case 'CallExpression': {
      const c = n.callee;
      return c.type === 'MemberExpression' && c.object.type === 'Identifier' && c.object.name === 'JSON' && propName(c) === 'stringify' &&
        !p.scope.hasBinding('JSON', true) && all(list(p, 'arguments'));
    }
    default: return false;
  }
}

/** Built-ins that the cleanup folds by name. A file with its own version of one could make them say anything. */
const FOLDED = ['JSON', 'String', 'Number', 'parseInt', 'parseFloat', 'atob', 'decodeURIComponent', 'Buffer'];

/** A request where the address, headers and body are all written out in the file, so what the plugin read isn't in it. */
export function sendsOnlyFixedText(c: NetCall): boolean {
  if (c.api.startsWith('mod:') || /^(axios|\$|jQuery)\./.test(c.api)) return false; // body may be added later
  if (FOLDED.some((name) => c.path.scope.hasBinding(name, true))) return false;
  if (c.api === 'XMLHttpRequest.send' || c.api === 'WebSocket.send') {
    const x = carrier(c.path);
    if (!x || !x.contained) return false;
  }
  return list(c.path, 'arguments').every((a) => !a.isFunction()) && sentWith(c).every((a) => isFixed(a));
}
