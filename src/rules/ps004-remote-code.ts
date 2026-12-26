import type * as t from '@babel/types';
import { traverse, type NodePath } from '../babel.js';
import type { Rule } from './types.js';
import { reaches } from '../flow.js';
import { constString, describe, groupOf, propName, requiredModule } from './util.js';

const VM = /^mod:vm\.(runInThisContext|runInNewContext|runInContext|compileFunction|Script)$/;

/** Places where a string becomes running code. Constant strings were already unwrapped by D7. */
function execSink(path: NodePath): string | null {
  const n = path.node;
  if (n.type === 'CallExpression' || n.type === 'NewExpression' || n.type === 'OptionalCallExpression') {
    const callee = path.get('callee') as NodePath;
    const api = describe(callee);
    if ((api === 'eval' || api === 'window.eval' || api === 'globalThis.eval') && !path.scope.hasBinding('eval', true)) return 'eval';
    if ((api === 'Function' || api === 'window.Function') && !path.scope.hasBinding('Function', true)) return 'Function';
    if (VM.test(api)) return api.replace('mod:', '');
    if (propName(callee.node) === '_compile') return 'module._compile';
    if (requiredModule(n) === null && callee.isIdentifier({ name: 'require' }) && n.arguments.length > 0) {
      const a = (path.get('arguments') as NodePath[])[0];
      if (constString(a) === null) return 'require(<computed path>)';
    }
  }
  // eval / Function passed as a value, e.g. .then(eval)
  if (n.type === 'Identifier' && (n.name === 'eval' || n.name === 'Function') && path.listKey === 'arguments' &&
      !path.scope.hasBinding(n.name, true)) return `${n.name} as callback`;
  return null;
}

/** The expressions that a sink runs as code. */
function codeRun(sink: NodePath): NodePath[] {
  // download.then(eval): what runs is what the promise gives
  if (sink.isIdentifier()) return [sink.parentPath!.get('callee.object') as NodePath].filter((p) => p.node);
  return (sink.get('arguments') as NodePath[]).filter((p) => !p.isFunction());
}

export const ps004: Rule = {
  id: 'PS004',
  name: 'Remote code run',
  capability: 'exec',
  alone: 'dangerous',
  appliesTo: 'js',
  description:
    'A network response reaching eval, Function, new Function, vm.runIn*, module._compile, or require of a computed path, inside the same function or its callbacks, or in another function that the response is followed into. Includes messages from a WebSocket.',
  runJs(ctx) {
    const { remote } = ctx.facts;
    if (remote.size === 0) return;
    const netByGroup = new Map<t.Node | 'program', NodePath>();
    for (const c of ctx.facts.net) {
      const g = groupOf(c.path);
      if (!netByGroup.has(g)) netByGroup.set(g, c.path);
    }
    traverse(ctx.ast, {
      enter(path) {
        const sink = execSink(path);
        if (!sink) return;
        if (codeRun(path).some((p) => reaches(p, remote))) {
          ctx.emit(path, { severity: 'dangerous', reason: `Downloaded data reaches ${sink}` });
        } else if (netByGroup.has(groupOf(path))) {
          ctx.emit(path, { severity: 'dangerous', reason: `Downloaded data can reach ${sink} in the same function or callback chain` });
        }
      },
    });
  },
};
