import type * as t from '@babel/types';
import { traverse, type NodePath } from '../babel.js';
import type { Rule } from './types.js';
import { constString, describe, propName, requiredModule } from './util.js';

const CP_FNS = /^mod:child_process\.(exec|execSync|spawn|spawnSync|fork|execFile|execFileSync)$/;

export const ps005: Rule = {
  id: 'PS005',
  name: 'Shell or process launch',
  capability: 'exec',
  alone: 'suspicious',
  appliesTo: 'js',
  description:
    "Loads child_process and runs exec, execSync, spawn or fork; process.binding('spawn_sync'); shell.openPath on a file when the plugin also writes files.",
  runJs(ctx) {
    let calls = 0;
    const requires: NodePath[] = [];
    traverse(ctx.ast, {
      'CallExpression|OptionalCallExpression'(p) {
        const path = p as NodePath<t.CallExpression>;
        if (requiredModule(path.node) === 'child_process') { requires.push(path); return; }
        const callee = path.get('callee') as NodePath;
        const api = describe(callee);
        if (CP_FNS.test(api)) {
          calls++;
          ctx.emit(path, { severity: 'suspicious', reason: `Runs a process with child_process.${api.split('.').pop()}` });
          return;
        }
        const name = propName(callee.node);
        if ((name === 'binding' || name === '_linkedBinding') && /^process$/.test(describe(callee.get('object') as NodePath))) {
          const a = (path.get('arguments') as NodePath[])[0];
          if (a && /spawn_sync|process_wrap/.test(constString(a) ?? '')) {
            calls++;
            ctx.emit(path, { severity: 'suspicious', reason: 'Uses an internal process binding to spawn processes' });
          }
          return;
        }
        if ((name === 'openPath' || name === 'openItem') && /shell$/.test(describe(callee.get('object') as NodePath)) && ctx.facts.fsWrites.length > 0) {
          const a = (path.get('arguments') as NodePath[])[0];
          const lit = a ? constString(a) : null;
          if (!lit || !/^https?:/i.test(lit)) {
            calls++;
            ctx.emit(path, { severity: 'suspicious', reason: `shell.${name} on a path, in a plugin that also writes files` });
          }
        }
      },
    });
    if (calls === 0) for (const r of requires) ctx.emit(r, { severity: 'suspicious', reason: 'Loads child_process' });
  },
};
