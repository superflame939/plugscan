import type * as t from '@babel/types';
import { traverse, type NodePath } from '../babel.js';
import type { Rule } from './types.js';
import { describe, propName, stringsIn } from './util.js';

const LOOKUPS = /(getModule|getByKeys|getByProps|findModuleByProps|findByProps|byKeys|byProps|getBulk|find|findModule|waitForModule)$/;
const FS_READS = /^mod:(fs|original-fs|fs\/promises)\.(readFile|readFileSync|readdir|readdirSync|createReadStream|opendir|opendirSync)$|^mod:(fs|original-fs)\.promises\.(readFile|readdir)$/;

export function tokenRegex(pattern: string): boolean {
  if (/mfa\\?\./.test(pattern)) return true;
  if (pattern.includes('dQw4w9WgXcQ')) return true;
  const a = /\{2[3-6](,\d*)?\}/.test(pattern);
  const b = /\{6(,\d*)?\}/.test(pattern);
  const c = /\{(2[5-9]|3\d|38)(,\d*)?\}/.test(pattern);
  return a && b && c;
}

export const ps001: Rule = {
  id: 'PS001',
  name: 'Token access',
  capability: 'source',
  alone: 'suspicious',
  appliesTo: 'js',
  description:
    'Reads the Discord auth token: a .getToken() call, a webpack lookup for the token store, localStorage reached through an iframe, file reads of Local Storage or leveldb, or a regex shaped like a Discord token.',
  runJs(ctx) {
    traverse(ctx.ast, {
      'CallExpression|OptionalCallExpression'(p) {
        const path = p as NodePath<t.CallExpression>;
        const callee = path.get('callee') as NodePath;
        const name = propName(callee.node);
        if (name === 'getToken') {
          ctx.emit(path, { severity: 'suspicious', reason: 'Calls getToken() on the Discord token store' });
          return;
        }
        const api = describe(callee);
        if (LOOKUPS.test(api)) {
          const args = path.node.arguments;
          if (args.some((a) => a.type === 'StringLiteral' && a.value === 'getToken')) {
            ctx.emit(path, { severity: 'suspicious', reason: 'Webpack lookup for the module that holds the auth token', tags: ['lookup'] });
            return;
          }
          for (const a of path.get('arguments') as NodePath[]) {
            if (!a.isFunction()) continue;
            let hit = false;
            a.traverse({
              'MemberExpression|OptionalMemberExpression'(m) { if (propName(m.node) === 'getToken') hit = true; },
            });
            if (hit) { ctx.emit(path, { severity: 'suspicious', reason: 'Webpack lookup for the module that holds the auth token', tags: ['lookup'] }); return; }
          }
        }
        if (FS_READS.test(api)) {
          const a0 = (path.get('arguments') as NodePath[])[0];
          if (a0 && stringsIn(a0).some((s) => /local storage|leveldb/i.test(s))) {
            ctx.emit(path, { severity: 'suspicious', reason: 'Reads Discord\'s Local Storage / leveldb files, where the token is stored' });
          }
        }
        if (name === 'getItem' && /localStorage/.test(api)) {
          const a = path.node.arguments[0];
          if (a && a.type === 'StringLiteral' && a.value.toLowerCase() === 'token') {
            ctx.emit(path, { severity: 'suspicious', reason: 'Reads the token from localStorage' });
          }
        }
      },
      'MemberExpression|OptionalMemberExpression'(p) {
        const path = p as NodePath<t.MemberExpression>;
        const name = propName(path.node);
        if (name === 'localStorage' && propName(path.node.object) === 'contentWindow') {
          ctx.emit(path, { severity: 'suspicious', reason: 'Reaches localStorage through an iframe\'s contentWindow (hidden-iframe token trick)' });
        }
        if (name === 'token' && /localStorage$/.test(describe(path.get('object') as NodePath))) {
          ctx.emit(path, { severity: 'suspicious', reason: 'Reads localStorage.token' });
        }
      },
      RegExpLiteral(path) {
        if (tokenRegex(path.node.pattern)) {
          ctx.emit(path, { severity: 'suspicious', reason: 'Regex shaped like a Discord token' });
        }
      },
      StringLiteral(path) {
        if (path.node.value.includes('dQw4w9WgXcQ:')) {
          ctx.emit(path, { severity: 'suspicious', reason: 'Prefix of Discord\'s encrypted token on disk (used by token stealers)' });
        }
      },
    });
  },
};
