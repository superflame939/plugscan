import { traverse } from '../babel.js';
import type { Rule } from './types.js';

const HEXNAME = /^_0x[0-9a-f]{4,}$/i;

export const ps007: Rule = {
  id: 'PS007',
  name: 'Obfuscation left or found',
  capability: 'obf',
  alone: 'suspicious',
  appliesTo: 'js',
  description:
    'A string table (resolved or not), _0x-style names on more than 30% of identifiers, any unresolved spot, or code that only appeared through eval/Function unwrapping.',
  runJs(ctx) {
    const d = ctx.deob;
    if (d) {
      for (const tbl of d.stringTables) {
        ctx.emit(null, {
          severity: 'suspicious',
          reason: tbl.resolved ? `obfuscator.io-style string table ${tbl.name} (unpacked)` : `string table ${tbl.name} could not be unpacked: ${tbl.reason ?? 'unknown'}`,
        }, { line: tbl.line, column: tbl.column });
      }
      const unres = d.unresolved.filter((u) => !u.reason.startsWith('string table'));
      for (const u of unres.slice(0, 20)) ctx.emit(null, { severity: 'suspicious', reason: `unresolved: ${u.reason}` }, u);
      if (unres.length > 20) ctx.emit(null, { severity: 'suspicious', reason: `${unres.length - 20} more unresolved spots` }, unres[20]);
      // A lone require() written out in plain sight hides nothing, and the other rules see the module.
      const plain = (x: { bareRequire?: string }) => !!x.bareRequire && ctx.originalSource.includes(x.bareRequire);
      for (const e of d.evalSites.filter((x) => !x.trivial && !plain(x)).slice(0, 20)) {
        ctx.emit(null, { severity: 'suspicious', reason: `code hidden inside eval/Function (layer ${e.layer})` }, e);
      }
    }
    const names = new Set<string>();
    let firstHex: { line: number; column: number } | null = null;
    traverse(ctx.ast, {
      Scopable(path) {
        for (const name of Object.keys(path.scope.bindings)) {
          if (names.has(name)) continue;
          names.add(name);
          if (!firstHex && HEXNAME.test(name)) {
            const loc = path.scope.bindings[name].identifier.loc;
            firstHex = { line: loc?.start.line ?? 0, column: loc?.start.column ?? 0 };
          }
        }
      },
    });
    const hex = [...names].filter((n) => HEXNAME.test(n)).length;
    if (names.size >= 10 && hex / names.size > 0.3) {
      ctx.emit(null, { severity: 'suspicious', reason: `${Math.round((100 * hex) / names.size)}% of identifiers use _0x-style names` }, firstHex ?? { line: 1, column: 0 });
    }
  },
};
