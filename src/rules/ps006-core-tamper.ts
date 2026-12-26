import type { NodePath } from '../babel.js';
import type { Rule } from './types.js';
import { stringsIn } from './util.js';

const CORE = [
  /discord_desktop_core/i,
  /app\.asar/i,
  /^resources$|[\\/]resources([\\/]|$)/i,
  /AppData[\\/]+Local[\\/]+Discord/i,
  /discord(canary|ptb|development)?[\\/]+app-\d/i,
  /Discord(\s?(Canary|PTB))?\.app/i,
  /^\.resourcesPath$/,
];
const SELF_UPDATE = [/\.plugin\.js$/i, /^\.folder$/, /^#__dirname$/, /^#__filename$/, /[\\/]plugins([\\/]|$)/i];

/** Which arguments of each fs write method are destination paths. */
export function destArgs(method: string): number[] {
  if (/^(rename|copyFile|cp|symlink|link)/.test(method)) return [1];
  return [0];
}

export const ps006: Rule = {
  id: 'PS006',
  name: 'Discord core tamper',
  capability: 'persist',
  alone: 'dangerous',
  appliesTo: 'js',
  description:
    "fs writes, renames or deletes on paths containing discord_desktop_core, app.asar, resources or Discord's install folder. Writes to the plugins folder after a download are reported as a self-update (info).",
  runJs(ctx) {
    for (const w of ctx.facts.fsWrites) {
      const method = (w.node as { __method?: string }).__method ?? '';
      const args = w.get('arguments') as NodePath[];
      const idx = method.startsWith('rename') ? [0, 1] : destArgs(method);
      const strs = idx.flatMap((i) => (args[i] ? stringsIn(args[i]) : []));
      if (strs.some((s) => CORE.some((re) => re.test(s)))) {
        ctx.emit(w, { severity: 'dangerous', reason: `fs.${method} on a Discord core path (discord_desktop_core, app.asar or resources)` });
        continue;
      }
      if (ctx.facts.net.length > 0 && strs.some((s) => SELF_UPDATE.some((re) => re.test(s)))) {
        ctx.emit(w, { severity: 'info', reason: 'self-update: writes into the plugins folder after a download', tags: ['self-update'] });
      }
    }
  },
};
