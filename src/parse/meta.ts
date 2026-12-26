import type { PluginMeta } from '../types.js';

const FIELDS = ['name', 'author', 'version', 'source', 'updateUrl', 'description'] as const;

/** Read the leading /** ... *\/ JSDoc header that BetterDiscord plugins and themes carry. */
export function parseMeta(text: string): PluginMeta | null {
  const m = /^\uFEFF?\s*\/\*\*([\s\S]*?)\*\//.exec(text);
  if (!m) return null;
  const body = m[1];
  const meta: Record<string, string> = {};
  for (const line of body.split(/\r?\n/)) {
    const lm = /^\s*\*?\s*@(\w+)\s+(.*?)\s*$/.exec(line);
    if (lm && (FIELDS as readonly string[]).includes(lm[1])) meta[lm[1]] = lm[2].slice(0, 300);
  }
  if (!meta.name) return null;
  const out: PluginMeta = {};
  for (const k of ['name', 'author', 'version', 'source', 'updateUrl'] as const) if (meta[k]) out[k] = meta[k];
  return out;
}
