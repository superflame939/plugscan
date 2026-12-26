import type { Rule } from './types.js';
import { hostOf, hostMatches } from './util.js';

export const THEME_ALLOWLIST = ['fonts.googleapis.com', 'fonts.gstatic.com', '*.github.io', 'raw.githubusercontent.com', 'cdn.discordapp.com'];

export const ps008: Rule = {
  id: 'PS008',
  name: 'Theme loads remote content',
  capability: 'theme',
  alone: 'info or suspicious',
  appliesTo: 'css',
  description:
    '@import or url() in a CSS theme pointing at a remote host. Allowlisted hosts (Google Fonts, GitHub Pages and raw, Discord CDN) are info; any other host is suspicious.',
  runCss(ctx) {
    for (const r of ctx.refs) {
      const host = hostOf(r.url);
      if (!host) continue;
      const what = r.kind === 'import' ? '@import' : 'url()';
      if (hostMatches(host, THEME_ALLOWLIST)) {
        ctx.emitAt(r, { severity: 'info', reason: `${what} from allowlisted host ${host}` });
      } else {
        ctx.emitAt(r, { severity: 'suspicious', reason: `${what} from ${host}; the remote file can change after review and can log who loaded it` });
      }
    }
  },
};
