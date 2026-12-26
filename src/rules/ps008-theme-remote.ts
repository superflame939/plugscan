import type { Rule } from './types.js';
import { hostOf, hostMatches } from './util.js';

export const THEME_ALLOWLIST = ['fonts.googleapis.com', 'fonts.gstatic.com', '*.github.io', 'raw.githubusercontent.com', 'cdn.jsdelivr.net', 'cdn.discordapp.com', 'media.discordapp.net'];

/** Public image hosts. A theme author doesn't run them, so a url() picture there is info. @import is not. */
export const IMAGE_HOSTS = ['i.imgur.com', 'i.ibb.co', 'user-images.githubusercontent.com'];

export const ps008: Rule = {
  id: 'PS008',
  name: 'Theme loads remote content',
  capability: 'theme',
  alone: 'info or suspicious',
  appliesTo: 'css',
  description:
    '@import or url() in a CSS theme pointing at a remote host. Allowlisted hosts (Google Fonts, GitHub Pages and raw, jsDelivr, Discord CDN) are info, and so are url() pictures on public image hosts (Imgur, ImgBB, GitHub user images); anything else is suspicious.',
  runCss(ctx) {
    for (const r of ctx.refs) {
      const host = hostOf(r.url);
      if (!host) continue;
      const what = r.kind === 'import' ? '@import' : 'url()';
      if (hostMatches(host, THEME_ALLOWLIST)) {
        ctx.emitAt(r, { severity: 'info', reason: `${what} from allowlisted host ${host}` });
      } else if (r.kind === 'url' && IMAGE_HOSTS.includes(host)) {
        ctx.emitAt(r, { severity: 'info', reason: `url() from public image host ${host}` });
      } else {
        ctx.emitAt(r, { severity: 'suspicious', reason: `${what} from ${host}; the remote file can change after review and can log who loaded it` });
      }
    }
  },
};
