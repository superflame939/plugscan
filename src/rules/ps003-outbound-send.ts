import type { Rule } from './types.js';
import { DISCORD_HOSTS, hostMatches } from './util.js';
import { netHost } from './net.js';

export const ps003: Rule = {
  id: 'PS003',
  name: 'Outbound data send',
  capability: 'sink',
  alone: 'info',
  appliesTo: 'js',
  description:
    'fetch, XMLHttpRequest, BdApi.Net.fetch, https.request, navigator.sendBeacon or WebSocket.send that sends a body or a built query string to a host other than Discord.',
  runJs(ctx) {
    for (const c of ctx.facts.net) {
      if (!c.hasBody && !c.urlHasDynamicQuery) continue;
      const host = netHost(c);
      if (host && hostMatches(host, DISCORD_HOSTS)) continue;
      ctx.emit(c.path, {
        severity: 'info',
        reason: `Sends data with ${c.api}${host ? ` to ${host}` : ' to a host built at run time'}`,
      });
    }
  },
};
