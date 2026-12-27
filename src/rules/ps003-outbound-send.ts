import type { Rule } from './types.js';
import { netHost, sendsToDiscord } from './net.js';
import { sendsOnlyFixedText } from '../flow.js';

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
      if (sendsToDiscord(c)) continue;
      const host = netHost(c);
      const fixed = sendsOnlyFixedText(c);
      ctx.emit(c.path, {
        severity: 'info',
        reason: `Sends ${fixed ? 'only fixed text' : 'data'} with ${c.api}${host ? ` to ${host}` : ' to a host built at run time'}`,
        tags: fixed ? ['fixed-text'] : [],
      });
    }
  },
};
