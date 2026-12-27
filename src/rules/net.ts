import type * as t from '@babel/types';
import type { NodePath } from '../babel.js';
import { constString, describe, propName, hostMatches, hostOf, DISCORD_HOSTS } from './util.js';

export interface NetCall {
  path: NodePath;
  api: string;
  url: string | null; // constant URL if known
  urlDynamic: boolean; // URL built at run time
  urlHasDynamicQuery: boolean;
  hasBody: boolean;
  method: string | null;
}

function objProp(obj: t.Node | undefined, name: string): t.Node | null {
  if (!obj || obj.type !== 'ObjectExpression') return null;
  for (const p of obj.properties) {
    if (p.type !== 'ObjectProperty') continue;
    const k = p.key.type === 'Identifier' ? p.key.name : p.key.type === 'StringLiteral' ? p.key.value : null;
    if (k === name) return p.value;
  }
  return null;
}

function urlInfo(p: NodePath | undefined): { url: string | null; dynamic: boolean; dynQuery: boolean } {
  if (!p || !p.node) return { url: null, dynamic: true, dynQuery: false };
  const c = constString(p);
  if (c !== null) return { url: c, dynamic: false, dynQuery: false };
  // Leading literal part of a concatenation or template, to learn the host.
  let lead: string | null = null;
  let n: t.Node = p.node;
  while (n.type === 'BinaryExpression' && n.operator === '+') n = n.left;
  if (n.type === 'StringLiteral') lead = n.value;
  if (p.node.type === 'TemplateLiteral') lead = p.node.quasis[0]?.value.cooked ?? null;
  const all = [] as string[];
  p.traverse({ StringLiteral(s) { all.push(s.node.value); }, TemplateElement(s) { all.push(s.node.value.cooked ?? ''); } });
  const dynQuery = all.some((s) => /[?&][\w-]*=?$/.test(s) || /[?&][\w-]+=/.test(s));
  return { url: lead, dynamic: true, dynQuery };
}

/** The options object of a request: written in place, or kept in a variable first. */
function optionsOf(p: NodePath | undefined): { node: t.Node | undefined; setLater: string[] } {
  if (!p?.isIdentifier()) return { node: p?.node, setLater: [] };
  const b = p.scope.getBinding(p.node.name);
  const init = b?.path.isVariableDeclarator() ? (b.path.node as t.VariableDeclarator).init : null;
  const setLater: string[] = [];
  for (const r of b?.referencePaths ?? []) {
    const m = r.parentPath;
    if (m?.isMemberExpression() && r.key === 'object' && m.key === 'left' && m.parentPath.isAssignmentExpression()) setLater.push(propName(m.node) ?? '');
  }
  return { node: init ?? undefined, setLater };
}

const FETCH_APIS = /^(fetch|window\.fetch|globalThis\.fetch|self\.fetch|BdApi\.Net\.fetch|BdApi\.fetch)$/;

/** Recognise a network call and what it sends. */
export function netCall(path: NodePath<t.CallExpression | t.OptionalCallExpression>): NetCall | null {
  const callee = path.get('callee') as NodePath;
  const api = describe(callee);
  const args = path.get('arguments') as NodePath[];
  const prop = propName(callee.node);

  if (FETCH_APIS.test(api)) {
    const u = urlInfo(args[0]);
    const { node: opts, setLater } = optionsOf(args[1]);
    const method = objProp(opts, 'method');
    const m = method && method.type === 'StringLiteral' ? method.value.toUpperCase() : null;
    const hasBody = !!objProp(opts, 'body') || setLater.includes('body') || (m !== null && !['GET', 'HEAD'].includes(m));
    return { path, api, url: u.url, urlDynamic: u.dynamic, urlHasDynamicQuery: u.dynQuery, hasBody, method: m };
  }
  if (api === 'navigator.sendBeacon' || api === 'window.navigator.sendBeacon') {
    const u = urlInfo(args[0]);
    return { path, api, url: u.url, urlDynamic: u.dynamic, urlHasDynamicQuery: u.dynQuery, hasBody: true, method: 'POST' };
  }
  if (/^mod:(https?|request|axios|got|node-fetch|needle|superagent)(\.|$)/.test(api) || /^(axios|\$|jQuery)\.(get|post|put|patch|ajax|request)$/.test(api) || /^mod:(https?)\.(request|get)$/.test(api)) {
    const lower = (prop ?? '').toLowerCase();
    const u = urlInfo(args[0]?.isObjectExpression() ? undefined : args[0]);
    let host: string | null = u.url;
    let method: string | null = ['post', 'put', 'patch'].includes(lower) ? lower.toUpperCase() : lower === 'get' ? 'GET' : null;
    const opts = args.find((a) => a.isObjectExpression())?.node;
    const mNode = objProp(opts, 'method');
    if (mNode && mNode.type === 'StringLiteral') method = mNode.value.toUpperCase();
    const hostNode = objProp(opts, 'hostname') ?? objProp(opts, 'host') ?? objProp(opts, 'url');
    if (hostNode && hostNode.type === 'StringLiteral') host = hostNode.value.includes('//') ? hostNode.value : `https://${hostNode.value}`;
    const hasBody = (method !== null && !['GET', 'HEAD'].includes(method)) || !!objProp(opts, 'body') || !!objProp(opts, 'data') || !!objProp(opts, 'json') || !!objProp(opts, 'form');
    return { path, api, url: host, urlDynamic: host === null || u.dynamic, urlHasDynamicQuery: u.dynQuery, hasBody, method };
  }
  // XMLHttpRequest / WebSocket: x.send(body) where x = new XMLHttpRequest() / new WebSocket(url)
  if (prop === 'send' && callee.isMemberExpression()) {
    const obj = callee.get('object') as NodePath;
    if (obj.isIdentifier()) {
      const b = obj.scope.getBinding(obj.node.name);
      const init = b?.path.isVariableDeclarator() ? (b.path.node as t.VariableDeclarator).init : null;
      if (init && init.type === 'NewExpression' && init.callee.type === 'Identifier') {
        const ctor = init.callee.name;
        if (ctor === 'XMLHttpRequest') {
          // With several open() calls, keep the one that is least clearly Discord's.
          const opens: Array<ReturnType<typeof urlInfo>> = [];
          for (const r of b!.referencePaths) {
            const pp = r.parentPath;
            if (pp?.isMemberExpression() && propName(pp.node) === 'open' && pp.parentPath?.isCallExpression()) {
              const a = pp.parentPath.get('arguments') as NodePath[];
              opens.push(urlInfo(a[1]));
            }
          }
          const open = opens.find((o) => !o.url || !isDiscordUrl(o.url, true)) ?? opens[0];
          return { path, api: 'XMLHttpRequest.send', url: open?.url ?? null, urlDynamic: open?.dynamic ?? true, urlHasDynamicQuery: false, hasBody: path.node.arguments.length > 0, method: null };
        }
        if (ctor === 'WebSocket') {
          const a0 = init.arguments[0];
          const url = a0 && a0.type === 'StringLiteral' ? a0.value : null;
          return { path, api: 'WebSocket.send', url, urlDynamic: url === null, urlHasDynamicQuery: false, hasBody: true, method: null };
        }
      }
    }
  }
  return null;
}

/**
 * A URL on Discord itself. Page APIs (fetch, XMLHttpRequest) resolve "/api/v9/..." against discord.com,
 * so a relative URL that names a Discord API route counts too, unless it could be a webhook.
 */
const RELATIVE_API = /^\/api\/v\d+\/(?!webhooks)[\w@-]+\//i;

function isDiscordUrl(url: string, pageApi: boolean): boolean {
  if (pageApi && RELATIVE_API.test(url) && !/\.\.|webhooks/i.test(url)) return true;
  const host = hostOf(url);
  return host !== null && hostMatches(host, DISCORD_HOSTS);
}

export function sendsToDiscord(c: NetCall): boolean {
  return c.url !== null && isDiscordUrl(c.url, /^(fetch|(window|globalThis|self)\.fetch|XMLHttpRequest\.send)$/.test(c.api));
}

export function netHost(c: NetCall): string | null {
  return c.url ? hostOf(c.url) : null;
}
