import type * as t from '@babel/types';
import { traverse, type NodePath } from '../babel.js';
import type { Rule } from './types.js';

export const WEBHOOK = /https?:\/\/(?:(?:canary|ptb)\.)?discord(?:app)?\.com\/api(?:\/v\d+)?\/webhooks\/\d+\/[\w-]+/i;

export const ps002: Rule = {
  id: 'PS002',
  name: 'Hard-coded Discord webhook',
  capability: 'sink',
  alone: 'suspicious',
  appliesTo: 'js',
  description: 'A string that, after cleanup, is a Discord webhook URL (discord.com, discordapp.com, canary., ptb.).',
  runJs(ctx) {
    const check = (path: NodePath, value: string) => {
      const m = WEBHOOK.exec(value);
      if (!m) return;
      const hidden = !ctx.originalSource.includes(m[0]);
      ctx.emit(path, {
        severity: 'suspicious',
        reason: hidden ? 'Discord webhook URL that only appears after deobfuscation' : 'Hard-coded Discord webhook URL',
        tags: hidden ? ['hidden'] : [],
      });
    };
    traverse(ctx.ast, {
      StringLiteral(path) { check(path, path.node.value); },
      TemplateLiteral(path) {
        const q = (path.node as t.TemplateLiteral).quasis.map((x) => x.value.cooked ?? '').join('');
        check(path, q);
      },
    });
  },
};
