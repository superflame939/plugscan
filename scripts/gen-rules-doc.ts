// Generates docs/rules.md from the rule modules.
import { writeFileSync } from 'node:fs';
import { RULES } from '../src/rules/index.js';
import { IMAGE_HOSTS, THEME_ALLOWLIST } from '../src/rules/ps008-theme-remote.js';

const lines = ['# plugscan rules', '', 'Generated from `src/rules/` by `npm run docs`. Do not edit by hand.', '',
  '| ID | Name | Capability | Alone |', '| --- | --- | --- | --- |',
  ...RULES.map((r) => `| ${r.id} | ${r.name} | ${r.capability} | ${r.alone} |`), ''];
for (const r of RULES) lines.push(`## ${r.id} ${r.name}`, '', r.description, '');
lines.push('## Verdicts', '',
  '- **dangerous**: PS001 with PS002 or PS003 (token read and a send, unless the send holds only fixed text); any PS004; a PS006 core write; PS005 with PS003 or a download in the same file; PS002 found only after cleanup together with PS007.',
  '- **suspicious**: any single PS001, PS002, PS005 or PS007; PS008 to a host off the allowlist; any unresolved spot; a file that fails to parse or decode.',
  '- **clean**: nothing above info level. It only means nothing known was found.', '',
  `Theme allowlist: ${THEME_ALLOWLIST.join(', ')}.`, '',
  `Image hosts, info for url() only: ${IMAGE_HOSTS.join(', ')}.`, '');
writeFileSync('docs/rules.md', lines.join('\n'));
console.log('wrote docs/rules.md');
