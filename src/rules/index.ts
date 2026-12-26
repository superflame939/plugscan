import type { Rule } from './types.js';
import { ps001 } from './ps001-token-access.js';
import { ps002 } from './ps002-webhook.js';
import { ps003 } from './ps003-outbound-send.js';
import { ps004 } from './ps004-remote-code.js';
import { ps005 } from './ps005-shell.js';
import { ps006 } from './ps006-core-tamper.js';
import { ps007 } from './ps007-obfuscation.js';
import { ps008 } from './ps008-theme-remote.js';

export const RULES: Rule[] = [ps001, ps002, ps003, ps004, ps005, ps006, ps007, ps008];
export type { Rule } from './types.js';
