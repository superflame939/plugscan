import type * as t from '@babel/types';
import type { NodePath } from '../babel.js';
import type { Capability, Severity } from '../types.js';
import type { DeobContext } from '../deob/context.js';
import type { NetCall } from './net.js';
import type { CssRef } from '../parse/css.js';

export interface Emit {
  severity: Severity;
  reason: string;
  tags?: string[];
}

/** Facts shared by all rules for one file, computed once. */
export interface Facts {
  net: NetCall[];
  /** Network calls grouped by callback-chain group. */
  netGroups: Set<t.Node | 'program'>;
  /** Where data from outside comes in: network calls, and the XMLHttpRequest and WebSocket objects behind them. */
  remote: Set<t.Node>;
  fsWrites: NodePath[];
}

export interface JsRuleCtx {
  kind: 'js';
  ast: t.File;
  originalSource: string;
  deob: DeobContext | null;
  facts: Facts;
  emit(path: NodePath | null, e: Emit, at?: { line: number; column: number }): void;
}

export interface CssRuleCtx {
  kind: 'css';
  refs: CssRef[];
  emitAt(at: { line: number; column: number }, e: Emit): void;
}

export interface Rule {
  id: string;
  name: string;
  capability: Capability;
  alone: string;
  description: string;
  appliesTo: 'js' | 'css';
  runJs?(ctx: JsRuleCtx): void;
  runCss?(ctx: CssRuleCtx): void;
}
