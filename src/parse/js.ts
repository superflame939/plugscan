import { parse, type ParserOptions } from '@babel/parser';
import type * as t from '@babel/types';

export interface ParseResult {
  ast: t.File | null;
  errors: string[];
}

const BASE: ParserOptions = {
  errorRecovery: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  allowSuperOutsideMethod: true,
  allowUndeclaredExports: true,
  plugins: ['jsx'],
  tokens: false,
};

/** Parse JavaScript into an AST. Never executes anything. */
export function parseJs(code: string): ParseResult {
  for (const sourceType of ['script', 'module'] as const) {
    try {
      const ast = parse(code, { ...BASE, sourceType });
      const errors = ((ast as unknown as { errors?: Array<{ message: string }> }).errors ?? []).map(
        (e) => e.message,
      );
      if (errors.length === 0 || sourceType === 'module') return { ast, errors };
    } catch (e) {
      if (sourceType === 'module') return { ast: null, errors: [(e as Error).message] };
    }
  }
  return { ast: null, errors: ['unreachable'] };
}
