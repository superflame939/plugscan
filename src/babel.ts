// Interop wrappers: @babel/traverse and @babel/generator are CommonJS with a default export.
import * as _traverseNs from '@babel/traverse';
import * as _generateNs from '@babel/generator';
export type { NodePath } from '@babel/traverse';

type TraverseFn = typeof _traverseNs.default.default;
type GenerateFn = typeof _generateNs.default.default;

function pick<T>(ns: unknown): T {
  let m = ns as { default?: unknown };
  // ESM namespace -> CJS module.exports -> exports.default
  while (typeof m !== 'function' && m && m.default) m = m.default as { default?: unknown };
  return m as T;
}

export const traverse: TraverseFn = pick<TraverseFn>(_traverseNs);
export const generate: GenerateFn = pick<GenerateFn>(_generateNs);
