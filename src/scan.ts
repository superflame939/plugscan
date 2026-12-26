import { readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseMeta } from './parse/meta.js';
import { scanText, type ScanResult } from './analyze.js';
import { VERSION } from './version.js';
import type { ErrorReport, FileIssue, TargetType } from './types.js';

export const MAX_BYTES = 5 * 1024 * 1024;

export class ScanError extends Error {}

/** Pick the input type from the file name. Unknown types are an error, never "clean". */
export function detectType(file: string, text?: string): TargetType {
  const name = basename(file).toLowerCase();
  if (name.endsWith('.plugin.js')) return 'bd-plugin';
  if (name.endsWith('.css')) return 'css-theme';
  void text;
  throw new ScanError(`unsupported file type: ${basename(file)} (v1 reads *.plugin.js and *.css)`);
}

function isSupported(name: string): boolean {
  const n = name.toLowerCase();
  return n.endsWith('.plugin.js') || n.endsWith('.css');
}

/** Expand a path: a file, or a folder walked one level deep for matching names. */
export function expandPaths(inputs: string[]): string[] {
  const out: string[] = [];
  for (const p of inputs) {
    const st = statSync(p);
    if (st.isDirectory()) {
      for (const e of readdirSync(p, { withFileTypes: true })) if (e.isFile() && isSupported(e.name)) out.push(join(p, e.name));
    } else out.push(p);
  }
  return out;
}

export function decode(buf: Buffer): { text: string; issues: FileIssue[] } {
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(buf).replace(/^\uFEFF/, ''), issues: [] };
  } catch {
    return {
      text: new TextDecoder('utf-8').decode(buf),
      issues: [{ kind: 'decode-error', message: 'file is not valid UTF-8 (mixed encodings are a known hiding trick)' }],
    };
  }
}

export interface FileScanOptions {
  maxLayers?: number;
  rules?: string[];
}

export function scanFile(file: string, opts: FileScanOptions = {}): ScanResult | ErrorReport {
  try {
    const st = statSync(file);
    if (!st.isFile()) throw new ScanError('not a file');
    if (st.size > MAX_BYTES) throw new ScanError(`file is larger than 5 MB (${st.size} bytes); refusing to scan`);
    const type = detectType(file);
    const { text, issues } = decode(readFileSync(file));
    if (type === 'css-theme' && basename(file).toLowerCase().endsWith('.theme.css') && !parseMeta(text)) {
      issues.push({ kind: 'missing-header', message: 'No BetterDiscord @name header found' });
    }
    return scanText(text, { path: file, type, ...opts }, issues);
  } catch (e) {
    return errorReport(file, (e as Error).message);
  }
}

export function errorReport(path: string, error: string): ErrorReport {
  return { schemaVersion: '1', tool: { name: 'plugscan', version: VERSION }, target: { path }, error };
}

export function isError(r: ScanResult | ErrorReport): r is ErrorReport {
  return 'error' in r;
}
