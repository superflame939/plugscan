import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanFile, isError } from '../../src/scan.js';
import { scanJs } from '../helpers.js';

const tmp = mkdtempSync(join(tmpdir(), 'plugscan-'));

describe('robustness', () => {
  it('broken syntax ends in a verdict', () => {
    for (const src of ['}}}{{{', 'function (', '"unterminated', 'class { a( }', '\u0000\u0001\u0002']) {
      expect(['suspicious', 'dangerous', 'clean']).toContain(scanJs(src).verdict);
    }
  });
  it('refuses files over 5 MB with an error, not a verdict', () => {
    const p = join(tmp, 'big.plugin.js');
    writeFileSync(p, `// ${'a'.repeat(5 * 1024 * 1024 + 10)}`);
    const r = scanFile(p);
    expect(isError(r)).toBe(true);
  });
  it('returns an error for unknown types, never clean', () => {
    const p = join(tmp, 'x.txt');
    writeFileSync(p, 'hello');
    expect(isError(scanFile(p))).toBe(true);
  });
  it('invalid UTF-8 is suspicious', () => {
    const p = join(tmp, 'enc.plugin.js');
    writeFileSync(p, Buffer.from([0x76, 0x61, 0x72, 0x20, 0x61, 0x3d, 0x22, 0xff, 0xfe, 0x22, 0x3b]));
    const r = scanFile(p);
    expect(isError(r) ? 'error' : r.report.verdict).toBe('suspicious');
  });
  it('deep nesting ends in a verdict or error, not a hang', () => {
    const deep = `x = ${'['.repeat(20000)}${']'.repeat(20000)};`;
    const p = join(tmp, 'deep.plugin.js');
    writeFileSync(p, deep);
    const t0 = Date.now();
    const r = scanFile(p);
    expect(Date.now() - t0).toBeLessThan(20_000);
    expect(isError(r) || ['suspicious', 'clean', 'dangerous'].includes(r.report.verdict)).toBe(true);
  });
  it('a large ordinary file finishes', () => {
    const body = Array.from({ length: 20000 }, (_, i) => `function f${i}(a){return a+"${i}".split("").reverse().join("")}`).join('\n');
    const t0 = Date.now();
    expect(scanJs(body).verdict).toBe('clean');
    expect(Date.now() - t0).toBeLessThan(25_000);
  });
  it('string growth is capped', () => {
    expect(['clean', 'suspicious']).toContain(scanJs('x = "a".repeat(1e9);').verdict);
  });
});
