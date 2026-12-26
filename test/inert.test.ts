// Inert, self-written samples. Read as text, never imported or run.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { scanText } from '../src/analyze.js';
import type { TargetType, Verdict } from '../src/types.js';

const dir = new URL('./fixtures/inert/', import.meta.url);
const expected = JSON.parse(readFileSync(new URL('expected.json', dir), 'utf8')) as {
  samples: Array<{ file: string; type: TargetType; verdict: Verdict; rules: string[] }>;
};

describe('inert trick samples', () => {
  it('has 15 to 25 samples', () => {
    expect(expected.samples.length).toBeGreaterThanOrEqual(15);
    expect(expected.samples.length).toBeLessThanOrEqual(25);
  });
  for (const s of expected.samples) {
    it(`${s.file} -> ${s.verdict} ${s.rules.join(',')}`, () => {
      const text = readFileSync(new URL(s.file, dir), 'utf8');
      // Safety: samples must only point at example.invalid / inert values.
      expect(text).not.toMatch(/webhooks\/[1-9]\d{5,}/);
      const { report } = scanText(text, { path: s.file, type: s.type });
      expect(report.verdict).toBe(s.verdict);
      const got = [...new Set(report.findings.filter((f) => f.severity !== 'info').map((f) => f.ruleId))].sort();
      expect(got).toEqual([...s.rules].sort());
    });
  }
});
