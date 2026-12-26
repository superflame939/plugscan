import { describe, expect, it } from 'vitest';
import { commitFrom } from '../../scripts/corpus-lib.js';

describe('commitFrom', () => {
  const c = 'a'.repeat(40);
  it('finds the commit in blob, raw and raw.githubusercontent addresses', () => {
    expect(commitFrom(`https://github.com/o/r/blob/${c}/x.plugin.js`)).toBe(c);
    expect(commitFrom(`https://github.com/o/r/raw/${c}/x.plugin.js`)).toBe(c);
    expect(commitFrom(`https://raw.githubusercontent.com/o/r/${c}/dir/x.plugin.js`)).toBe(c);
  });
  it('gives null for branches and other hosts', () => {
    expect(commitFrom('https://raw.githubusercontent.com/o/r/main/x.plugin.js')).toBeNull();
    expect(commitFrom(`https://example.invalid/o/r/${c}/x`)).toBeNull();
    expect(commitFrom(undefined)).toBeNull();
  });
});
