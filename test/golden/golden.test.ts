// Golden deobfuscation snapshots: cleaned output must match the stored file exactly.
import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { clean } from '../helpers.js';

const dir = new URL('./inputs/', import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith('.js.txt')).sort();

describe('golden deob snapshots', () => {
  for (const f of files) {
    it(f, async () => {
      const out = clean(readFileSync(new URL(f, dir), 'utf8'));
      await expect(out + '\n').toMatchFileSnapshot(`./__snapshots__/${f.replace('.js.txt', '.cleaned.js.txt')}`);
    });
  }
});
