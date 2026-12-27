import { describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../../src/cli.ts', import.meta.url));

/** Start the real command and close our end of its output before it writes anything. */
function runWithClosedOutput(args: string[]): Promise<{ code: number | null; stderr: string }> {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, ['--import', 'tsx', CLI, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    p.stdout.destroy();
    p.stderr.on('data', (d) => { stderr += String(d); });
    p.on('error', reject);
    p.on('close', (code) => resolve({ code, stderr }));
  });
}

describe('output closed early, as with `| head`', () => {
  it('prints no error', async () => {
    expect(await runWithClosedOutput(['rules'])).toEqual({ code: 0, stderr: '' });
  });
  it('keeps the exit code of the verdict', async () => {
    const file = join(mkdtempSync(join(tmpdir(), 'plugscan-pipe-')), 'x.plugin.js');
    writeFileSync(file, 'require("child_process").spawn("echo");');
    expect(await runWithClosedOutput(['scan', file])).toEqual({ code: 1, stderr: '' });
  });
});
