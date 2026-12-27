/**
 * Don't crash when whoever reads our output stops early, as in `plugscan rules | head -3`.
 * The write then fails with EPIPE. That only means nobody wants the rest, so it is ignored and
 * the exit code still carries the verdict. Any other write error is thrown as before.
 */
export function ignoreClosedPipe(...streams: NodeJS.WriteStream[]): void {
  for (const s of streams) {
    s.on('error', (e: NodeJS.ErrnoException) => {
      if (e.code !== 'EPIPE') throw e;
    });
  }
}
