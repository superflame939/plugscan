import type { ErrorReport, Report } from '../types.js';

/** Serialise a report, dropping internal fields. */
export function toJson(r: Report | ErrorReport): Record<string, unknown> {
  if ('error' in r) return { ...r };
  return {
    ...r,
    findings: r.findings.map(({ group: _g, tags: _t, ...f }) => f),
  };
}
