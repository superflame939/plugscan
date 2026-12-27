import type { Combination, FileIssue, Finding, Verdict } from './types.js';

const RANK: Record<Verdict, number> = { clean: 0, suspicious: 1, dangerous: 2 };
export const maxVerdict = (a: Verdict, b: Verdict): Verdict => (RANK[a] >= RANK[b] ? a : b);

export interface ScoreInput {
  findings: Finding[];
  issues: FileIssue[];
  /** Lines of network downloads (any request), for the PS005 + download combination. */
  downloads: Array<{ line: number; group: string }>;
  /** Pairs of finding ids where the value read at the first was followed into the second. */
  flows?: Array<[string, string]>;
}

function pair(
  a: Finding[], b: Finding[], reason: string, out: Combination[],
): void {
  if (!a.length || !b.length) return;
  for (const x of a) {
    const y = b.find((f) => f.group === x.group && f.id !== x.id);
    if (y) { out.push({ findings: [x.id, y.id], scope: 'function', verdict: 'dangerous', reason: `${reason} in the same function` }); return; }
  }
  const y = b.find((f) => f.id !== a[0].id);
  if (y) out.push({ findings: [a[0].id, y.id], scope: 'file', verdict: 'dangerous', reason: `${reason} in the same file` });
}

/** Combine findings into a verdict. The verdict is the highest level any rule or combination reaches. */
export function score(input: ScoreInput): { verdict: Verdict; combinations: Combination[] } {
  const { findings, issues } = input;
  const by = (id: string) => findings.filter((f) => f.ruleId === id && f.severity !== 'info');
  const combos: Combination[] = [];

  // Self-updates are info unless PS004 or PS007 also fires.
  if (findings.some((f) => f.ruleId === 'PS004' || f.ruleId === 'PS007')) {
    for (const f of findings) {
      if (f.ruleId === 'PS006' && f.tags?.includes('self-update')) {
        f.severity = 'suspicious';
        f.reason = 'writes into the plugins folder after a download, in a file that also has remote code or obfuscation';
      }
    }
  }

  let verdict: Verdict = 'clean';
  for (const f of findings) if (f.severity !== 'info') verdict = maxVerdict(verdict, f.severity);

  const tokens = by('PS001');
  const flow = input.flows?.[0];
  if (flow) {
    const [a, b] = flow.map((id) => findings.find((f) => f.id === id));
    combos.push({ findings: flow, scope: a?.group === b?.group ? 'function' : 'file', verdict: 'dangerous', reason: 'The token that is read here is sent out' });
  } else {
    // No link was followed, which doesn't prove there is none. Only sends of fixed text are ruled out.
    const sends = [...by('PS002'), ...findings.filter((f) => f.ruleId === 'PS003' && !f.tags?.includes('fixed-text'))];
    pair(tokens, sends, 'Token read and data send', combos);
  }

  const shells = by('PS005');
  const net = findings.filter((f) => f.ruleId === 'PS003');
  if (shells.length) {
    if (net.length) pair(shells, net, 'Shell launch and data send', combos);
    else if (input.downloads.length) {
      const d = input.downloads[0];
      combos.push({ findings: [shells[0].id], scope: 'file', verdict: 'dangerous', reason: `Shell launch and a download (line ${d.line}) in the same file` });
    }
  }

  const hidden = findings.filter((f) => f.ruleId === 'PS002' && f.tags?.includes('hidden'));
  const obf = by('PS007');
  if (hidden.length && obf.length) {
    combos.push({ findings: [hidden[0].id, obf[0].id], scope: 'file', verdict: 'dangerous', reason: 'Webhook hidden behind obfuscation (found only after cleanup)' });
  }

  for (const c of combos) verdict = maxVerdict(verdict, c.verdict);
  if (issues.length) verdict = maxVerdict(verdict, 'suspicious');
  return { verdict, combinations: combos };
}
