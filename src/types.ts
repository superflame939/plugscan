export type Verdict = 'clean' | 'suspicious' | 'dangerous';
export type Severity = 'info' | 'suspicious' | 'dangerous';
export type Capability = 'source' | 'sink' | 'exec' | 'persist' | 'obf' | 'theme';
export type TargetType = 'bd-plugin' | 'css-theme';

export interface Location {
  line: number;
  column: number;
  snippet: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  severity: Severity;
  capability: Capability;
  reason: string;
  layer: number;
  original: Location;
  cleaned: { line: number; snippet: string } | null;
  /** Internal: callback-chain group key used for combination scoring. Not serialised. */
  group?: string;
  /** Internal: extra facts a rule passes to scoring. Not serialised. */
  tags?: string[];
}

export interface Combination {
  findings: string[];
  scope: 'function' | 'file';
  verdict: Verdict;
  reason: string;
}

export interface DeobStats {
  passes: string[];
  rounds: number;
  stringTables: number;
  stringTablesUnresolved: number;
  evalLayers: number;
  unresolved: number;
}

export interface FileIssue {
  kind: 'parse-error' | 'decode-error' | 'unresolved' | 'missing-header';
  message: string;
}

export interface PluginMeta {
  name?: string;
  author?: string;
  version?: string;
  source?: string;
  updateUrl?: string;
}

export interface Report {
  schemaVersion: '1';
  tool: { name: 'plugscan'; version: string };
  target: { path: string; type: TargetType; sha256: string; meta: PluginMeta | null };
  verdict: Verdict;
  analysisComplete: boolean;
  findings: Finding[];
  combinations: Combination[];
  deobfuscation: DeobStats | null;
  issues: FileIssue[];
}

export interface ErrorReport {
  schemaVersion: '1';
  tool: { name: 'plugscan'; version: string };
  target: { path: string };
  error: string;
}
