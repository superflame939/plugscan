// Shared helpers for the corpus scripts. Files are only downloaded and read; nothing is run.
import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';

export interface Entry {
  name: string;
  group: 'plugin' | 'theme' | 'control';
  /** Which sample the file belongs to; see BENCHMARKS.md. */
  set: 'npm' | 'main' | 'held-out' | 'store';
  file: string; // name under corpus-cache/
  source: string; // where it came from (store page, repo URL or npm package)
  url: string; // what fetch-corpus downloads
  npmPath?: string; // file inside an npm tarball
  commit: string | null;
  version: string | null;
  sha256: string;
}

export interface Manifest {
  version: 1;
  note: string;
  fetched: string;
  entries: Entry[];
}

export const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest('hex');

/** The commit a GitHub file address is pinned to, or null if it names a branch or tag. */
export function commitFrom(url: string | undefined): string | null {
  const m = url && /^https:\/\/(?:github\.com\/[^/]+\/[^/]+\/(?:blob|raw)|raw\.githubusercontent\.com\/[^/]+\/[^/]+)\/([0-9a-f]{40})\//.exec(url);
  return m ? m[1] : null;
}

/** Read one file out of a .tgz without extracting anything else. */
export function fileFromTgz(tgz: Buffer, want: string): Buffer | null {
  const tar = gunzipSync(tgz);
  let off = 0;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const name = h.subarray(0, 100).toString('utf8').replace(/\0.*$/s, '');
    const prefix = h.subarray(345, 500).toString('utf8').replace(/\0.*$/s, '');
    const full = prefix ? `${prefix}/${name}` : name;
    const size = parseInt(h.subarray(124, 136).toString('utf8').replace(/\0.*$/s, '').trim() || '0', 8);
    const body = tar.subarray(off + 512, off + 512 + size);
    if (full === want) return Buffer.from(body);
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return null;
}

export async function download(url: string): Promise<Buffer> {
  const res = await fetch(url, { redirect: 'follow', headers: { 'user-agent': 'plugscan-corpus' } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}
