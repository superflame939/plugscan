// Fetch the legitimate corpus into corpus-cache/ (git-ignored). Other people's code is never
// committed; the repo only holds test/corpus/manifest.json (URLs, versions, SHA-256).
//
//   npm run corpus:fetch              download what the manifest lists and check SHA-256
//   npm run corpus:fetch -- --refresh-store 40 15
//                                     add (or rebuild) a 'store' set in the manifest: the
//                                     BetterDiscord store's top addons by downloads
//
// Downloaded files are only read by the scanner. Nothing here runs them.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { type Entry, type Manifest, commitFrom, download, fileFromTgz, sha256 } from './corpus-lib.js';

const MANIFEST = 'test/corpus/manifest.json';
const CACHE = 'corpus-cache';
// Same address BetterDiscord's own client uses (src/betterdiscord/data/web.ts).
const STORE_API = 'https://api.betterdiscord.app/v3/store/addons';
const PARALLEL = 8;

interface StoreAddon {
  id: number; name: string; file_name: string; type: string; version?: string;
  downloads?: number; latest_source_url?: string;
}

async function refreshStore(m: Manifest, plugins: number, themes: number): Promise<void> {
  const list = JSON.parse((await download(STORE_API)).toString('utf8')) as StoreAddon[];
  const top = (type: string, n: number) =>
    list.filter((a) => a.type === type).sort((a, b) => (b.downloads ?? 0) - (a.downloads ?? 0)).slice(0, n);
  const store: Entry[] = [...top('plugin', plugins), ...top('theme', themes)].map((a) => ({
    name: a.name,
    group: a.type === 'theme' ? 'theme' : 'plugin',
    set: 'store',
    file: `store-${a.id}-${basename(a.file_name)}`,
    source: a.latest_source_url ?? `betterdiscord.app addon ${a.id}`,
    url: a.latest_source_url ?? `https://betterdiscord.app/Download?id=${a.id}`,
    commit: commitFrom(a.latest_source_url),
    version: a.version ?? null,
    sha256: '',
  }));
  m.entries = [...m.entries.filter((e) => e.set !== 'store'), ...store];
}

async function main(): Promise<void> {
  const m = JSON.parse(readFileSync(MANIFEST, 'utf8')) as Manifest;
  const i = process.argv.indexOf('--refresh-store');
  if (i >= 0) await refreshStore(m, Number(process.argv[i + 1] ?? 40), Number(process.argv[i + 2] ?? 15));
  mkdirSync(CACHE, { recursive: true });
  let ok = 0, changed = 0, failed = 0;
  const fetchOne = async (e: Entry) => {
    try {
      let buf = await download(e.url);
      if (e.npmPath) {
        const f = fileFromTgz(buf, e.npmPath);
        if (!f) throw new Error(`${e.npmPath} not found in ${e.url}`);
        buf = f;
      }
      const h = sha256(buf);
      if (e.sha256 && e.sha256 !== h) { changed++; console.warn(`changed: ${e.name} (${e.sha256.slice(0, 12)} -> ${h.slice(0, 12)})`); }
      e.sha256 = h;
      writeFileSync(join(CACHE, e.file), buf);
      ok++;
    } catch (err) {
      failed++;
      console.warn(`failed: ${e.name}: ${(err as Error).message}`);
    }
  };
  const queue = [...m.entries];
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let e = queue.shift(); e; e = queue.shift()) await fetchOne(e);
  }));
  m.fetched = new Date().toISOString().slice(0, 10);
  writeFileSync(MANIFEST, JSON.stringify(m, null, 2) + '\n');
  console.log(`fetched ${ok}, changed ${changed}, failed ${failed}`);
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
