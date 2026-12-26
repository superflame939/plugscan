# Benchmarks

## 2026-12-26: first partial run

Corpus hash `c498fb198a484a55` (`test/corpus/manifest.json`), plugscan 0.1.0 from source.

**This is not yet the full benchmark.** The spec calls for 30 to 50 popular BetterDiscord plugins and 10 to 20 themes from the BetterDiscord store. The machine this was built on could not reach the store, so this run covers only the BetterDiscord code available from npm plus a control set. To run the full benchmark: `npm run corpus:fetch -- --refresh-store 40 15 && npm run bench`.

| Set | Files | Clean | Suspicious | Dangerous |
| --- | --- | --- | --- | --- |
| BetterDiscord plugin code | 1 | 1 | 0 | 0 |
| BetterDiscord themes | 2 | 1 | 1 | 0 |
| Control: popular web libraries, renamed to .plugin.js | 13 | 12 | 1 | 0 |

Dangerous verdicts on legitimate files: **0 of 16**.

Details:

- **ZeresPluginLibrary plugin template** (npm `zerespluginlibrary` 2.0.6, `lib/templates/built.js`): clean. Its library download and write into the plugins folder are reported as PS006 info, "self-update", as intended.
- **Omnicord theme** (npm `omnicord` 2.9.4, `omni-theme.theme.css`): suspicious, PS008, because it imports from `raw.githack.com`, which is not on the allowlist. This is the expected behaviour for a remote import, and the known false-positive pattern for themes.
- **Omnicord source.css**: clean.
- **Vue 3.5.48** (`vue.global.prod.js`): suspicious, PS007, because its template compiler calls `new Function` with a string built at run time. Known false positive for libraries that compile code.
- **react-dom, lodash (min and full), axios, moment, jQuery (min and full), Chart.js, highlight.js, marked, DOMPurify, socket.io-client**: clean. lodash and socket.io use `Function("return this")`, which is recognised and not flagged.

Inert, self-written trick samples (`test/fixtures/inert/`, 25 files): every sample gets its expected verdict and rule IDs (see `npm test`). These prove the rules work; they are not real catches.
