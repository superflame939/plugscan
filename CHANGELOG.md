# Changelog

## Unreleased

- Fixed: `plugscan rules | head` and other readers that stop early no longer print an EPIPE error. The exit code still carries the verdict.
- RC4-encoded obfuscator.io string tables are now undone, without running any of the plugin's code. A token stealer hidden this way goes from suspicious to dangerous, with the hidden lines shown.
- Tables that mix encodings (one decoder each for plain, base64 and RC4) are read with all their decoders, not only the first.
- A table inside a bundle's outer function no longer has that outer function mistaken for its decoder.
- plugscan now follows values between functions. When the token itself ends up in a request, the report says so instead of only naming two findings in one file.
- New catches: code downloaded in one function and run in another, code run from a WebSocket message, a token placed in the address or headers of a plain GET, and `fetch` options kept in a variable first.
- A token read next to a send that holds only fixed text, such as a "started" ping, is now suspicious instead of dangerous.

## 0.1.0 (2026-12-26)

First release. Source only, not on npm.

- Command-line tool with `scan`, `deob` and `rules` commands; text and JSON output (schema version 1); exit codes 0 clean, 1 suspicious, 2 dangerous, 3 error.
- Inputs: BetterDiscord `*.plugin.js` files and CSS themes. Files over 5 MB and unknown types are errors.
- Deobfuscator passes D1–D7: literal decode, static decoders, constant folding, obfuscator.io string-array unpacking (plain, base64, wrappers), proxy inlining, dead-branch removal, eval/Function unwrap up to 3 layers. RC4 string tables are reported as unresolved.
- Rules PS001–PS008 and combination scoring.
- Tests: unit tests per pass and rule, 20 golden deobfuscation snapshots, 25 inert self-written samples, robustness tests, CLI tests.
- Safety check in CI: no code execution in `src/`, no imports of test samples.
- Corpus manifest and fetch/benchmark scripts; first partial benchmark in BENCHMARKS.md.
- Benchmark on 173 real plugins and 91 themes, with the false alarms it showed fixed: relative Discord API routes, bundlers' `eval('require(...)')`, public image hosts, jsDelivr and old `//META` theme headers.
- Rules now follow modules behind wrappers such as `const fs = () => require('fs')`.
- `corpus:fetch` uses the store's v3 address and downloads in parallel; vitest updated to 4 (`npm audit` reports 0).
- 10 YARA rules for Discord token stealers in `rules/yara/`, each tied to a public report, with tests on the real YARA engine in CI and a false-alarm run (`scripts/yara-bench.py`). See `docs/yara.md`.
