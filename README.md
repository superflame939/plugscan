# plugscan

Static scanner for BetterDiscord plugins and CSS themes. It checks a plugin before you install it and flags signs of account theft, without ever running the plugin's code.

> **Status:** early development. v0.1.0 is the first release. Install it from source; there is no npm package.

## What it checks for

| Rule | What it looks for | Alone |
| --- | --- | --- |
| PS001 | Reading your Discord token (webpack token store, `.getToken()`, localStorage through an iframe, Local Storage / leveldb files, token-shaped regexes) | suspicious |
| PS002 | A hard-coded Discord webhook URL, including one that only appears after unscrambling | suspicious |
| PS003 | Sending data to a host other than Discord (fetch, XMLHttpRequest, BdApi.Net.fetch, https.request, sendBeacon, WebSocket) | info |
| PS004 | Downloading code and running it (a response reaching eval, Function, vm or module._compile) | dangerous |
| PS005 | Running shell commands (child_process) | suspicious |
| PS006 | Changing Discord's own files (discord_desktop_core, app.asar, resources) | dangerous |
| PS007 | Scrambled code: string tables, `_0x` names, code hidden in eval, anything it could not unscramble | suspicious |
| PS008 | Themes that load remote content from a host off the allowlist | info or suspicious |

Full descriptions: [docs/rules.md](docs/rules.md).

## How it works

1. Parses the file into a syntax tree (Babel for plugins, PostCSS for themes). Nothing is executed.
2. Deobfuscates common tricks in seven passes, repeated until nothing changes (at most 10 rounds):
   escaped literals, `String.fromCharCode` / `atob` / base64 buffers, constant folding, obfuscator.io string tables (plain, base64, RC4 and wrapper modes), proxy objects, dead branches, and `eval` / `Function` strings (up to 3 layers). Every rewrite keeps the original line, so each finding points at the real code.
3. Runs the detection rules on the cleaned code.
4. Gives a verdict of **clean**, **suspicious** or **dangerous**, with the original line and the cleaned line for each finding. The token and downloaded code are followed from function to function, so the report can say that the token itself is sent out. Risky combinations weigh the most: a token read plus a data send, a shell launch plus a download, or a webhook that only appears after unscrambling is **dangerous**.

**"Clean" only means nothing known was found.** It is not a guarantee that a plugin is safe.

The string-table unpacker uses a small interpreter written for this tool. It understands array literals, `push`/`shift`, `parseInt`, arithmetic, string indexing and the tables' own base64 and RC4 encodings, with a cap of 100,000 steps, and has no access to globals, `require`, timers, the network or the file system. Anything outside that subset is reported as unresolved, which raises the verdict to at least suspicious. plugscan's own source never calls `eval`, `Function`, `vm` or `child_process`; CI fails if it does.

### How it differs from webcrack and synchrony

Those are general-purpose deobfuscators. plugscan's cleanup is smaller and feeds straight into rules written for how Discord token stealers work, and it reports a verdict with line-level evidence instead of only printing cleaned code.

## Install and use (from source)

Requires Node 20 or newer.

```sh
git clone https://github.com/superflame939/plugscan.git
cd plugscan
npm install
npm run build
node dist/cli.js scan path/to/SomePlugin.plugin.js
```

```text
plugscan scan <path...> [--format text|json] [--out report.json]
                        [--rules PS001,PS004] [--max-layers 3] [--show-cleaned]
plugscan deob <file> [--side-by-side] [--out cleaned.js]
plugscan rules
```

- A path can be a file or a folder; folders are read one level deep for `*.plugin.js` and `*.css`.
- Files over 5 MB and unknown file types are an error, never "clean".
- Exit codes: `0` clean, `1` suspicious, `2` dangerous, `3` error.
- JSON output follows [schema/report.v1.json](schema/report.v1.json).

## Tests and benchmark

```sh
npm test          # unit, golden, inert-sample and robustness tests
npm run lint      # safety check: no code execution in src/, no imports of test samples
npm run corpus:fetch && npm run bench

python3 -m pip install -r test/yara/requirements.txt
python3 -I test/yara/test_rules.py   # YARA rules
```

On 173 real plugins and 91 themes from their authors' GitHub repos, plugscan calls 165 plugins and 81 themes clean. It calls 4 plugins dangerous, and all 4 really do download code and run it. One flagged file is a false alarm. How the files were picked, what was tuned and every flagged file: [BENCHMARKS.md](BENCHMARKS.md).

## YARA rules

[rules/yara/discord-token-stealers.yar](rules/yara/discord-token-stealers.yar) holds 10 rules for Discord token stealers in any readable file, such as unpacked scripts or strings in a build. They are separate from the scanner: run them with [YARA](https://virustotal.github.io/yara/) 4.x.

```sh
yara -r rules/yara/discord-token-stealers.yar path/to/folder
```

They were written from public reports and tested on hand-made samples, not on real malware, so how many real stealers they catch is unknown. What each rule covers, its source and the false-alarm count: [docs/yara.md](docs/yara.md).

## Planned

- Benchmark on the BetterDiscord store's top plugins and themes by downloads
- Vencord plugins and zipped mods (v0.2)
- Write-ups of real findings

## Limitations

- Static only: code a plugin downloads at run time is never seen, only the download itself.
- Rules find known patterns. New tricks get past them.
- Values are followed through variables, fields, arguments, return values and callbacks, but not through computed names or class instances. When no link is found, a token read and a send in one file still count as dangerous, unless everything sent is fixed text.
- Control-flow flattening and VM-based obfuscators are not undone; they show up as PS007 and unresolved spots.
- Libraries that compile code at run time (for example Vue's template compiler) are reported as suspicious.

## Safety

This repo contains no live malware. Test samples are harmless files written to imitate known tricks, and they point at `example.invalid`. They are stored as `.fixture.txt`, read as text by the tests, and never imported or run.

## License

MIT
