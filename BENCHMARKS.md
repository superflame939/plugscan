# Benchmarks

## 2026-12-26: after 0.1.0 (unreleased changes)

The same 280 pinned files as below, scanned on GitHub's machines with 0.1.0 and again after each change: RC4 string tables, then following values between functions.

| Set | Files | Verdicts with 0.1.0 | With RC4 | With values followed |
| --- | --- | --- | --- | --- |
| Plugins, main and held-out | 173 | 165 clean, 4 suspicious, 4 dangerous | same | same |
| Themes, main and held-out | 91 | 81 clean, 10 suspicious | same | same |
| npm files | 16 | 14 clean, 2 suspicious | same | same |

**No verdict changed on any file, for better or worse.** The new checks raised no new false alarms here, and the one false alarm left in `1lib_discord_internals` is still there. None of these files hides its strings with RC4, so this run says nothing about how well that works on real plugins; that is only tested on harmless samples.

On the 25 inert samples in the repo, one verdict changed: the RC4 one went from suspicious to dangerous, as it should.

## 2026-12-26: real plugins and themes from GitHub

173 BetterDiscord plugins and 91 themes, taken from 39 public GitHub repos and pinned by commit and SHA-256 in `test/corpus/manifest.json`. Files are only read, never run, and none of them are stored in this repo. All of them are treated as legitimate: this measures false alarms, not how much malware plugscan catches.

**This is not the BetterDiscord store's list by downloads.** The store could not be reached from the machine that ran this. `npm run corpus:fetch -- --refresh-store 40 15` adds that list as a separate `store` set; it has not been run against the live store yet.

### Results

| Set | Files | Rules | Clean | Suspicious | Dangerous |
| --- | --- | --- | --- | --- | --- |
| Main, plugins | 48 | before the fixes | 44 | 3 | 1 |
| Main, plugins | 48 | after | **45** | **3** | **0** |
| Main, themes | 20 | before the fixes | 11 | 9 | 0 |
| Main, themes | 20 | after | **16** | **4** | **0** |
| Held-out, plugins | 125 | before the fixes | 120 | 1 | 4 |
| Held-out, plugins | 125 | after | **120** | **1** | **4** |
| Held-out, themes | 71 | before the fixes | 52 | 19 | 0 |
| Held-out, themes | 71 | after, rules still frozen | 64 | 7 | 0 |
| Held-out, themes | 71 | final | **65** | **6** | **0** |

Every flagged file was read by hand:

- **False alarms left: 1 of 264 files**, a plugin marked suspicious. `1lib_discord_internals` bundles a `setImmediate` polyfill that calls `new Function` on its argument.
- **The other 17 flagged files do what the report says.** None of them looked malicious. They are listed below.

### How the files were picked

1. GitHub repository search for "betterdiscord plugins" and "betterdiscord theme", sorted by stars, on 2026-12-26 (first 60 and first 50 results).
2. Kept repos with a commit since 2025-01-01 that hold built `.plugin.js` or `.theme.css` files. Left out the client itself, plugin libraries' own repos and repos that are not addons. Themes stop at the first 20 repos.
3. Skipped folders named `archive`, `_DEAD` or `Decommissioned`.
4. **Main set:** up to 3 plugins per repo, the ones whose path has the lowest SHA-256 (arbitrary but repeatable), and 1 theme per repo, the one nearest the top folder with the shortest path.
5. **Held-out set:** every other plugin and theme in those repos. `edoStereo` was missed at first and added here after the rules were frozen.

**The rules were tuned on the main set**, so its "after" numbers flatter plugscan. The held-out files were not looked at until those changes were committed. They are a fairer check, but not an independent one: they come from the same authors, and a few large repos supply most of them. After reading the held-out results, two theme fixes were added, which is the "final" row.

### What was fixed

| False alarm | Fix |
| --- | --- |
| A status plugin was **dangerous** because it sends to `/api/v9/users/@me/settings`, read as an unknown host | In `fetch` and `XMLHttpRequest`, a relative Discord API route counts as Discord. Webhook routes, `..`, `//host` and half-built URLs still count as a send. The plugin stays suspicious: it reads the token and runs `eval` on a user setting |
| `eval('require("fs")')`, used by bundlers, counted as hidden code | Not flagged when the `require` is in plain sight. plugscan now also follows `const fs = () => require("fs")`, so what the plugin does with the module is seen, which it was not before |
| Theme pictures on Imgur, ImgBB and GitHub user images | Info for `url()`. An `@import` from the same hosts is still suspicious |
| Themes loading from jsDelivr, or pictures from `media.discordapp.net` | Added to the allowlist, next to GitHub raw and Discord's CDN |
| Themes opening with an old `//META{...}*//` line failed to parse | The line is skipped, so the theme's real imports are checked |

### Still flagged, and why that is fair

| Files | Verdict | Why |
| --- | --- | --- |
| CharacterCounter, HighlightSelf, QuickDeleteMessages, AvatarHover | dangerous | Each downloads the author's shared library from a GitHub branch and runs it with `eval`. That library is in the same repo and scans clean today, but whoever controls the branch can change what runs |
| MultiInstance | suspicious | Starts a second Discord with `child_process.exec` |
| Animated_Status | suspicious | Reads the token to set the user's status, and runs `eval` on a setting |
| CollapsibleUI | suspicious | Runs `eval` on conditions the user types in |
| 4 main and 6 held-out themes | suspicious | Load a stylesheet or picture from a host off the allowlist (`raw.githack.com`, `rawgit.com`, `buns.gay`, `fonts.cdnfonts.com`, `images.alphacoders.com`, `d.craft.free.fr`) |

Slowest file: BetterAnimations, about 7 seconds.

To repeat: `npm run corpus:fetch && npm run bench` (add `-- main` or `-- held-out` for one set). Corpus hashes: main `baef2633e1bcf2b7`, held-out `e60cdbe0fcfbc7b4`.

## 2026-12-26: first partial run

Corpus hash `c498fb198a484a55` (`test/corpus/manifest.json`), plugscan 0.1.0 from source.

This run covers only the BetterDiscord code available from npm plus a control set. The numbers are unchanged with the rules above.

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
