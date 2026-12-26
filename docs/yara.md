# YARA rules for Discord token stealers

File: [`rules/yara/discord-token-stealers.yar`](../rules/yara/discord-token-stealers.yar). Needs YARA 4.x.

```sh
yara -r rules/yara/discord-token-stealers.yar path/to/folder
```

The rules read any file that still holds readable strings: scripts, Electron bundles, and .NET, Go or Rust builds. Each one needs several signs together, because every sign alone also appears in honest software. A match is a reason to read the file, not proof.

## The rules

| Rule | Severity | Matches when a file holds | Based on |
| --- | --- | --- | --- |
| `DiscordStealer_Encrypted_Token_Decrypt` | critical | Discord's encrypted-token marker, the name of the key or key file, and a decryption call | [Unit 42, VVS stealer][vvs]; [Xygeni, Nyx stealer][nyx] |
| `DiscordStealer_Token_Regex_Over_Storage` | critical | A token-shaped regex and a browser storage path | [JFrog, 17 npm packages][jfrog17]; [JFrog, LofyGang][lofy] |
| `DiscordStealer_Client_Sweep_With_Sink` | critical | LevelDB, two or more Discord client names, and a webhook, Telegram bot or Gofile address | [JFrog, duer-js][duer]; [SonicWall, MythStealer][myth] |
| `DiscordStealer_Core_Injector` | critical | `discord_desktop_core`, a file write, and a webhook or webhook placeholder | [Xygeni][nyx]; [JFrog, LofyGang][lofy] |
| `DiscordStealer_Electron_Credential_Hook` | critical | An Electron network hook and two or more Discord login, two-factor or payment addresses | [Trend Micro][trend]; [JFrog, duer-js][duer] |
| `DiscordStealer_Protection_Bypass` | critical | Removal of DiscordTokenProtector, or a patch to BetterDiscord's webhook block | [Cyble, Hazard][hazard]; [JFrog, 17 npm packages][jfrog17] |
| `DiscordStealer_Backup_Code_Search` | critical | The backup-code file name, a folder search, and somewhere to send it | [JFrog, duer-js][duer] |
| `DiscordStealer_QR_Login_Block` | high | A cancelled request to the QR login gateway | [Trend Micro][trend] |
| `DiscordStealer_Account_Value_Report` | high | The account and payment-method lookups, and a webhook or Telegram bot | [JFrog, duer-js][duer]; [Socket, Blank Grabber][blank] |
| `Discord_Core_Module_Writer` | low | `discord_desktop_core`, one of its files, and a file write | [ITNEXT, reversing NodeJS malware][itnext]; [Trend Micro][trend] |

`Discord_Core_Module_Writer` is for hunting only. Client mod installers write to the same file, so expect it to match them.

Each rule's `meta` also says what it catches and what it misses.

## What they miss

- **Packed files.** PyInstaller, Pyarmor and encrypted loaders hide the strings. Unpack first. The VVS and Nyx builds in the reports above are packed this way, so these rules would not match them as shipped.
- **Scrambled JavaScript.** `plugscan deob file.js` can undo some string tables before you scan.
- **Stealers with their own server**, for the rules that look for a webhook, Telegram or Gofile.
- **New wording.** The rules match known patterns. Someone who reads them can write around them.

## Test results, 2026-12-26

**Detection on real malware has not been measured.** The rules were written from the reports' text, and no malware was downloaded. The 24 samples in `test/yara/samples/` were written by hand and are harmless: 12 imitate the patterns, and 12 are near misses that reuse the same words for honest reasons. All 24 give the expected result. That shows the rules do what they say, not that they catch stealers in the wild.

The tests also check that no rule still matches when any one of its parts is blanked out, that UTF-16 strings match, and that base64 webhooks match.

**False alarms:**

| Set | Files | Matched |
| --- | --- | --- |
| BetterDiscord plugins (173 from GitHub, 1 from npm) | 174 | 0 |
| BetterDiscord themes (91 from GitHub, 2 from npm) | 93 | 0 |
| Popular web libraries | 13 | 0 |
| Look-alike packages | 6,311 | 0 |

Read these with care:

- **The plugin and theme result is an easy pass.** None of those files holds any of 13 key strings the rules rely on, such as `leveldb`, a webhook address or `discord_desktop_core`.
- **The look-alike packages are the harder test**, and still a small one. They are 29 npm and PyPI packages that share a stealer's vocabulary: Discord and Telegram clients, cookie readers, browser automation, secret scanners. 191 of their files hold at least one of those 13 strings. The list is in `test/yara/clean-packages.json`, pinned by SHA-256.
- **Nothing was tuned on these files.** The rules were committed before the first run and no condition or string has changed since. The packages were picked by hand, though, so they are not a random sample.
- **No real client mod installer was in the set.** `Discord_Core_Module_Writer` was only checked against a hand-written one, which it matches on purpose.

To repeat:

```sh
python3 -m pip install -r test/yara/requirements.txt
python3 -I test/yara/test_rules.py
npm run corpus:fetch && python3 -I scripts/yara-bench.py
```

[vvs]: https://unit42.paloaltonetworks.com/vvs-stealer/
[nyx]: https://xygeni.io/blog/new-npm-infostealer-discovery-nyx-stealer-hijacks-discord-sessions/
[jfrog17]: https://jfrog.com/blog/malicious-npm-packages-are-after-your-discord-tokens-17-new-packages-disclosed/
[lofy]: https://research.jfrog.com/post/lofygang-returns-a-dual-payload-npm-package/
[duer]: https://research.jfrog.com/post/duer-js-malicious-package/
[myth]: https://www.sonicwall.com/blog/mythstealer-browser-and-discord-credential-theft
[trend]: https://trendmicro.com/en_us/research/23/e/info-stealer-abusing-codespaces-puts-discord-users-at-risk.html
[hazard]: https://cyble.com/blog/hazard-token-grabber/
[blank]: https://socket.dev/blog/blank-grabber-python-package-steals-info-from-discord-and-telegram
[itnext]: https://itnext.io/reversing-nodejs-malware-part-2-analysing-the-source-code-a31c316ff4f
