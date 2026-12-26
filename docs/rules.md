# plugscan rules

Generated from `src/rules/` by `npm run docs`. Do not edit by hand.

| ID | Name | Capability | Alone |
| --- | --- | --- | --- |
| PS001 | Token access | source | suspicious |
| PS002 | Hard-coded Discord webhook | sink | suspicious |
| PS003 | Outbound data send | sink | info |
| PS004 | Remote code run | exec | dangerous |
| PS005 | Shell or process launch | exec | suspicious |
| PS006 | Discord core tamper | persist | dangerous |
| PS007 | Obfuscation left or found | obf | suspicious |
| PS008 | Theme loads remote content | theme | info or suspicious |

## PS001 Token access

Reads the Discord auth token: a .getToken() call, a webpack lookup for the token store, localStorage reached through an iframe, file reads of Local Storage or leveldb, or a regex shaped like a Discord token.

## PS002 Hard-coded Discord webhook

A string that, after cleanup, is a Discord webhook URL (discord.com, discordapp.com, canary., ptb.).

## PS003 Outbound data send

fetch, XMLHttpRequest, BdApi.Net.fetch, https.request, navigator.sendBeacon or WebSocket.send that sends a body or a built query string to a host other than Discord.

## PS004 Remote code run

A network response reaching eval, Function, new Function, vm.runIn*, module._compile, or require of a computed path, inside the same function or its callbacks, or in another function that the response is followed into. Includes messages from a WebSocket.

## PS005 Shell or process launch

Loads child_process and runs exec, execSync, spawn or fork; process.binding('spawn_sync'); shell.openPath on a file when the plugin also writes files.

## PS006 Discord core tamper

fs writes, renames or deletes on paths containing discord_desktop_core, app.asar, resources or Discord's install folder. Writes to the plugins folder after a download are reported as a self-update (info).

## PS007 Obfuscation left or found

A string table (resolved or not), _0x-style names on more than 30% of identifiers, any unresolved spot, or code that only appeared through eval/Function unwrapping.

## PS008 Theme loads remote content

@import or url() in a CSS theme pointing at a remote host. Allowlisted hosts (Google Fonts, GitHub Pages and raw, jsDelivr, Discord CDN) are info, and so are url() pictures on public image hosts (Imgur, ImgBB, GitHub user images); anything else is suspicious.

## Verdicts

- **dangerous**: PS001 with PS002 or PS003 (token read and a send, unless the send holds only fixed text); any PS004; a PS006 core write; PS005 with PS003 or a download in the same file; PS002 found only after cleanup together with PS007.
- **suspicious**: any single PS001, PS002, PS005 or PS007; PS008 to a host off the allowlist; any unresolved spot; a file that fails to parse or decode.
- **clean**: nothing above info level. It only means nothing known was found.

Theme allowlist: fonts.googleapis.com, fonts.gstatic.com, *.github.io, raw.githubusercontent.com, cdn.jsdelivr.net, cdn.discordapp.com, media.discordapp.net.

Image hosts, info for url() only: i.imgur.com, i.ibb.co, user-images.githubusercontent.com.
