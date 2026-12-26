# plugscan

Static scanner for BetterDiscord plugins and CSS themes. It checks a plugin before you install it and flags signs of account theft, without ever running the plugin's code.

> **Status:** early development. Nothing is released yet.

## What it checks for

- Reading your Discord token (webpack modules, localStorage)
- Sending data to Discord webhooks
- Downloading code and running it (fetch followed by eval or Function)
- Running shell commands (child_process)
- Changing Discord's own files
- Scrambled code, which it unscrambles first and then scans
- Themes that load remote content

## How it works

1. Parses the file into a syntax tree. Nothing is executed.
2. Deobfuscates common tricks: encoded strings, string tables, split strings and wrapped eval.
3. Runs detection rules on the cleaned code.
4. Gives a verdict of **clean**, **suspicious** or **dangerous**, with the exact lines that triggered it. Risky combinations, like a token read plus a network send, weigh the most.

**"Clean" only means nothing known was found.** It is not a guarantee that a plugin is safe.

## Planned

- Vencord plugins and zipped mods
- YARA rules for Discord token stealers
- Write-ups of real findings

## Safety

This repo contains no live malware. Test samples are harmless files written to imitate known tricks, and they point at `example.invalid`.

## License

MIT
