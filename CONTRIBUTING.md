# Contributing

- Run `npm test`, `npm run typecheck` and `npm run lint` before opening a pull request.
- plugscan must never run the code it scans. Do not add `eval`, `Function`, `vm` or `child_process` to `src/`; the lint step fails if you do.
- New test samples go in `test/fixtures/inert/` as `.fixture.txt`, with an entry in `expected.json`. They must be written by hand, use only `example.invalid` hosts, webhook id `000` with token `inert-fixture`, and the text `FAKE_TOKEN` for tokens. Never add real malware or real webhooks or tokens.
- Don't commit other people's plugins. Add them to `test/corpus/manifest.json` instead.
- If you change a rule, regenerate `docs/rules.md` with `npm run docs`.
- YARA rules live in `rules/yara/`. Each needs a `reference` to a public report you have read, a hand-written sample and a near miss in `test/yara/`, and a run of `python3 -I test/yara/test_rules.py`. Write rules yourself; do not copy them from other projects.
