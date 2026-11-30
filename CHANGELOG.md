# Changelog

## v0.7 (2026-11-30)
- Shared core made explicit: one rule file (`plugin/rules.json`) -> one engine (`plugin/plugin.js`) used by every adapter. Adapters hold no rules.
- New `trustme.ps1 hook -Agent claude-code`: prints the hook config with the right path (writes nothing).
- Honest compatibility matrix in `ARCHITECTURE.md`: only platforms with a test are listed as supported.
- `REDTEAM.md` re-run and given a Limits section (own corpus, not an independent audit).
- Fix: the README named the OpenClaw hook wrongly.
- Removed: the unfinished browser adapter (it needed a `core/` folder that did not exist), a duplicate root `plugin.json`, personal names and ids from messages and scripts.
- Old kits v0.4, v0.5, v0.6 and the old file-guard v3.x releases removed from the repo.

## v0.6
Live window, optional Telegram alert, content scan of flagged files, modes, audit log.
