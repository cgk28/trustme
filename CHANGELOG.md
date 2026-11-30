# Changelog

## v0.8 (2026-11-30)
- **Shared core made real**: `core/rules.json` (rules) and `core/host.js` (host shim). Adapters now only map events; the # Changelog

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
 hook shrank to about 20 lines.
- **New generic adapter** (`adapters/generic`): any agent with a pre-tool command hook can use TrustMe. `trustme.ps1 hook -Agent generic` prints the command.
- **13 new danger rules**: account creation, backup/log destruction, credential dumps (SAM, lsass, ntds), PowerShell transfer, DNS exfiltration, WMI exec, curl -T, services, history wiping, reverse shells, package-index redirects. **2 new taint rules**: inline python/node with network, publish / repoint remote.
- **Two-stage gaps closed** in lenient mode: package installs, flagged-file tracking, rename and copy propagation now apply in every mode. Lenient only allows running a flagged file it cannot read (audited).
- **Strict no longer blocks harmless work**: clean scripts written after reading the web may run; strict refuses only executable writes it cannot verify.
- **Red-team corpus 67 -> 159 scenarios**: 114 attacks, 45 benign; normal and strict block 114/114 with 45/45 benign passed.
- `trustme.ps1 install` detects # Changelog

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
 and the generic route.
- `tests/adapters.js`: smoke test for the generic adapter.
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
