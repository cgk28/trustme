# TrustMe architecture

One rule set, one engine, thin adapters. This describes what exists today.

```
core/rules.json          the ONLY place rules are edited
   | node plugin/build.js
plugin/plugin.js         the single decision engine (generated rules inlined)
   |
core/host.js             tiny host so any process can load the engine
   |-- plugin/            AICoworker plugin (loads the engine directly)
   |-- adapters/claude-code   hook for Claude Code (maps tool names only)
   |-- adapters/generic       any agent: JSON on stdin, exit 2 = blocked
```

An adapter holds no rules. A new platform needs only a mapping of its events to `before` / `after` / `end` and its tool names to the names the rules know (see `adapters/generic/README.md`).

## What the engine does

1. **Files**: protects core files (writes, shell writes, wildcards, variable paths, quote tricks).
2. **Danger**: blocks dangerous commands (remote exec, exfiltration, credential stores, persistence, destruction, log wiping, DNS exfil, reverse shells, WMI, supply-chain redirects).
3. **Trust**: after untrusted web/peer content was read, denies outbound and persistence actions until the owner speaks again (taint).
4. **Content scan**: files written under taint are scanned before they may run, including after rename or copy.

## Compatibility

| Platform | Status | Evidence |
|---|---|---|
| AICoworker / AICWGW plugin | Used daily by the author | `plugin/tests/smoke.json`, `tests/redteam.js` |
| Claude Code | Hook implemented and tested | `adapters/claude-code/test.js` (57 cases) |
| Any agent with a pre-tool command hook | Generic adapter, smoke-tested | `tests/adapters.js` (8 cases) |
| Agents with no hook point | Not supported | none |

## Limits

Rules are pattern based and tested on a synthetic corpus (see `REDTEAM.md`). They reduce risk; they do not guarantee safety. The engine only sees tool names and parameters, not what a program does once it runs.