# TrustMe architecture

TrustMe has three parts. This describes what exists today, not plans.

1. **Wall plugin** (`plugin/`): intercepts agent tool calls. Protects core files, blocks dangerous commands (exfiltration, remote execution, secrets, persistence, destruction) and denies outbound actions after untrusted web/peer content was read (taint rule). Modes: strict, normal, lenient.
2. **Adapters** (`adapters/`): `claude-code` is a hook that applies the same rules in Claude Code (has its own test, `adapters/claude-code/test.js`).
3. **Detection and live monitor** (`live/`, `scripts/` in the repo): tamper detection with a signed baseline, and a local live window.

## Compatibility

| Platform | Status | Evidence |
|---|---|---|
| AICoworker / AICWGW plugin | Used daily by the author | `plugin/tests/smoke.json`, `tests/redteam.js` |
| Claude Code | Hook implemented, tested with its own script | `adapters/claude-code/test.js` |
| Other agents / browser agents | Not supported yet | none |

## Limits

Rules are pattern based and tested on a synthetic corpus (see `REDTEAM.md`). They reduce risk; they do not guarantee safety.





