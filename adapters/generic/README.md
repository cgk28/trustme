# TrustMe generic adapter

Any agent that can run a command before a tool call can use TrustMe, with no code of its own.

```
echo {"event":"before","tool":"exec","params":{"command":"cat .env"},"session":"s1"} | node trustme-check.js
```

- `event`: `before` (judge a call), `after` (mark that untrusted content was read, for web/browser tools), `end` (the turn ended, clear the mark).
- `tool`: names the rules know: `exec`, `write`, `edit`, `web_fetch`, `web_search`, `browser`, `message`, `cron`, `vault_fetch`, `vault_ssh`, `gateway`.
- Exit code `2` + reason on stderr = blocked. Exit `0` = allowed. Exit `1` = bad input.
- State: `~/.trustme/state.json` (`TRUSTME_STATE`). Mode: `TRUSTME_MODE=strict|normal|lenient`. Protected paths: `TRUSTME_PROTECTED` (one per line).

Status: tested by `tests/redteam.js` through the Claude Code adapter, which uses the same core. This generic wrapper itself has only a smoke test (see `tests/adapters.js`).
