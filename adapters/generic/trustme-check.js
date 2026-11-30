#!/usr/bin/env node
// TrustMe generic adapter: any agent that can run a command before a tool call can use TrustMe.
// stdin JSON: { "event": "before"|"after"|"end", "tool": "exec", "params": {"command":"..."}, "session": "id", "cwd": "..." }
// Tool names the rules know: exec, write, edit, web_fetch, web_search, browser, message, cron, vault_fetch ...
// Exit code 2 + reason on stderr = blocked. Exit 0 = allowed.
'use strict';
const { decide } = require('../../core/host');
const EV = { before: 'tool.call', after: 'tool.result', end: 'turn.end' };
(async () => {
  let input = '';
  for await (const c of process.stdin) input += c;
  let m; try { m = JSON.parse(input); } catch { process.stderr.write('TrustMe: bad JSON\n'); process.exit(1); }
  const ev = EV[m.event];
  if (!ev) { process.stderr.write('TrustMe: event must be before|after|end\n'); process.exit(1); }
  const r = await decide(ev, { tool: m.tool, params: m.params || {}, sessionKey: m.session || 'generic', cwd: m.cwd });
  if (r.deny) { process.stderr.write(r.deny + '\n'); process.exit(2); }
  process.exit(0);
})();
