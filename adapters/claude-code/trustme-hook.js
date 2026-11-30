#!/usr/bin/env node
// TrustMe adapter for Claude Code hooks. Only translates events; all rules live in the shared core.
// Events: PreToolUse (block), PostToolUse (mark untrusted content read), Stop (clear mark).
// Block = exit code 2 + reason on stderr (Claude Code shows it to the model).
'use strict';
const { decide } = require('../../core/host');

const MAP = { Bash: 'exec', WebFetch: 'web_fetch', WebSearch: 'web_search', NotebookEdit: 'notebook_edit' };
const params = (tool, i) => (tool === 'Bash' ? { command: (i || {}).command || '' } : i || {});

(async () => {
  let input = '';
  for await (const c of process.stdin) input += c;
  let msg; try { msg = JSON.parse(input); } catch { process.exit(0); }
  const tool = MAP[msg.tool_name] || msg.tool_name;
  const e = { tool, params: params(msg.tool_name, msg.tool_input), sessionKey: msg.session_id || 'cc', cwd: msg.cwd };
  const ev = msg.hook_event_name;
  let code = 0;
  if (ev === 'PreToolUse') {
    const r = await decide('tool.call', e);
    if (r.deny) { process.stderr.write(r.deny + '\n'); code = 2; }
  } else if (ev === 'PostToolUse') await decide('tool.result', e);
  else if (ev === 'Stop') await decide('turn.end', { sessionKey: e.sessionKey });
  process.exit(code);
})();
