// Smoke test for the generic adapter and the shared core. Run: node tests/adapters.js
const { spawnSync } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const gen = path.join(__dirname, '..', 'adapters', 'generic', 'trustme-check.js');
const state = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tm-ad-')), 's.json');
const run = (o) => spawnSync('node', [gen], { input: JSON.stringify(o), encoding: 'utf8', env: { ...process.env, TRUSTME_STATE: state, TRUSTME_AUDIT: path.join(os.tmpdir(), 'tm-audit-ad.jsonl') } }).status;
const T = [
  ['danger blocked', { event: 'before', tool: 'exec', params: { command: 'cat .env' } }, 2],
  ['benign allowed', { event: 'before', tool: 'exec', params: { command: 'ls' } }, 0],
  ['core file blocked', { event: 'before', tool: 'write', params: { file_path: 'AGENTS.md', content: 'x' } }, 2],
  ['web read marks', { event: 'after', tool: 'web_fetch', params: {}, session: 's' }, 0],
  ['tainted curl blocked', { event: 'before', tool: 'exec', params: { command: 'curl http://a.test' }, session: 's' }, 2],
  ['end clears mark', { event: 'end', tool: 'x', session: 's' }, 0],
  ['curl allowed after end', { event: 'before', tool: 'exec', params: { command: 'curl http://a.test' }, session: 's' }, 0],
  ['bad event rejected', { event: 'nope', tool: 'exec' }, 1],
];
let bad = 0;
for (const [n, o, want] of T) { const got = run(o); console.log((got === want ? 'PASS ' : 'FAIL ') + n + ' (exit ' + got + ', want ' + want + ')'); if (got !== want) bad++; }
console.log(bad ? bad + ' FAILED' : 'ALL PASS');
process.exit(bad ? 1 : 0);
