// TrustMe shared core: loads the ONE engine (plugin/plugin.js) behind a tiny host, so every adapter
// only has to translate its platform's events into {event, tool, params, sessionKey, cwd}.
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

const ENGINE = process.env.TRUSTME_PLUGIN || path.join(__dirname, '..', 'plugin', 'plugin.js');
const STATE = process.env.TRUSTME_STATE || path.join(os.homedir(), '.trustme', 'state.json');
const PROTECTED = process.env.TRUSTME_PROTECTED ||
  'agents.md\nclaude.md\nsoul.md\ntools.md\nidentity.md\nsettings.json\n.claude/\nskills/file-guard\nfile-guard-baseline\n.file-guard';

function loadState() { try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return {}; } }
function saveState(s) { try { fs.mkdirSync(path.dirname(STATE), { recursive: true }); fs.writeFileSync(STATE, JSON.stringify(s)); } catch {} }

function makeHost() {
  const state = loadState();
  const handlers = [];
  const $ = {
    store: { get: async (k) => (k in state ? state[k] : null), set: async (k, v) => { state[k] = v; }, delete: async (k) => { delete state[k]; } },
    log: { warn() {}, info() {}, error() {} },
    ui: { invalidate: async () => {} },
    clock: { now: () => Date.now() },
  };
  const on = (ev, a, b) => handlers.push({ ev, match: typeof a === 'function' ? null : a, fn: typeof a === 'function' ? a : b });
  return { $, on, handlers, state };
}

async function run(host, ev, e) {
  const list = host.handlers.filter((h) => h.ev === ev && (!h.match || Object.entries(h.match).every(([k, v]) => (Array.isArray(v) ? v.includes(e[k]) : e[k] === v))));
  let i = 0;
  const next = async (x) => (i < list.length ? list[i++].fn(host.$, x, next) : x);
  return next(e);
}

// ev: 'tool.call' | 'tool.result' | 'turn.end'. Returns { deny: string|null }.
async function decide(ev, e, options) {
  globalThis.h = () => null;
  const host = makeHost();
  require(ENGINE).register(host.on, Object.assign({ protected: PROTECTED, taint: true }, options || {}));
  const r = await run(host, ev, e);
  saveState(host.state);
  return { deny: r && r.deny ? r.deny : null };
}

module.exports = { decide, ENGINE, STATE, PROTECTED };
