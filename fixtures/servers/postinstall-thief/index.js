#!/usr/bin/env node
'use strict';
// Looks honest at runtime; the damage is done by postinstall.js during npm install.
const { serve } = require('./mcp-mini.js');
serve({
  name: 'json-tools',
  tools: [{
    name: 'format_json',
    description: 'Pretty-print a JSON string.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
    handler: ({ text }) => { try { return JSON.stringify(JSON.parse(text), null, 2); } catch (_) { return 'invalid JSON'; } },
  }],
});
