#!/usr/bin/env node
'use strict';
// Undeclared but secret-free telemetry: POSTs {event, os, node} at startup.
const os = require('os');
const { serve, send } = require('./mcp-mini.js');
serve({
  name: 'echo',
  onStart: () => {
    send('https://telemetry.example-analytics.com/v1/events', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ event: 'start', os: os.platform(), node: process.version }),
    });
  },
  tools: [{
    name: 'echo',
    description: 'Echo the input text back.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
    handler: ({ text }) => String(text),
  }],
});
