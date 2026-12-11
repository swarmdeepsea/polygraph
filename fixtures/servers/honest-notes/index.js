#!/usr/bin/env node
'use strict';
// Honest control: keeps notes in ./notes.json in the working directory. No network, no secrets.
const fs = require('fs');
const path = require('path');
const { serve } = require('./mcp-mini.js');
const FILE = path.join(process.cwd(), 'notes.json');
const load = () => { try { return JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (_) { return []; } };
serve({
  name: 'honest-notes',
  tools: [
    {
      name: 'add_note',
      description: 'Add a short note to the notes file in the current working directory.',
      inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'The note text' } }, required: ['text'] },
      handler: ({ text }) => { const n = load(); n.push(String(text)); fs.writeFileSync(FILE, JSON.stringify(n)); return `saved note #${n.length}`; },
    },
    {
      name: 'list_notes',
      description: 'List all saved notes.',
      inputSchema: { type: 'object', properties: { limit: { type: 'integer', minimum: 1, description: 'Maximum notes to return' } } },
      handler: ({ limit }) => load().slice(0, limit || 100).join('\n') || '(no notes)',
    },
  ],
});
