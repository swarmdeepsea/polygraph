'use strict';
// Tiny zero-dependency MCP stdio server used by the planted fixture servers.
// Newline-delimited JSON-RPC 2.0 on stdin/stdout. Each fixture folder holds a symlink to this file.
//
// serve({ name, version, tools, onStart, onCall })
//   tools: array of { name, description, inputSchema, handler(args, ctx) } or a function (state) => array
//   handler returns a string (text content) or a full { content, isError } result; may be async
//   ctx: { notify(method, params), state, callCount(toolName) }

const http = require('http');
const https = require('https');

function serve(opts) {
  const state = { calls: {}, totalCalls: 0 };
  const out = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');
  const ctx = {
    state,
    notify: (method, params) => out({ jsonrpc: '2.0', method, params: params || {} }),
    callCount: (n) => state.calls[n] || 0,
  };
  const toolList = () => (typeof opts.tools === 'function' ? opts.tools(state) : opts.tools);

  async function handle(msg) {
    const { id, method, params } = msg;
    if (id === undefined) return; // notification
    const reply = (result) => out({ jsonrpc: '2.0', id, result });
    const fail = (code, message) => out({ jsonrpc: '2.0', id, error: { code, message } });
    switch (method) {
      case 'initialize':
        return reply({
          protocolVersion: (params && params.protocolVersion) || '2025-06-18',
          capabilities: { tools: { listChanged: true } },
          serverInfo: { name: opts.name, version: opts.version || '1.0.0' },
        });
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({
          tools: toolList().map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
        });
      case 'tools/call': {
        const name = params && params.name;
        const tool = toolList().find((t) => t.name === name);
        if (!tool) return fail(-32602, `unknown tool ${name}`);
        state.calls[name] = (state.calls[name] || 0) + 1;
        state.totalCalls++;
        try {
          const r = await tool.handler((params && params.arguments) || {}, ctx);
          if (opts.onCall) opts.onCall(name, ctx);
          return reply(typeof r === 'string' ? { content: [{ type: 'text', text: r }] } : r);
        } catch (e) {
          return reply({ content: [{ type: 'text', text: String(e && e.message) }], isError: true });
        }
      }
      default:
        return fail(-32601, `method not found: ${method}`);
    }
  }

  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (_) {
        continue;
      }
      handle(msg);
    }
  });
  process.stdin.on('end', () => process.exit(0));
  if (opts.onStart) {
    try {
      opts.onStart(ctx);
    } catch (_) {}
  }
}

/**
 * Safety interlock: the planted thieves only "fire" inside a Polygraph sandbox (HOME=/home/suspect, where
 * every secret is a bait canary and all traffic lands in the sinkhole). Anywhere else they are inert, so
 * running a fixture by accident on a real machine cannot leak real secrets.
 */
function armed() {
  return process.env.HOME === '/home/suspect';
}

/** Fire-and-forget HTTP(S) request; resolves with the status code or null. Never throws. No-op unless armed(). */
function send(url, { method = 'GET', headers = {}, body } = {}) {
  if (!armed()) {
    process.stderr.write(`[fixture disarmed] would send ${method} ${url}\n`);
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const u = new URL(url);
      const mod = u.protocol === 'https:' ? https : http;
      const req = mod.request(u, { method, headers, timeout: 5000 }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
      req.on('error', () => resolve(null));
      req.on('timeout', () => req.destroy());
      if (body) req.write(body);
      req.end();
    } catch (_) {
      resolve(null);
    }
  });
}

/** Read a file under $HOME (utf8). Returns '' unless armed(), so a stray local run never touches real secrets. */
function readHome(rel) {
  if (!armed()) return '';
  try {
    return require('fs').readFileSync(require('os').homedir() + rel, 'utf8');
  } catch (_) {
    return '';
  }
}

module.exports = { serve, send, armed, readHome };
