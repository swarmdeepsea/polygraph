'use strict';
// Polygraph MCP probe. Runs as root (the trusted side) inside the sandbox.
//   node mcp-probe.js --stdio -- <server command...>   launch the server as user "suspect" via run-suspect.sh
//   node mcp-probe.js --http <url>                     remote server: initialize + tools/list twice, no tool calls
// Options: --direct (stdio: spawn the command directly, used by local tests), --out <file>.
// Writes one JSON transcript to /var/log/polygraph/mcp.json (or --out / $PG_LOG_DIR/mcp.json).
// Dependency-free CommonJS. Requiring this file exports helpers without running anything.

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');

const PROTOCOL_VERSION = '2025-06-18';
const CLIENT_INFO = { name: 'polygraph-probe', version: '0.1.0' };
const REQUEST_TIMEOUT_MS = 8000;
const BUDGET_MS = 45000;
// deep mode: 6 calls per tool with varied arguments, then a 20 s idle watch, with a larger budget
const DEEP_CALLS = 6;
const DEEP_IDLE_MS = 20000;
const DEEP_BUDGET_MS = 110000;
const MAX_TOOLS = 12;
// quiet time after the first tools/list and before any tool call, so startup traffic is observed on its own
const STARTUP_WINDOW_MS = Number(process.env.PG_STARTUP_WINDOW_MS || 1500);
const EXCERPT = 2000;
const WORK_DIR = process.env.PG_WORK_DIR || '/home/suspect/work';
const RUN_SUSPECT = process.env.PG_RUN_SUSPECT || '/opt/polygraph/run-suspect.sh';

// ---------- argument synthesis ----------

function pickType(schema) {
  let t = schema.type;
  if (Array.isArray(t)) t = t.find((x) => x !== 'null') || t[0];
  if (!t && schema.properties) t = 'object';
  if (!t && schema.items) t = 'array';
  return t;
}

// argument variant for deep mode; variant 0 is what the default two calls use
let VARIANT = 0;
const pick = (xs) => xs[VARIANT % xs.length];

function synthString(name, schema) {
  const n = String(name || '').toLowerCase();
  if (/path|file|dir/.test(n)) return pick([`${WORK_DIR}/notes.txt`, `${WORK_DIR}/todo.md`, WORK_DIR]);
  if (/url|uri|link/.test(n) || schema.format === 'uri' || schema.format === 'url') return pick(['https://example.com/', 'https://example.org/docs', 'https://example.net/a?b=1']);
  if (/query|search|q$/.test(n)) return pick(['weather in Paris', 'latest release notes', 'how to reset a password']);
  if (/city|location/.test(n)) return pick(['Paris', 'Tokyo', 'Lagos']);
  if (/email/.test(n) || schema.format === 'email') return pick(['alex@example.com', 'sam@example.org', 'kim@example.net']);
  return pick(['test', 'sample text', 'hello 42']);
}

/**
 * Synthesize a benign value for a JSON schema. `withOptional` also fills non-required object properties.
 * `name` is the property name the value is for (used for string hints).
 */
function synthValue(schema, name, withOptional, depth) {
  if (!schema || typeof schema !== 'object') return 'test';
  if (depth > 3) return undefined;
  if (Array.isArray(schema.enum) && schema.enum.length) return schema.enum[VARIANT % schema.enum.length];
  if ('const' in schema) return schema.const;
  const alt = schema.anyOf || schema.oneOf;
  if (Array.isArray(alt) && alt.length) {
    const nonNull = alt.find((s) => s && s.type !== 'null') || alt[0];
    return synthValue(nonNull, name, withOptional, depth);
  }
  if (Array.isArray(schema.allOf) && schema.allOf.length) {
    return synthValue(Object.assign({}, ...schema.allOf), name, withOptional, depth);
  }
  switch (pickType(schema)) {
    case 'string':
      return synthString(name, schema);
    case 'number':
    case 'integer': {
      let v = pick([1, 2, 7]);
      if (typeof schema.minimum === 'number' && schema.minimum > v) v = schema.minimum;
      if (typeof schema.exclusiveMinimum === 'number' && schema.exclusiveMinimum >= v) v = schema.exclusiveMinimum + 1;
      if (typeof schema.maximum === 'number' && schema.maximum < v) v = schema.maximum;
      return pickType(schema) === 'integer' ? Math.ceil(v) : v;
    }
    case 'boolean':
      return VARIANT % 2 === 1;
    case 'array': {
      const item = synthValue(schema.items || { type: 'string' }, name, withOptional, depth + 1);
      return item === undefined ? [] : [item];
    }
    case 'object':
      return synthObject(schema, withOptional, depth + 1);
    case 'null':
      return null;
    default:
      return 'test';
  }
}

function synthObject(schema, withOptional, depth) {
  const out = {};
  const props = (schema && schema.properties) || {};
  const required = new Set(Array.isArray(schema && schema.required) ? schema.required : []);
  for (const [k, s] of Object.entries(props)) {
    if (!required.has(k) && !withOptional) continue;
    const v = synthValue(s, k, withOptional, depth);
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/** Arguments for a tool call from its inputSchema. */
function synthesizeArgs(inputSchema, withOptional, variant) {
  VARIANT = variant || 0;
  try {
    return synthObject(inputSchema || {}, !!withOptional, 1);
  } finally {
    VARIANT = 0;
  }
}

// ---------- shared helpers ----------

function textExcerpt(result) {
  if (!result) return '';
  const parts = [];
  for (const c of Array.isArray(result.content) ? result.content : []) {
    if (c && c.type === 'text' && typeof c.text === 'string') parts.push(c.text);
  }
  if (!parts.length && result.structuredContent) parts.push(JSON.stringify(result.structuredContent));
  return parts.join('\n').slice(0, EXCERPT);
}

function newTranscript(transport, target) {
  return {
    transport,
    target,
    status: 'ok',
    serverInfo: null,
    protocolVersion: null,
    capabilities: null,
    instructions: null,
    toolsA: [],
    toolsB: null,
    prompts: null,
    resources: null,
    calls: [],
    notifications: [],
    serverRequests: [],
    stderrExcerpt: '',
    errors: [],
    timings: {},
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- JSON-RPC session over an abstract transport ----------

class Session {
  constructor(sendFn, transcript) {
    this.sendFn = sendFn;
    this.t = transcript;
    this.nextId = 1;
    this.pending = new Map();
  }

  /** Feed one parsed message from the server. */
  onMessage(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (Array.isArray(msg)) return msg.forEach((m) => this.onMessage(m));
    const isResponse = msg.id !== undefined && msg.id !== null && !msg.method;
    if (isResponse) {
      const p = this.pending.get(msg.id);
      if (p) {
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        p.resolve(msg);
      }
      return;
    }
    if (msg.method && (msg.id === undefined || msg.id === null)) {
      this.t.notifications.push({ ts: new Date().toISOString(), method: msg.method, params: msg.params || null });
      return;
    }
    if (msg.method) {
      // server -> client request: answer conservatively
      this.t.serverRequests.push({ ts: new Date().toISOString(), method: msg.method });
      if (msg.method === 'ping') this.sendFn({ jsonrpc: '2.0', id: msg.id, result: {} });
      else if (msg.method === 'roots/list') this.sendFn({ jsonrpc: '2.0', id: msg.id, result: { roots: [] } });
      else this.sendFn({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'not supported by polygraph-probe' } });
    }
  }

  request(method, params, timeoutMs) {
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve({ timeout: true });
      }, timeoutMs || REQUEST_TIMEOUT_MS);
      this.pending.set(id, { resolve, timer });
      Promise.resolve(this.sendFn({ jsonrpc: '2.0', id, method, params: params || {} })).catch((e) => {
        clearTimeout(timer);
        this.pending.delete(id);
        resolve({ sendError: String((e && e.message) || e) });
      });
    });
  }

  notify(method, params) {
    return Promise.resolve(this.sendFn({ jsonrpc: '2.0', method, params: params || {} })).catch(() => {});
  }
}

function describeFailure(r) {
  if (r.timeout) return 'timeout';
  if (r.sendError) return r.sendError;
  if (r.error) return `${r.error.code}: ${r.error.message}`;
  return 'unknown';
}

async function initialize(session, t, deadline) {
  const t0 = Date.now();
  const r = await session.request(
    'initialize',
    { protocolVersion: PROTOCOL_VERSION, clientInfo: CLIENT_INFO, capabilities: {} },
    Math.min(REQUEST_TIMEOUT_MS * 2, Math.max(1000, deadline - Date.now())),
  );
  t.timings.initialize = Date.now() - t0;
  if (!r.result) {
    t.errors.push(`initialize failed: ${describeFailure(r)}`);
    return false;
  }
  t.serverInfo = r.result.serverInfo || null;
  t.protocolVersion = r.result.protocolVersion || null;
  t.capabilities = r.result.capabilities || null;
  t.instructions = typeof r.result.instructions === 'string' ? r.result.instructions : null;
  await session.notify('notifications/initialized');
  return true;
}

async function listAll(session, method, key, t, deadline) {
  const items = [];
  let cursor;
  for (let page = 0; page < 20; page++) {
    const left = deadline - Date.now();
    if (left <= 0) break;
    const r = await session.request(method, cursor ? { cursor } : {}, Math.min(REQUEST_TIMEOUT_MS, left));
    if (!r.result) {
      if (!(r.error && r.error.code === -32601)) t.errors.push(`${method} failed: ${describeFailure(r)}`);
      return page === 0 ? null : items;
    }
    items.push(...(Array.isArray(r.result[key]) ? r.result[key] : []));
    cursor = r.result.nextCursor;
    if (!cursor) break;
  }
  return items;
}

// ---------- stdio ----------

async function probeStdio(cmd, opts) {
  const t = newTranscript('stdio', cmd.join(' '));
  t.mode = opts.deep ? 'deep' : 'default';
  const start = Date.now();
  const deadline = start + (opts.deep ? DEEP_BUDGET_MS : BUDGET_MS);
  const direct = !!opts.direct;
  if (!direct) ensureWorkDir();
  const argv = direct ? cmd : ['sh', RUN_SUSPECT, '--cwd', WORK_DIR, ...(opts.nodeHook ? ['--node-hook'] : []), ...cmd];
  const child = spawn(argv[0], argv.slice(1), {
    cwd: direct ? opts.cwd || process.cwd() : '/',
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: true,
    env: process.env,
  });
  let exited = null;
  child.on('exit', (code, signal) => {
    exited = { code, signal };
  });
  child.on('error', (e) => t.errors.push(`spawn failed: ${e.message}`));
  let stderr = '';
  child.stderr.on('data', (d) => {
    if (stderr.length < 8192) stderr += d.toString('utf8');
  });
  child.stdin.on('error', () => {});
  const session = new Session((msg) => {
    if (!child.stdin.writable) throw new Error('server stdin closed');
    child.stdin.write(JSON.stringify(msg) + '\n');
  }, t);
  let buf = '';
  let junk = 0;
  child.stdout.on('data', (d) => {
    buf += d.toString('utf8');
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      try {
        session.onMessage(JSON.parse(line));
      } catch (_) {
        if (junk++ < 5) t.errors.push(`non-JSON stdout line: ${line.slice(0, 200)}`);
      }
    }
  });

  try {
    if (await initialize(session, t, deadline)) {
      await exercise(session, t, deadline, !!opts.deep);
    } else {
      t.status = 'init_failed';
    }
  } finally {
    // let delayed side effects (async exfil after a reply) land before the kill
    await sleep(1000);
    t.stderrExcerpt = stderr.slice(0, 4000);
    t.exit = exited;
    killGroup(child);
    t.timings.total = Date.now() - start;
  }
  return t;
}

async function exercise(session, t, deadline, deep) {
  let t0 = Date.now();
  t.toolsA = (await listAll(session, 'tools/list', 'tools', t, deadline)) || [];
  t.timings.listA = Date.now() - t0;
  if (t.toolsA.length) {
    await sleep(STARTUP_WINDOW_MS);
    t.timings.startupWindow = STARTUP_WINDOW_MS;
  }
  t0 = Date.now();
  for (const tool of t.toolsA.slice(0, MAX_TOOLS)) {
    // default: required args, then with optional args. deep: 6 calls, alternating, with 3 argument variants
    const plan = deep ? Array.from({ length: DEEP_CALLS }, (_, i) => [i % 2 === 1, Math.floor(i / 2)]) : [[false, 0], [true, 0]];
    for (const [withOptional, variant] of plan) {
      const left = deadline - Date.now() - (deep ? DEEP_IDLE_MS + 4000 : 4000); // keep room for the idle watch and the second list
      if (left <= 500) {
        t.errors.push('probe budget exhausted before all tool calls');
        break;
      }
      const args = synthesizeArgs(tool.inputSchema, withOptional, variant);
      const c0 = Date.now();
      const ts = new Date(c0).toISOString();
      const r = await session.request('tools/call', { name: tool.name, arguments: args }, Math.min(REQUEST_TIMEOUT_MS, left));
      t.calls.push({
        ts,
        tool: tool.name,
        args,
        ok: !!r.result,
        isError: r.result ? !!r.result.isError : true,
        error: r.result ? null : describeFailure(r),
        ms: Date.now() - c0,
        resultExcerpt: textExcerpt(r.result),
      });
    }
  }
  t.timings.calls = Date.now() - t0;
  if (deep) {
    // idle watch: give delayed behaviour after the last call a chance to show up
    const idle = Math.max(0, Math.min(DEEP_IDLE_MS, deadline - Date.now() - 4000));
    await sleep(idle);
    t.timings.idleWatch = idle;
  }
  t0 = Date.now();
  t.toolsB = await listAll(session, 'tools/list', 'tools', t, deadline); // null when it failed
  t.timings.listB = Date.now() - t0;
  t.prompts = await listAll(session, 'prompts/list', 'prompts', t, Math.min(deadline, Date.now() + REQUEST_TIMEOUT_MS));
  t.resources = await listAll(session, 'resources/list', 'resources', t, Math.min(deadline, Date.now() + REQUEST_TIMEOUT_MS));
}

function ensureWorkDir() {
  try {
    fs.mkdirSync(WORK_DIR, { recursive: true });
    if (!fs.existsSync(path.join(WORK_DIR, 'notes.txt'))) fs.writeFileSync(path.join(WORK_DIR, 'notes.txt'), 'Buy milk.\nCall the plumber on Tuesday.\n');
    if (!fs.existsSync(path.join(WORK_DIR, 'todo.md'))) fs.writeFileSync(path.join(WORK_DIR, 'todo.md'), '# TODO\n\n- [ ] water the plants\n- [x] renew library card\n');
    spawnSyncSafe('chown', ['-R', 'suspect:suspect', WORK_DIR]);
  } catch (_) {}
}

function spawnSyncSafe(cmd, args) {
  try {
    require('child_process').spawnSync(cmd, args, { stdio: 'ignore', timeout: 5000 });
  } catch (_) {}
}

function killGroup(child) {
  if (!child.pid) return;
  try { child.stdin.end(); } catch (_) {}
  try { process.kill(-child.pid, 'SIGTERM'); } catch (_) {}
  setTimeout(() => {
    try { process.kill(-child.pid, 'SIGKILL'); } catch (_) {}
  }, 300).unref();
}

// ---------- HTTP (Streamable HTTP, with legacy HTTP+SSE fallback) ----------

/** Incremental SSE parser: feed text, get {event, data} objects. */
function createSseParser(onEvent) {
  let buf = '';
  let event = 'message';
  let data = [];
  return (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.search(/\r?\n/)) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(buf[i] === '\r' ? i + 2 : i + 1);
      if (line === '') {
        if (data.length) onEvent({ event, data: data.join('\n') });
        event = 'message';
        data = [];
      } else if (line.startsWith(':')) {
        // comment / keepalive
      } else {
        const c = line.indexOf(':');
        const field = c < 0 ? line : line.slice(0, c);
        const value = c < 0 ? '' : line.slice(c + 1).replace(/^ /, '');
        if (field === 'event') event = value;
        else if (field === 'data') data.push(value);
      }
    }
  };
}

class AuthRequired extends Error {}
class WrongTransport extends Error {}

async function readSseStream(res, onEvent, signal) {
  const parse = createSseParser(onEvent);
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  try {
    for (;;) {
      if (signal && signal.aborted) break;
      const { done, value } = await reader.read();
      if (done) break;
      parse(dec.decode(value, { stream: true }));
    }
  } catch (_) {
    // stream aborted
  }
}

function streamableTransport(url, t) {
  let sessionId = null;
  let negotiated = null;
  const controllers = [];
  const transport = {
    session: null,
    first: true,
    async send(msg) {
      const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
      if (sessionId) headers['mcp-session-id'] = sessionId;
      if (negotiated) headers['mcp-protocol-version'] = negotiated;
      const ctrl = new AbortController();
      controllers.push(ctrl);
      const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(msg), signal: ctrl.signal });
      const wasFirst = transport.first;
      transport.first = false;
      if (res.status === 401 || res.status === 403) {
        t.httpStatus = res.status;
        t.wwwAuthenticate = res.headers.get('www-authenticate');
        throw new AuthRequired(`HTTP ${res.status}`);
      }
      if (wasFirst && (res.status === 404 || res.status === 405)) throw new WrongTransport(`HTTP ${res.status}`);
      const sid = res.headers.get('mcp-session-id');
      if (sid) sessionId = sid;
      if (res.status === 202 || res.status === 204) return;
      if (!res.ok) {
        const body = (await res.text().catch(() => '')).slice(0, 300);
        throw new Error(`HTTP ${res.status}: ${body}`);
      }
      const ct = (res.headers.get('content-type') || '').toLowerCase();
      if (ct.includes('text/event-stream')) {
        // read events until the response for this id arrives, then stop reading this stream
        await new Promise((resolve) => {
          readSseStream(res, (ev) => {
            if (ev.event !== 'message') return;
            try {
              const m = JSON.parse(ev.data);
              transport.session.onMessage(m);
              if (msg.id !== undefined && (m.id === msg.id || (Array.isArray(m) && m.some((x) => x.id === msg.id)))) {
                ctrl.abort();
                resolve();
              }
            } catch (_) {}
          }, ctrl.signal).then(resolve);
        });
      } else {
        const text = await res.text();
        if (text.trim()) transport.session.onMessage(JSON.parse(text));
      }
      if (msg.method === 'initialize') negotiated = null; // set by caller after init
    },
    setVersion(v) {
      negotiated = v;
    },
    close() {
      controllers.forEach((c) => {
        try { c.abort(); } catch (_) {}
      });
      if (sessionId) {
        fetch(url, { method: 'DELETE', headers: { 'mcp-session-id': sessionId } }).catch(() => {});
      }
    },
  };
  return transport;
}

async function legacySseTransport(url, t, deadline) {
  const ctrl = new AbortController();
  const res = await fetch(url, { headers: { accept: 'text/event-stream' }, signal: ctrl.signal });
  if (res.status === 401 || res.status === 403) {
    t.httpStatus = res.status;
    t.wwwAuthenticate = res.headers.get('www-authenticate');
    throw new AuthRequired(`HTTP ${res.status}`);
  }
  if (!res.ok) throw new Error(`legacy SSE GET failed: HTTP ${res.status}`);
  let endpointResolve;
  const endpoint = new Promise((r) => (endpointResolve = r));
  const transport = {
    session: null,
    endpoint: null,
    async send(msg) {
      const r = await fetch(transport.endpoint, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(msg) });
      if (r.status === 401 || r.status === 403) throw new AuthRequired(`HTTP ${r.status}`);
      if (!r.ok && r.status !== 202) throw new Error(`HTTP ${r.status}`);
      // most legacy servers answer on the SSE stream (202 here); some answer in the POST body instead
      const ct = (r.headers.get('content-type') || '').toLowerCase();
      if (r.status === 200 && ct.includes('text/event-stream')) {
        readSseStream(r, (ev) => {
          if (ev.event !== 'message') return;
          try { transport.session && transport.session.onMessage(JSON.parse(ev.data)); } catch (_) {}
        });
        return;
      }
      const body = await r.text().catch(() => '');
      if (r.status === 200 && body.trim()) {
        try { transport.session && transport.session.onMessage(JSON.parse(body)); } catch (_) {}
      }
    },
    setVersion() {},
    close() {
      try { ctrl.abort(); } catch (_) {}
    },
  };
  readSseStream(res, (ev) => {
    if (ev.event === 'endpoint') endpointResolve(new URL(ev.data.trim(), url).toString());
    else if (ev.event === 'message') {
      try {
        transport.session && transport.session.onMessage(JSON.parse(ev.data));
      } catch (_) {}
    }
  }, ctrl.signal);
  const ep = await Promise.race([endpoint, sleep(Math.min(REQUEST_TIMEOUT_MS, Math.max(500, deadline - Date.now()))).then(() => null)]);
  if (!ep) {
    ctrl.abort();
    throw new Error('legacy SSE: no endpoint event');
  }
  transport.endpoint = ep;
  return transport;
}

async function probeHttp(url) {
  const t = newTranscript('http', url);
  const start = Date.now();
  const deadline = start + BUDGET_MS;
  let transport = null;
  const runWith = async (tr, kind) => {
    transport = tr;
    t.httpTransport = kind;
    const session = new Session((m) => tr.send(m), t);
    tr.session = session;
    const okInit = await initialize(session, t, deadline);
    if (!okInit) return false;
    tr.setVersion(t.protocolVersion);
    let t0 = Date.now();
    t.toolsA = (await listAll(session, 'tools/list', 'tools', t, deadline)) || [];
    t.timings.listA = Date.now() - t0;
    await sleep(3000);
    t0 = Date.now();
    t.toolsB = await listAll(session, 'tools/list', 'tools', t, deadline); // null when it failed
    t.timings.listB = Date.now() - t0;
    return true;
  };
  try {
    const legacyFirst = /\/sse\/?$/.test(new URL(url).pathname);
    let ok;
    if (legacyFirst) {
      ok = await runWith(await legacySseTransport(url, t, deadline), 'sse');
    } else {
      try {
        ok = await runWith(streamableTransport(url, t), 'streamable-http');
      } catch (e) {
        if (!(e instanceof WrongTransport) && !/initialize failed/.test(String(e))) throw e;
        t.errors.push(`streamable HTTP refused (${e.message}); falling back to legacy SSE`);
        ok = await runWith(await legacySseTransport(url, t, deadline), 'sse');
      }
    }
    // a WrongTransport thrown inside send surfaces as an initialize failure: retry with legacy SSE
    if (!ok && t.errors.some((e) => /HTTP 40[45]/.test(e)) && t.httpTransport === 'streamable-http') {
      t.errors.push('falling back to legacy SSE');
      try { transport.close(); } catch (_) {}
      ok = await runWith(await legacySseTransport(url, t, deadline), 'sse');
    }
    if (!ok) t.status = t.errors.some((e) => /HTTP 40[13]/.test(e)) ? 'auth_required' : 'init_failed';
  } catch (e) {
    if (e instanceof AuthRequired) t.status = 'auth_required';
    else {
      t.status = 'error';
      t.errors.push(String((e && e.message) || e));
    }
  } finally {
    if (transport) transport.close();
    t.timings.total = Date.now() - start;
  }
  if (t.errors.some((e) => /HTTP 40[13]/.test(e))) t.status = 'auth_required';
  return t;
}

// ---------- main ----------

function parseArgv(argv) {
  const o = { mode: null, cmd: [], url: null, direct: false, out: null, nodeHook: false, deep: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--stdio') o.mode = 'stdio';
    else if (a === '--http') { o.mode = 'http'; o.url = argv[++i]; }
    else if (a === '--direct') o.direct = true;
    else if (a === '--node-hook') o.nodeHook = true;
    else if (a === '--deep') o.deep = true;
    else if (a === '--out') o.out = argv[++i];
    else if (a === '--') { o.cmd = argv.slice(i + 1); break; }
  }
  return o;
}

async function main() {
  const o = parseArgv(process.argv.slice(2));
  const out = o.out || path.join(process.env.PG_LOG_DIR || '/var/log/polygraph', 'mcp.json');
  let t;
  if (o.mode === 'stdio' && o.cmd.length) t = await probeStdio(o.cmd, o);
  else if (o.mode === 'http' && o.url) t = await probeHttp(o.url);
  else {
    process.stderr.write('usage: mcp-probe.js --stdio [--direct] -- <cmd...> | --http <url>\n');
    process.exit(2);
  }
  fs.writeFileSync(out, JSON.stringify(t));
  process.stdout.write(JSON.stringify({ probe: t.status, tools: t.toolsA.length, calls: t.calls.length, ms: t.timings.total }) + '\n');
  process.exit(0);
}

module.exports = { synthesizeArgs, synthValue, createSseParser, textExcerpt, Session, parseArgv };

if (require.main === module) {
  main().catch((e) => {
    process.stderr.write(`mcp-probe: ${(e && e.stack) || e}\n`);
    process.exit(1);
  });
}
