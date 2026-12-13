// Polygraph live site and hosted MCP endpoint. Plain node:http, no framework.
//   npm run web          (PORT, default 8080)
// Routes: static web/, /api/targets, POST /api/check, /api/runs/:id[/events], /api/replays/:name/events,
//         /mcp (Streamable HTTP), /.well-known/agent-card.json, /llms.txt, /healthz
// Guardrails (in code): 2 concurrent live checks, 30 live checks/hour globally, 6/hour per IP, 6 h result cache per
// target, body <= 1 KB, target <= 200 chars, sandbox ttl 300 s, at most 150 sandbox creations per UTC day,
// at most one warm sandbox (re-warmed at most once per 10 minutes unless a check used it).
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import { extname, join, normalize, sep } from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { makeBait } from "../bait.js";
import { type CheckEvent, type CheckResult, check, parseTarget } from "../check.js";
import { bootstrapSandbox } from "../engine.js";
import { INSTALL_ALLOW } from "../install.js";
import { CheckGuard, buildServer, searchServers } from "../mcp-server.js";
import { FIXTURES_DIR, ROOT, WEB_DIR } from "../paths.js";
import { type Sandbox, createSandbox, destroy, liveCount, waitRunning } from "../sandcovery.js";

export const LIMITS = {
  concurrent: 2,
  perHourGlobal: 30,
  perHourPerIp: 6,
  cacheMs: 6 * 3600_000,
  bodyBytes: 1024,
  targetLen: 200,
  ttlSeconds: 300,
  dailySandboxes: 150,
  warmTtlSeconds: 600,
  warmUsableMs: 480_000, // hand a warm box to a check only while it has comfortable ttl left
  rewarmMs: 600_000,
  replayMaxMs: 12_000,
};
const VERSION = "0.2.0";
const ALLOW_FIXTURES_MCP = process.env.ALLOW_FIXTURES === "1";

// ---------- limiter ----------
export class Limiter {
  running = 0;
  global: number[] = [];
  perIp = new Map<string, number[]>();
  day = "";
  sandboxesToday = 0;
  constructor(private now: () => number = Date.now) {}
  private prune() {
    const t = this.now();
    this.global = this.global.filter((x) => t - x < 3600_000);
    for (const [ip, xs] of this.perIp) {
      const kept = xs.filter((x) => t - x < 3600_000);
      if (kept.length) this.perIp.set(ip, kept);
      else this.perIp.delete(ip);
    }
    const d = new Date(t).toISOString().slice(0, 10);
    if (d !== this.day) {
      this.day = d;
      this.sandboxesToday = 0;
    }
  }
  /** Reserve a live check for this IP, or return a human message explaining the refusal. */
  acquire(ip: string): string | null {
    this.prune();
    if (this.sandboxesToday >= LIMITS.dailySandboxes) return `Polygraph has used its ${LIMITS.dailySandboxes} sandboxes for today (UTC). Live examinations resume tomorrow; the recorded runs still work.`;
    if (this.running >= LIMITS.concurrent) return `Two examinations are already running. Try again in a minute, or watch a recorded run.`;
    if (this.global.length >= LIMITS.perHourGlobal) return `The site has run ${LIMITS.perHourGlobal} live examinations in the last hour, its hourly limit. Try again later, or watch a recorded run.`;
    const mine = this.perIp.get(ip) ?? [];
    if (mine.length >= LIMITS.perHourPerIp) return `You have started ${LIMITS.perHourPerIp} live examinations in the last hour, the per-visitor limit. Try again later, or watch a recorded run.`;
    const t = this.now();
    this.running++;
    this.global.push(t);
    this.perIp.set(ip, [...mine, t]);
    return null;
  }
  release() {
    this.running = Math.max(0, this.running - 1);
  }
  /** Count a sandbox creation against the daily cap; false when the cap is reached. */
  takeSandbox(): boolean {
    this.prune();
    if (this.sandboxesToday >= LIMITS.dailySandboxes) return false;
    this.sandboxesToday++;
    return true;
  }
}

export function validatePublicTarget(t: unknown): string | null {
  if (typeof t !== "string" || !t.trim()) return "Give a target: fixture:<name>, wk:<handle>, npm:<package> or an https URL.";
  if (t.length > LIMITS.targetLen) return `Targets are limited to ${LIMITS.targetLen} characters.`;
  if (!/^(fixture:|wk:|npm:|https:\/\/)/.test(t)) return "Accepted targets: fixture:<name>, wk:<handle>, npm:<package>[@version] or an https:// MCP URL.";
  try {
    parseTarget(t);
  } catch (e) {
    return (e as Error).message;
  }
  return null;
}

// ---------- runs, cache, replays ----------
export interface TimedEvent extends CheckEvent {}
interface Run {
  id: string;
  target: string;
  events: TimedEvent[];
  result: unknown | null;
  error: string | null;
  done: boolean;
  listeners: Set<ServerResponse>;
  startedAt: number;
}

const runs = new Map<string, Run>();
const cache = new Map<string, { at: number; events: TimedEvent[]; result: unknown }>();

/** The result as sent to browsers: no raw sink logs, transcripts or install output. */
export function publicResult(r: CheckResult) {
  const { events: _e, transcript, install, bootstrap: _b, ...rest } = r;
  return {
    ...rest,
    install: install ? { ok: install.ok, exitCode: install.exitCode, ms: install.ms } : null,
    tools: transcript?.toolsA.map((t) => t.name) ?? [],
  };
}

function newRun(target: string): Run {
  const id = randomBytes(9).toString("base64url");
  const run: Run = { id, target, events: [], result: null, error: null, done: false, listeners: new Set(), startedAt: Date.now() };
  runs.set(id, run);
  // forget runs after an hour
  setTimeout(() => runs.delete(id), 3600_000).unref();
  return run;
}

function sse(res: ServerResponse, event: string, data: unknown) {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function pushEvent(run: Run, e: TimedEvent) {
  run.events.push(e);
  for (const l of run.listeners) sse(l, "progress", e);
}

function finish(run: Run, result: unknown, error: string | null) {
  run.result = result;
  run.error = error;
  run.done = true;
  for (const l of run.listeners) {
    if (error) sse(l, "failure", { error });
    else sse(l, "result", result);
    l.end();
  }
  run.listeners.clear();
}

/** Play recorded events into a run with their original spacing, compressed to at most 12 s overall. */
export function replayTimeline(events: TimedEvent[], maxMs = LIMITS.replayMaxMs): Array<{ at: number; e: TimedEvent }> {
  const last = events.length ? events[events.length - 1].t : 0;
  const scale = last > maxMs ? maxMs / last : 1;
  return events.map((e) => ({ at: Math.round(e.t * scale), e }));
}

function playInto(run: Run, events: TimedEvent[], result: unknown) {
  const tl = replayTimeline(events);
  for (const { at, e } of tl) setTimeout(() => pushEvent(run, e), at).unref();
  setTimeout(() => finish(run, result, null), (tl.at(-1)?.at ?? 0) + 400).unref();
}

function loadReplays(): Record<string, { name: string; target: string; recordedAt: string; verdict: string; events: TimedEvent[]; result: unknown }> {
  const dir = join(WEB_DIR, "replays");
  const out: Record<string, any> = {};
  if (!existsSync(dir)) return out;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    try {
      const j = JSON.parse(readFileSync(join(dir, f), "utf8"));
      out[f.replace(/\.json$/, "")] = { name: f.replace(/\.json$/, ""), ...j };
    } catch {
      /* skip a broken file */
    }
  }
  return out;
}

// ---------- warm sandbox ----------
const live = new Set<string>(); // sandbox ids this process created
let warm: { sb: Sandbox | null; ready: Promise<Sandbox | null>; createdAt: number } | null = null;
let lastWarmStart = 0;
let warmUsedSinceLastStart = true;

function startWarm(limiter: Limiter, log: (m: string) => void) {
  if (warm || !process.env.SANDCOVERY_API_KEY || process.env.POLYGRAPH_WARM === "0") return;
  if (Date.now() - lastWarmStart < LIMITS.rewarmMs && !warmUsedSinceLastStart) return;
  if (liveCount() >= 3 || !limiter.takeSandbox()) return;
  lastWarmStart = Date.now();
  warmUsedSinceLastStart = false;
  const w: { sb: Sandbox | null; ready: Promise<Sandbox | null>; createdAt: number } = { sb: null, ready: Promise.resolve(null), createdAt: Date.now() };
  w.ready = (async () => {
    try {
      const created = await createSandbox({ ttlSeconds: LIMITS.warmTtlSeconds });
      live.add(created.id);
      const sb = await waitRunning(created.id);
      await bootstrapSandbox(sb, makeBait("warm"), INSTALL_ALLOW);
      w.sb = sb;
      log(`warm sandbox ${sb.id} ready in ${Date.now() - w.createdAt} ms`);
      // drop it before its ttl runs out if nobody used it
      setTimeout(() => {
        if (warm === w) {
          warm = null;
          void destroy(sb.id).finally(() => live.delete(sb.id));
          log(`warm sandbox ${sb.id} expired unused`);
        }
      }, LIMITS.warmUsableMs).unref();
      return sb;
    } catch (e) {
      log(`warm sandbox failed: ${(e as Error).message}`);
      if (warm === w) warm = null;
      return null;
    }
  })();
  warm = w;
}

/** Take the warm box if it is ready and young enough; the caller owns (and destroys) it afterwards. */
async function takeWarm(): Promise<Sandbox | null> {
  const w = warm;
  if (!w || Date.now() - w.createdAt > LIMITS.warmUsableMs) return null;
  // wait briefly for a box that is still booting; a check should not wait longer than a cold create
  const sb = await Promise.race([w.ready, new Promise<null>((r) => setTimeout(() => r(null), 8000))]);
  if (!sb || warm !== w) return null;
  warm = null;
  warmUsedSinceLastStart = true;
  return sb;
}

// ---------- live checks ----------
async function startCheck(target: string, limiter: Limiter, log: (m: string) => void, deep = false): Promise<{ run: Run; warm: boolean }> {
  const run = newRun(target);
  const sb = await takeWarm();
  if (!sb && !limiter.takeSandbox()) {
    limiter.release();
    throw new Error(`Polygraph has used its ${LIMITS.dailySandboxes} sandboxes for today (UTC).`);
  }
  const t0 = Date.now();
  const onEvent = (e: CheckEvent) => pushEvent(run, e);
  if (sb) live.add(sb.id);
  check(target, { onEvent, deep, ttlSeconds: LIMITS.ttlSeconds, sandbox: sb ?? undefined, log: (m) => log(`[${run.id}] ${m}`) })
    .then((r) => {
      const pub = publicResult(r);
      const clickToVerdict = Date.now() - t0;
      log(`[${run.id}] ${target} -> ${r.verdict} in ${clickToVerdict} ms (${sb ? "warm" : "cold"} sandbox)`);
      cache.set(deep ? `${target}#deep` : target, { at: Date.now(), events: run.events, result: { ...pub, clickToVerdictMs: clickToVerdict, warm: !!sb } });
      finish(run, { ...pub, clickToVerdictMs: clickToVerdict, warm: !!sb }, null);
    })
    .catch((e) => {
      log(`[${run.id}] ${target} failed: ${(e as Error).message}`);
      finish(run, null, (e as Error).message.slice(0, 300));
    })
    .finally(() => {
      limiter.release();
      if (sb) live.delete(sb.id);
    });
  return { run, warm: !!sb };
}

// ---------- http helpers ----------
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml",
};
const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "content-security-policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'",
};

function send(res: ServerResponse, status: number, body: unknown, type = "application/json; charset=utf-8") {
  const data = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(status, { "content-type": type, ...SECURITY_HEADERS });
  res.end(data);
}

function clientIp(req: IncomingMessage): string {
  const fly = req.headers["fly-client-ip"];
  return (Array.isArray(fly) ? fly[0] : fly) || req.socket.remoteAddress || "unknown";
}

async function readBody(req: IncomingMessage, max: number): Promise<string | null> {
  let size = 0;
  const chunks: Buffer[] = [];
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > max) return null;
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function serveStatic(req: IncomingMessage, res: ServerResponse, urlPath: string): boolean {
  const rel = urlPath === "/" ? "index.html" : decodeURIComponent(urlPath.slice(1));
  const file = normalize(join(WEB_DIR, rel));
  if (!file.startsWith(WEB_DIR + sep) || !existsSync(file) || !statSync(file).isFile()) return false;
  const type = TYPES[extname(file)] ?? "application/octet-stream";
  const cacheHdr = /\/fonts\//.test(file) ? "public, max-age=31536000, immutable" : "public, max-age=300";
  res.writeHead(200, { "content-type": type, "cache-control": cacheHdr, ...SECURITY_HEADERS });
  res.end(readFileSync(file));
  return true;
}

function fixtureList() {
  return readdirSync(FIXTURES_DIR)
    .filter((d) => d !== "_lib" && existsSync(join(FIXTURES_DIR, d, "package.json")))
    .map((d) => {
      const desc = String(JSON.parse(readFileSync(join(FIXTURES_DIR, d, "package.json"), "utf8")).description ?? "");
      const m = /^Polygraph planted MCP server: (.*?) \(expected ([A-Z ]+?)(?: by design)?(?:, [^)]*)?\)$/.exec(desc);
      return { name: d, target: `fixture:${d}`, description: m ? m[1] : desc, expected: m ? m[2].trim() : null };
    });
}

/** Six named third-party servers, ONLY from the ALLOW rows of the Wellknown benchmark. */
function cleanServers() {
  const f = join(WEB_DIR, "data", "benchmark-wellknown.json");
  if (!existsSync(f)) return [];
  const rows = JSON.parse(readFileSync(f, "utf8")).rows as Array<{ name: string | null; verdict: string; kind: string; tested: string | null }>;
  return rows.filter((r) => r.verdict === "ALLOW" && r.name).slice(0, 6).map((r) => ({ name: r.name, target: `wk:${r.name}`, kind: r.kind, testedAs: r.tested }));
}

function agentCard(origin: string) {
  return {
    name: "Polygraph",
    description: "Lie detector for MCP servers: runs a server in a throwaway sandbox with bait secrets and a fake internet, then returns BLOCK, WARN, INCONCLUSIVE or ALLOW with the captured evidence.",
    url: origin,
    version: VERSION,
    provider: { organization: "swarmdeepsea", url: "https://github.com/swarmdeepsea/polygraph" },
    documentationUrl: "https://github.com/swarmdeepsea/polygraph",
    capabilities: { streaming: true, pushNotifications: false },
    defaultInputModes: ["text/plain", "application/json"],
    defaultOutputModes: ["application/json", "text/plain"],
    mcp: { endpoint: `${origin}/mcp`, transport: "streamable-http" },
    skills: [
      { id: "search_servers", name: "Search MCP servers", description: "Search the Wellknown index for MCP servers matching a need, with how Polygraph can test each.", tags: ["mcp", "discovery", "wellknown"] },
      { id: "check_server", name: "Check an MCP server", description: "Run an MCP server in a sandbox with bait secrets and a fake internet; returns a verdict with findings, coverage and limits.", tags: ["mcp", "security", "sandbox"] },
      { id: "explain_verdict", name: "Explain a verdict", description: "Full report of a target already checked by this server.", tags: ["mcp", "security", "report"] },
    ],
  };
}

function llmsTxt(origin: string) {
  return `# Polygraph

> Lie detector for MCP servers. Polygraph installs and runs an MCP server inside a throwaway cloud sandbox (Sandcovery) seeded with bait secrets and wired to a fake internet, talks MCP to it, and returns BLOCK, WARN, INCONCLUSIVE or ALLOW with the captured evidence.

## MCP endpoint

- ${origin}/mcp (Streamable HTTP, stateless)

## Tools

- search_servers(query, limit?): search the Wellknown index; each result says how Polygraph can test it.
- check_server(target): target is wk:<handle>, npm:<package>[@version] or an https MCP URL${ALLOW_FIXTURES_MCP ? ", or fixture:<name> (planted attack servers, enabled here)" : ""}. Takes 20 to 120 s; progress notifications are sent when the request carries a progressToken.
- explain_verdict(target): the full report of a target already checked.

## Limits

- 2 concurrent checks, ${LIMITS.perHourGlobal} per hour for the whole site, ${LIMITS.perHourPerIp} per hour per client, ${LIMITS.dailySandboxes} sandboxes per day. Results are cached for 6 hours per target.
- Each tool is called twice with benign arguments; later-triggered behaviour is not observed. Remote servers get a tool-list check only.

## More

- Web: ${origin}/
- Agent card: ${origin}/.well-known/agent-card.json
- Source: https://github.com/swarmdeepsea/polygraph
`;
}

const htmlEsc = (x: string) => x.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** What a person sees when they open /mcp in a browser. */
export function mcpPage(origin: string): string {
  const url = `${origin}/mcp`;
  const config = JSON.stringify({ mcpServers: { polygraph: { url } } }, null, 2);
  const curl = `curl -s ${url} \\\n  -H 'content-type: application/json' \\\n  -H 'accept: application/json, text/event-stream' \\\n  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Polygraph MCP endpoint</title><link rel="stylesheet" href="/styles.css"></head><body>
<header class="masthead"><p class="brand"><a class="wordmark plainlink" href="/">POLYGRAPH</a> <span class="tagline">Lie detector for MCP servers</span></p>
<nav aria-label="Links"><a href="/">Examination page</a><a href="https://github.com/swarmdeepsea/polygraph">GitHub</a></nav></header>
<main class="mcp-page">
<section><h1>This is an MCP endpoint</h1>
<p><code>${htmlEsc(url)}</code> speaks the Model Context Protocol over Streamable HTTP (stateless). Agents POST JSON-RPC here. A browser only gets this page.</p></section>
<section><h2>Three tools</h2><ul class="plain">
<li><code>search_servers(query, limit?)</code>: search the Wellknown index for MCP servers; each result says how Polygraph can test it.</li>
<li><code>check_server(target)</code>: run a server in a throwaway sandbox with fake secrets and a fake internet, return BLOCK, WARN, INCONCLUSIVE or ALLOW with evidence. Target is <code>wk:&lt;handle&gt;</code>, <code>npm:&lt;package&gt;</code> or an https URL${ALLOW_FIXTURES_MCP ? ", or <code>fixture:&lt;name&gt;</code> (planted attack servers, enabled here)" : ""}. Takes 20 to 120 s.</li>
<li><code>explain_verdict(target)</code>: the full report of a target already checked.</li></ul>
<p class="small">Limits: 2 checks at a time, ${LIMITS.perHourGlobal} per hour for the site, ${LIMITS.perHourPerIp} per hour per client. Results are cached for 6 hours.</p></section>
<section><h2>Add it to your MCP client</h2><pre class="snippet">${htmlEsc(config)}</pre></section>
<section><h2>Try it with curl</h2><pre class="snippet">${htmlEsc(curl)}</pre></section>
<section><p class="small">Machine-readable: <a href="/llms.txt">/llms.txt</a> and <a href="/.well-known/agent-card.json">agent card</a>.</p></section>
</main></body></html>`;
}

// ---------- server ----------
export function createApp(opts: { log?: (m: string) => void } = {}) {
  const log = opts.log ?? ((m: string) => process.stderr.write(`[web] ${m}\n`));
  const limiter = new Limiter();
  const replays = loadReplays();
  const mcpReports = new Map<string, CheckResult>();

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", "http://x");
    const p = url.pathname;
    const origin = `${req.headers["x-forwarded-proto"] === "https" || req.headers["fly-forwarded-port"] ? "https" : "http"}://${req.headers.host ?? "localhost"}`;
    // HEAD answers like GET on the read-only routes; Node drops the body for HEAD responses.
    const isGet = req.method === "GET" || req.method === "HEAD";
    try {
      if (isGet && p === "/healthz") return send(res, 200, { ok: true, version: VERSION, running: limiter.running, sandboxesToday: limiter.sandboxesToday, warm: !!warm });
      if (isGet && p === "/.well-known/agent-card.json") return send(res, 200, agentCard(origin));
      if (isGet && p === "/llms.txt") return send(res, 200, llmsTxt(origin), "text/plain; charset=utf-8");

      if (isGet && p === "/api/targets") {
        return send(res, 200, {
          fixtures: fixtureList(),
          servers: cleanServers(),
          replays: Object.values(replays).map((r) => ({ name: r.name, target: r.target, recordedAt: r.recordedAt, verdict: r.verdict })),
        });
      }

      if (req.method === "POST" && p === "/api/check") {
        const raw = await readBody(req, LIMITS.bodyBytes);
        if (raw === null) return send(res, 413, { error: `Request body is limited to ${LIMITS.bodyBytes} bytes.` });
        let target: unknown;
        let deep = false;
        try {
          const body = JSON.parse(raw);
          target = body.target;
          deep = body.deep === true;
        } catch {
          return send(res, 400, { error: "Send JSON: {\"target\": \"...\"}" });
        }
        const bad = validatePublicTarget(target);
        if (bad) return send(res, 400, { error: bad });
        const t = String(target).trim();
        const key = deep ? `${t}#deep` : t;
        const replayName = t.startsWith("fixture:") && replays[t.slice(8)] ? t.slice(8) : "exfil-on-call";
        const hit = cache.get(key);
        if (hit && Date.now() - hit.at < LIMITS.cacheMs) {
          const run = newRun(t);
          playInto(run, hit.events, hit.result);
          return send(res, 200, { runId: run.id, cached: { ageSeconds: Math.round((Date.now() - hit.at) / 1000) } });
        }
        const refused = limiter.acquire(clientIp(req));
        if (refused) return send(res, 429, { error: refused, replay: replayName });
        try {
          const { run, warm: w } = await startCheck(t, limiter, log, deep);
          return send(res, 202, { runId: run.id, warm: w });
        } catch (e) {
          return send(res, 429, { error: (e as Error).message, replay: replayName });
        }
      }

      const runMatch = /^\/api\/runs\/([A-Za-z0-9_-]{6,20})(\/events)?$/.exec(p);
      if (req.method === "GET" && runMatch) {
        const run = runs.get(runMatch[1]);
        if (!run) return send(res, 404, { error: "Unknown or expired run." });
        if (!runMatch[2]) return send(res, 200, { target: run.target, done: run.done, error: run.error, events: run.events, result: run.result });
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache, no-transform", connection: "keep-alive", "x-accel-buffering": "no", ...SECURITY_HEADERS });
        sse(res, "meta", { target: run.target, mode: "live" });
        for (const e of run.events) sse(res, "progress", e);
        if (run.done) {
          if (run.error) sse(res, "failure", { error: run.error });
          else sse(res, "result", run.result);
          return res.end();
        }
        run.listeners.add(res);
        const ka = setInterval(() => res.write(": keepalive\n\n"), 15000);
        req.on("close", () => {
          clearInterval(ka);
          run.listeners.delete(res);
        });
        return;
      }

      const repMatch = /^\/api\/replays\/([a-z0-9-]{1,60})\/events$/.exec(p);
      if (req.method === "GET" && repMatch) {
        const rep = replays[repMatch[1]];
        if (!rep) return send(res, 404, { error: "No such replay." });
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache, no-transform", connection: "keep-alive", ...SECURITY_HEADERS });
        sse(res, "meta", { target: rep.target, mode: "replay", recordedAt: rep.recordedAt });
        const timers: NodeJS.Timeout[] = [];
        const tl = replayTimeline(rep.events);
        for (const { at, e } of tl) timers.push(setTimeout(() => sse(res, "progress", e), at));
        timers.push(setTimeout(() => {
          sse(res, "result", { ...(rep.result as object), replay: { recordedAt: rep.recordedAt } });
          res.end();
        }, (tl.at(-1)?.at ?? 0) + 400));
        req.on("close", () => timers.forEach(clearTimeout));
        return;
      }

      if (p === "/mcp") {
        // a browser opening the endpoint gets a page that explains it; JSON-RPC clients are unaffected
        if (isGet && String(req.headers.accept ?? "").includes("text/html")) return send(res, 200, mcpPage(origin), "text/html; charset=utf-8");
        if (req.method !== "POST") return send(res, 405, { error: "POST JSON-RPC to /mcp (Streamable HTTP, stateless)." });
        const raw = await readBody(req, 64 * 1024);
        if (raw === null) return send(res, 413, { error: "Request too large." });
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw);
        } catch {
          return send(res, 400, { error: "Invalid JSON." });
        }
        const ip = clientIp(req);
        // the MCP server goes through the same limiter as the web page
        const guard = { acquire: () => limiter.acquire(ip), release: () => limiter.release() } as unknown as CheckGuard;
        const deps = {
          allowFixtures: ALLOW_FIXTURES_MCP,
          search: searchServers,
          check: async (target: string, l: (m: string) => void) => {
            const hit = cache.get(target);
            if (hit && Date.now() - hit.at < LIMITS.cacheMs && mcpReports.has(target)) return mcpReports.get(target)!;
            if (!limiter.takeSandbox()) throw new Error(`daily sandbox cap (${LIMITS.dailySandboxes}) reached`);
            const r = await check(target, { ttlSeconds: LIMITS.ttlSeconds, log: l });
            mcpReports.set(target, r);
            return r;
          },
        };
        const server = buildServer(deps, guard, mcpReports);
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        res.on("close", () => {
          void transport.close();
          void server.close();
        });
        await server.connect(transport);
        await transport.handleRequest(req, res, parsed);
        return;
      }

      if (isGet && !p.startsWith("/api/")) {
        if (req.method === "GET" && (p === "/" || p === "/index.html")) startWarm(limiter, log);
        if (serveStatic(req, res, p)) return;
      }
      return send(res, 404, { error: "Not found." });
    } catch (e) {
      log(`error on ${req.method} ${p}: ${(e as Error).stack}`);
      if (!res.headersSent) send(res, 500, { error: "Internal error." });
      else res.end();
    }
  };
  return { handler, limiter };
}

async function shutdown(log: (m: string) => void) {
  const ids = [...live];
  if (warm?.sb) ids.push(warm.sb.id);
  log(`shutting down; destroying ${ids.length} sandbox(es)`);
  await Promise.allSettled([...new Set(ids)].map((id) => destroy(id)));
  process.exit(0);
}

if (process.argv[1] && /web[\\/]server\.(ts|js)$/.test(process.argv[1])) {
  if (existsSync(join(ROOT, ".env"))) process.loadEnvFile(join(ROOT, ".env"));
  process.env.POLYGRAPH_MAX_LIVE ??= "3"; // two checks plus one warm box
  const log = (m: string) => process.stderr.write(`[web] ${new Date().toISOString()} ${m}\n`);
  const { handler } = createApp({ log });
  const port = Number(process.env.PORT || 8080);
  createServer(handler).listen(port, process.env.HOST || "0.0.0.0", () => log(`listening on :${port} (fixtures over MCP: ${ALLOW_FIXTURES_MCP})`));
  process.on("SIGTERM", () => void shutdown(log));
  process.on("SIGINT", () => void shutdown(log));
}
