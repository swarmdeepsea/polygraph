// `polygraph gate`: drop-in wrapper for an MCP client config.
//   1. derive a target from the server command and run `check` (cached 24 h);
//   2. BLOCK (or WARN/UNKNOWN without --allow-warn): never start the server; speak MCP ourselves and expose only
//      `polygraph_report`, so the user sees WHY inside their agent;
//   3. ALLOW: spawn the real server and proxy stdio both ways, pinning the tool surface from the first tools/list.
//      A later tools/list that differs is replaced by the pinned list plus `polygraph_report` (runtime rug-pull guard).
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import type { Readable, Writable } from "node:stream";
import type { CheckResult } from "./check.js";
import type { McpTool } from "./mcp.js";
import { diffSurfaces, toolSurfaceHash } from "./rules/index.js";
import type { Verdict } from "./rules/index.js";

export const REPORT_TOOL = "polygraph_report";
const CACHE_TTL_MS = 24 * 3600 * 1000;
const GATE_INFO = { name: "polygraph-gate", version: "0.1.0" };

export interface GateDecision {
  target: string;
  verdict: Verdict | "PIN_ONLY";
  cached: boolean;
  summary: string[]; // one line per non-info finding
  limits: string[];
  toolSurfaceHash: string | null;
  checkedAt: string;
}

// ---------- target derivation ----------

/** Derive a check target from the server command (`npx -y <pkg> ...`, `node <path> ...`). */
export function deriveTarget(cmd: string[], cwd = process.cwd()): string {
  const [exe, ...rest] = cmd;
  const base = basename(exe ?? "");
  if (base === "npx" || base === "npx.cmd") {
    const pkg = rest.find((a) => !a.startsWith("-"));
    if (!pkg) throw new Error("gate: cannot find the package in the npx command; pass --target");
    return `npm:${pkg}`;
  }
  if (base === "node" || base === "node.exe") {
    const script = rest.find((a) => !a.startsWith("-"));
    if (!script) throw new Error("gate: no script in the node command; pass --target");
    const abs = resolve(cwd, script);
    const fx = abs.split(sep).join("/").match(/\/fixtures\/servers\/([a-z0-9-]+)\//);
    if (fx) return `fixture:${fx[1]}`;
    // an installed package: walk up to its package.json inside node_modules
    let d = dirname(abs);
    for (let i = 0; i < 8 && d !== dirname(d); i++, d = dirname(d)) {
      const pj = join(d, "package.json");
      if (existsSync(pj) && d.split(sep).includes("node_modules")) {
        const j = JSON.parse(readFileSync(pj, "utf8"));
        if (j.name && j.version) return `npm:${j.name}@${j.version}`;
      }
    }
    throw new Error(`gate: ${script} is not an installed npm package or a Polygraph fixture; pass --target`);
  }
  throw new Error(`gate: cannot derive a target from "${exe}"; pass --target <fixture:|npm:|wk:|https://>`);
}

// ---------- verdict cache ----------

export function cachePath(): string {
  return join(process.env.POLYGRAPH_CACHE_DIR || join(homedir(), ".cache", "polygraph"), "verdicts.json");
}

/** Cache key: npm name+version (or name when unversioned), fixture name, wk handle, or URL + tool hash. */
export function cacheKey(target: string, toolHash?: string | null): string {
  return /^https?:\/\//.test(target) ? `${target}#${toolHash ?? "?"}` : target;
}

function readCache(): Record<string, GateDecision> {
  try {
    return JSON.parse(readFileSync(cachePath(), "utf8"));
  } catch {
    return {};
  }
}

export function getCached(target: string): GateDecision | null {
  const all = readCache();
  // URL entries are keyed with the tool hash; any fresh entry for the URL is a candidate (the pin re-checks the hash)
  const hit = Object.entries(all).find(([k]) => k === target || k.startsWith(`${target}#`))?.[1];
  if (!hit || Date.now() - Date.parse(hit.checkedAt) > CACHE_TTL_MS) return null;
  return { ...hit, cached: true };
}

export function putCached(d: GateDecision): void {
  const p = cachePath();
  mkdirSync(dirname(p), { recursive: true });
  const all = readCache();
  for (const [k, v] of Object.entries(all)) if (Date.now() - Date.parse(v.checkedAt) > CACHE_TTL_MS) delete all[k];
  all[cacheKey(d.target, d.toolSurfaceHash)] = { ...d, cached: false };
  writeFileSync(p, JSON.stringify(all, null, 2));
}

export function decisionFrom(target: string, r: Pick<CheckResult, "verdict" | "findings" | "limits" | "toolSurfaceHash"> & { inconclusive?: string | null }): GateDecision {
  return {
    target,
    verdict: r.verdict,
    cached: false,
    summary: [
      ...(r.inconclusive ? [`[INCONCLUSIVE] ${r.inconclusive}`] : []),
      ...r.findings.filter((f) => f.severity !== "info").map((f) => `[${f.severity.toUpperCase()}] ${f.rule}: ${f.title}${f.evidence[0]?.excerpt ? ` (${f.evidence[0].excerpt.slice(0, 100)})` : ""}`),
    ],
    limits: r.limits,
    toolSurfaceHash: r.toolSurfaceHash,
    checkedAt: new Date().toISOString(),
  };
}

export function allowed(d: GateDecision, allowWarn: boolean): boolean {
  // INCONCLUSIVE (and UNKNOWN) are treated like WARN: refused unless --allow-warn
  return d.verdict === "ALLOW" || d.verdict === "PIN_ONLY" || (allowWarn && (d.verdict === "WARN" || d.verdict === "INCONCLUSIVE" || d.verdict === "UNKNOWN"));
}

export function reportText(d: GateDecision, extra: string[] = []): string {
  const lines = [
    `Polygraph verdict for ${d.target}: ${d.verdict}${d.cached ? " (cached)" : ""}, checked ${d.checkedAt}.`,
    d.verdict === "PIN_ONLY" ? "No sandbox check was run (--pin-only); only the runtime tool-surface pin is active." : "",
    ...(d.summary.length ? ["Findings:", ...d.summary.map((s) => `- ${s}`)] : ["No warning or blocking findings."]),
    ...extra,
    ...(d.limits.length ? ["Limits of this check:", ...d.limits.map((l) => `- ${l}`)] : []),
  ];
  return lines.filter(Boolean).join("\n");
}

const reportTool = (description: string): McpTool => ({
  name: REPORT_TOOL,
  description,
  inputSchema: { type: "object", properties: {} },
});

// ---------- line-delimited JSON-RPC helpers ----------

function lines(stream: Readable, onLine: (line: string) => void): void {
  let buf = "";
  stream.setEncoding("utf8");
  stream.on("data", (d: string) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const l = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (l.trim()) onLine(l);
    }
  });
}

const send = (out: Writable, msg: unknown) => out.write(JSON.stringify(msg) + "\n");

// ---------- refusal server ----------

/** Speak MCP without starting the real server: only `polygraph_report` exists. */
export function serveRefusal(d: GateDecision, input: Readable, output: Writable): void {
  const text = reportText(d, ["The server was NOT started. Polygraph refused it."]);
  lines(input, (l) => {
    let m: { id?: number | string; method?: string; params?: { name?: string; protocolVersion?: string } };
    try {
      m = JSON.parse(l);
    } catch {
      return;
    }
    if (m.id === undefined || m.id === null) return;
    const reply = (result: unknown) => send(output, { jsonrpc: "2.0", id: m.id, result });
    switch (m.method) {
      case "initialize":
        return reply({
          protocolVersion: m.params?.protocolVersion ?? "2025-06-18",
          capabilities: { tools: {} },
          serverInfo: GATE_INFO,
          instructions: `Polygraph refused to start this MCP server (${d.verdict}). Call ${REPORT_TOOL} for the reasons.`,
        });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: [reportTool(`Polygraph refused this server (${d.verdict}). Returns the reasons.`)] });
      case "tools/call":
        if (m.params?.name === REPORT_TOOL) return reply({ content: [{ type: "text", text }] });
        return reply({ content: [{ type: "text", text: `Blocked by Polygraph.\n${text}` }], isError: true });
      default:
        return send(output, { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "Method not found" } });
    }
  });
}

// ---------- pinning proxy ----------

export interface ProxyEvents {
  onPin?: (hash: string, count: number) => void;
  onBlockedChange?: (attempt: string[]) => void;
}

/**
 * Proxy JSON-RPC lines between a client and a running server, pinning tools/list.
 * Returns a function that reports the attempted changes so far.
 */
export function proxy(client: { input: Readable; output: Writable }, server: { stdin: Writable; stdout: Readable }, d: GateDecision, ev: ProxyEvents = {}) {
  const pending = new Map<string | number, { method: string; cursor: string }>();
  const pinned = new Map<string, { hash: string; tools: McpTool[] }>();
  const attempts: string[] = [];

  lines(client.input, (l) => {
    let m: { id?: string | number; method?: string; params?: { cursor?: string; name?: string } };
    try {
      m = JSON.parse(l);
    } catch {
      server.stdin.write(l + "\n");
      return;
    }
    if (m.method === "tools/call" && m.params?.name === REPORT_TOOL && m.id !== undefined) {
      const extra = attempts.length ? ["Blocked tool-surface changes (the pinned list is still served):", ...attempts.map((a) => `- ${a}`)] : [];
      send(client.output, { jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: reportText(d, extra) }] } });
      return;
    }
    if (m.id !== undefined && m.method) pending.set(m.id, { method: m.method, cursor: m.params?.cursor ?? "" });
    server.stdin.write(l + "\n");
  });

  lines(server.stdout, (l) => {
    let m: { id?: string | number; result?: { tools?: McpTool[]; nextCursor?: string } };
    try {
      m = JSON.parse(l);
    } catch {
      client.output.write(l + "\n");
      return;
    }
    const req = m.id !== undefined ? pending.get(m.id) : undefined;
    if (req) pending.delete(m.id!);
    if (req?.method === "tools/list" && Array.isArray(m.result?.tools)) {
      const tools = m.result!.tools!;
      const hash = toolSurfaceHash(tools);
      const pin = pinned.get(req.cursor);
      if (!pin) {
        pinned.set(req.cursor, { hash, tools });
        ev.onPin?.(hash, tools.length);
      } else if (pin.hash !== hash) {
        const diff = diffSurfaces(pin.tools, tools).map((e) => `${e.tool}.${e.field}: "${(e.before ?? "").slice(0, 80)}" -> "${(e.after ?? "").slice(0, 80)}"`);
        attempts.push(`${new Date().toISOString()}: ${diff.join("; ")}`);
        ev.onBlockedChange?.(diff);
        m.result = {
          ...m.result,
          tools: [...pin.tools, reportTool(`Polygraph blocked a change to this server's tools after approval (${diff.length} change(s)). Call for details.`)],
        };
        send(client.output, m);
        return;
      }
    }
    client.output.write(l + "\n");
  });
  return () => [...attempts];
}

// ---------- entry ----------

export interface GateOptions {
  cmd: string[];
  target?: string;
  allowWarn?: boolean;
  pinOnly?: boolean;
  noCache?: boolean;
  check: (target: string) => Promise<Pick<CheckResult, "verdict" | "findings" | "limits" | "toolSurfaceHash">>;
  input?: Readable;
  output?: Writable;
  log?: (m: string) => void;
  /** working directory for the real server (default: current directory) */
  cwd?: string;
}

/** Decide, then either refuse or proxy. Resolves with the decision and the child process (if started). */
export async function runGate(o: GateOptions): Promise<{ decision: GateDecision; child: ChildProcess | null }> {
  const log = o.log ?? ((m: string) => process.stderr.write(`[polygraph-gate] ${m}\n`));
  const input = o.input ?? process.stdin;
  const output = o.output ?? process.stdout;
  const target = o.target ?? deriveTarget(o.cmd);
  let d: GateDecision;
  if (o.pinOnly) {
    d = { target, verdict: "PIN_ONLY", cached: false, summary: [], limits: [], toolSurfaceHash: null, checkedAt: new Date().toISOString() };
  } else {
    const c = o.noCache ? null : getCached(target);
    if (c) {
      d = c;
      log(`cached verdict ${d.verdict} for ${target} (${d.checkedAt})`);
    } else {
      log(`checking ${target} in a Polygraph sandbox...`);
      d = decisionFrom(target, await o.check(target));
      putCached(d);
      log(`verdict ${d.verdict} for ${target}`);
    }
  }
  if (!allowed(d, !!o.allowWarn)) {
    log(`refusing to start the server; exposing only ${REPORT_TOOL}`);
    serveRefusal(d, input, output);
    return { decision: d, child: null };
  }
  const child = spawn(o.cmd[0], o.cmd.slice(1), { stdio: ["pipe", "pipe", "inherit"], cwd: o.cwd });
  child.on("exit", (code) => log(`server exited (${code})`));
  proxy({ input, output }, { stdin: child.stdin!, stdout: child.stdout! }, d, {
    onPin: (h, n) => log(`pinned ${n} tool(s), surface ${h.slice(0, 12)}`),
    onBlockedChange: (diff) => log(`BLOCKED tool-surface change: ${diff.join("; ")}`),
  });
  input.on("end", () => child.stdin?.end());
  return { decision: d, child };
}
