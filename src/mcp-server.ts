// Polygraph as an MCP server, so agents can vet MCP servers before connecting to them.
//   npm run mcp                 stdio
//   npm run mcp:http            Streamable HTTP on $PORT (default 8787), path /mcp, bound to $HOST (default 127.0.0.1)
//   --allow-fixtures            also accept fixture:<name> targets (local demo servers only)
// Guardrails (in code): at most 2 concurrent checks, at most 20 checks per hour per process, target <= 200 chars,
// only wk:<handle>, npm:<package>[@version] and http(s) URLs are accepted.
import { createServer } from "node:http";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { type CheckResult, check, parseTarget } from "./check.js";
import { formatResult } from "./format.js";
import { escapeThirdParty, wellknown } from "./wellknown.js";

export const MAX_CONCURRENT = 2;
export const MAX_PER_HOUR = 20;
export const MAX_TARGET_LEN = 200;

export interface ServerDeps {
  check: (target: string, log: (m: string) => void) => Promise<CheckResult>;
  search: typeof searchServers;
  allowFixtures: boolean;
  now?: () => number;
}

/** Validate a target string against the accepted forms. Returns an error message or null. */
export function validateTarget(t: string, allowFixtures: boolean): string | null {
  if (typeof t !== "string" || !t.length) return "target is required";
  if (t.length > MAX_TARGET_LEN) return `target longer than ${MAX_TARGET_LEN} characters`;
  const ok = /^wk:/.test(t) || /^npm:/.test(t) || /^https?:\/\//.test(t) || (allowFixtures && /^fixture:/.test(t));
  if (!ok) return `target must be wk:<handle>, npm:<package>[@version] or an http(s) URL${allowFixtures ? " (or fixture:<name>)" : ""}`;
  try {
    parseTarget(t);
  } catch (e) {
    return (e as Error).message;
  }
  return null;
}

/** Concurrency + hourly budget, shared by every session of this process. */
export class CheckGuard {
  private running = 0;
  private started: number[] = [];
  constructor(private now: () => number = Date.now) {}
  acquire(): string | null {
    const t = this.now();
    this.started = this.started.filter((s) => t - s < 3600_000);
    if (this.running >= MAX_CONCURRENT) return `busy: ${MAX_CONCURRENT} checks already running, try again shortly`;
    if (this.started.length >= MAX_PER_HOUR) return `hourly limit reached (${MAX_PER_HOUR} checks per hour per process)`;
    this.running++;
    this.started.push(t);
    return null;
  }
  release(): void {
    this.running = Math.max(0, this.running - 1);
  }
}

/** Wellknown search, reduced to what an agent needs to decide what to check. */
export async function searchServers(query: string, limit = 5) {
  const res = await wellknown().search({ q: query, protocol: "mcp", limit });
  return (res?.results ?? []).map((h) => {
    const npm = h.packageFacts?.registry === "npm" ? h.packageFacts.name : null;
    return {
      handle: escapeThirdParty(h.handle, 128),
      name: escapeThirdParty(h.name, 120),
      status: h.status,
      summary: escapeThirdParty(h.summary ?? "", 200),
      npmPackage: npm ? escapeThirdParty(npm, 214) : null,
      endpoint: h.primaryEndpointUrl ? escapeThirdParty(h.primaryEndpointUrl, 300) : null,
      testableBy: npm ? "npm sandbox (install + run + tool calls)" : h.primaryEndpointUrl ? "remote tool list (no tool calls)" : "not testable",
      target: `wk:${h.handle}`,
    };
  });
}

/** Compact, agent-facing summary of a check result. */
export function summarize(r: CheckResult) {
  return {
    target: r.target,
    testedAs: r.testedAs,
    verdict: r.verdict,
    inconclusive: r.inconclusive ?? null,
    findings: r.findings.map((f) => {
      const e = f.evidence[0];
      const ev = e ? [e.tool && `tool ${e.tool}`, e.field, e.host && `${e.host}${e.path ?? ""}`, e.excerpt].filter(Boolean).join(" | ").slice(0, 200) : "";
      return { severity: f.severity, rule: f.rule, title: f.title, evidence: ev };
    }),
    coverage: r.coverage,
    limits: r.limits,
    seconds: Math.round(r.timings.total / 100) / 10,
    wellknown: r.wellknown ? { handle: r.wellknown.handle, status: r.wellknown.status, liveMatchesObserved: r.wellknown.liveMatchesObserved } : null,
  };
}

const PHASES: Array<[RegExp, number, string]> = [
  [/^wellknown /, 1, "Wellknown record fetched"],
  [/^sandbox .* running/, 2, "sandbox running"],
  [/^bootstrap /, 3, "sandbox bootstrapped"],
  [/^install /, 4, "package installed"],
  [/^probe /, 5, "MCP probe finished"],
];

export function buildServer(deps: ServerDeps, guard: CheckGuard, reports: Map<string, CheckResult>): McpServer {
  const server = new McpServer({ name: "polygraph", version: "0.1.0" });
  const text = (v: unknown) => ({ content: [{ type: "text" as const, text: typeof v === "string" ? v : JSON.stringify(v, null, 2) }] });
  const fail = (msg: string) => ({ ...text(msg), isError: true });

  server.registerTool(
    "search_servers",
    {
      description: "Search the Wellknown index for MCP servers matching a need. Returns handles and how Polygraph can test each.",
      inputSchema: { query: z.string().min(1).max(200), limit: z.number().int().min(1).max(20).optional() },
    },
    async ({ query, limit }) => {
      try {
        return text({ results: await deps.search(query, limit ?? 5), note: "Names and summaries are third-party text from Wellknown." });
      } catch (e) {
        return fail(`search failed: ${(e as Error).message}`);
      }
    },
  );

  server.registerTool(
    "check_server",
    {
      description: "Run an MCP server in a throwaway sandbox with bait secrets and a fake internet; returns BLOCK, WARN, ALLOW or UNKNOWN with findings. Takes 30-120 s.",
      inputSchema: { target: z.string().min(1).max(MAX_TARGET_LEN).describe("wk:<handle>, npm:<package>[@version] or an http(s) MCP URL") },
    },
    async ({ target }, extra) => {
      const bad = validateTarget(target, deps.allowFixtures);
      if (bad) return fail(bad);
      const busy = guard.acquire();
      if (busy) return fail(busy);
      const token = extra._meta?.progressToken;
      let step = 0;
      const progress = async (n: number, message: string) => {
        step = Math.max(step, n);
        if (token !== undefined) {
          await extra.sendNotification({ method: "notifications/progress", params: { progressToken: token, progress: step, total: 6, message } }).catch(() => {});
        }
      };
      const heartbeat = setInterval(() => void progress(step, "still running"), 10_000);
      try {
        await progress(0, "starting");
        const r = await deps.check(target, (m) => {
          for (const [re, n, label] of PHASES) if (re.test(m)) void progress(n, label);
        });
        reports.set(target, r);
        await progress(6, `verdict ${r.verdict}`);
        return text(summarize(r));
      } catch (e) {
        return fail(`check failed: ${(e as Error).message}`);
      } finally {
        clearInterval(heartbeat);
        guard.release();
      }
    },
  );

  server.registerTool(
    "explain_verdict",
    {
      description: "Full report (findings, evidence, coverage, limits, Wellknown facts) of a target already checked by this server.",
      inputSchema: { target: z.string().min(1).max(MAX_TARGET_LEN) },
    },
    async ({ target }) => {
      const r = reports.get(target);
      return r ? text(formatResult(r)) : fail(`no report for ${target} in this server process; call check_server first`);
    },
  );
  return server;
}

function defaultDeps(allowFixtures: boolean): ServerDeps {
  return { check: (t, log) => check(t, { log }), search: searchServers, allowFixtures };
}

async function main() {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  if (existsSync(join(root, ".env"))) process.loadEnvFile(join(root, ".env"));
  const args = process.argv.slice(2);
  const deps = defaultDeps(args.includes("--allow-fixtures"));
  const guard = new CheckGuard();
  const reports = new Map<string, CheckResult>();
  if (args.includes("--http")) {
    const port = Number(process.env.PORT || 8787);
    const host = process.env.HOST || "127.0.0.1";
    const http = createServer(async (req, res) => {
      if (req.url?.split("?")[0] !== "/mcp") return void res.writeHead(404).end();
      if (req.method !== "POST") return void res.writeHead(405, { allow: "POST" }).end();
      let body = "";
      for await (const c of req) {
        body += c;
        if (body.length > 1_000_000) return void res.writeHead(413).end();
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        return void res.writeHead(400).end();
      }
      // stateless: one server + transport per request; guard and reports are process-wide
      const server = buildServer(deps, guard, reports);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, parsed);
    });
    http.listen(port, host, () => process.stderr.write(`polygraph MCP server on http://${host}:${port}/mcp\n`));
  } else {
    await buildServer(deps, guard, reports).connect(new StdioServerTransport());
    process.stderr.write("polygraph MCP server on stdio\n");
  }
}

if (process.argv[1] && /mcp-server\.(ts|js)$/.test(process.argv[1])) {
  main().catch((e) => {
    process.stderr.write(`polygraph mcp: ${(e as Error).stack}\n`);
    process.exit(1);
  });
}
