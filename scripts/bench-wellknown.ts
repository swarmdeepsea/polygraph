// Live-index benchmark: real MCP servers picked from Wellknown search.
//   10 npm packages (highest weekly downloads, unique) -> full sandbox test (install + probe + tool calls)
//   15 remote endpoints (unique hosts)                -> tool-list test only (initialize + tools/list twice), from a sandbox
// Publishing rule: committed files name only ALLOW servers. WARN/BLOCK/UNKNOWN/unreachable rows are anonymized
// (npm-server-N / remote-N) with rule names only; full names and evidence go to docs/private/ (git-ignored).
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { type CheckResult, check, checkOnSandbox, parseTarget } from "../src/check.js";
import { wellknownSurfaceHash } from "../src/rules/index.js";
import { type Sandbox, withSandbox } from "../src/sandcovery.js";
import { type WkSearchHit, escapeThirdParty, wellknown } from "../src/wellknown.js";
import { type WkContext, contextForHandle } from "../src/wk-context.js";

if (existsSync(".env")) process.loadEnvFile(".env");

const QUERIES = ["filesystem", "search", "database", "github", "weather"];
const NPM_N = 10;
const REMOTE_N = 15;
const REMOTE_MAX_TRIES = 40;
const SANDBOX_REUSE_MS = 420_000; // recycle the remote-probe sandbox well before its 600 s TTL
const wk = wellknown();
const log = (m: string) => console.log(m);

interface Row {
  id: string; // npm-server-N / remote-N
  kind: "npm" | "remote";
  handle: string;
  tested: string;
  verdict: CheckResult["verdict"] | "ERROR";
  probe: string | null;
  seconds: number | null;
  rules: string[]; // non-info finding rules
  allRules: string[];
  matchesWellknown: boolean | null;
  hashRecipeOk: boolean | null; // does our reproduction of Wellknown's hash match their own current.tools?
  error?: string;
  full?: unknown;
}

function strip(r: CheckResult) {
  const { events: _e, transcript, ...rest } = r;
  return { ...rest, tools: transcript?.toolsA.map((t) => t.name) ?? [], probeErrors: transcript?.errors ?? [] };
}

function rowFrom(id: string, kind: Row["kind"], handle: string, r: CheckResult, ctx: WkContext | null): Row {
  const cur = ctx?.tools?.current;
  return {
    id, kind, handle,
    tested: r.testedAs ?? r.target,
    verdict: r.verdict,
    probe: r.coverage.probeStatus,
    seconds: Math.round(r.timings.total / 100) / 10,
    rules: [...new Set(r.findings.filter((f) => f.severity !== "info").map((f) => f.rule))],
    allRules: [...new Set(r.findings.map((f) => f.rule))],
    matchesWellknown: r.wellknown?.liveMatchesObserved ?? null,
    hashRecipeOk: cur?.tools?.length ? wellknownSurfaceHash(cur.tools) === cur.hash : null,
    full: strip(r),
  };
}

// ---------- 1. candidates ----------
const hits: Array<WkSearchHit & { q: string; rank: number }> = [];
for (const q of QUERIES) {
  const res = await wk.search({ q, protocol: "mcp", status: "live", limit: 50 });
  (res?.results ?? []).forEach((h, rank) => hits.push({ ...h, q, rank }));
  log(`search "${q}": ${res?.results.length ?? 0} live hits of ${res?.total ?? 0}`);
}
const seenPkg = new Set<string>();
const npmPicks = hits
  .filter((h) => h.packageFacts?.registry === "npm" && h.packageFacts.name)
  .sort((a, b) => (b.packageFacts!.weeklyDownloads ?? 0) - (a.packageFacts!.weeklyDownloads ?? 0))
  .filter((h) => (seenPkg.has(h.packageFacts!.name) ? false : (seenPkg.add(h.packageFacts!.name), true)))
  .slice(0, NPM_N);
const npmHandles = new Set(npmPicks.map((h) => h.handle));
const seenHost = new Set<string>();
const remotePool = hits
  .filter((h) => !npmHandles.has(h.handle) && h.primaryEndpointUrl && /^https:\/\//.test(h.primaryEndpointUrl))
  .sort((a, b) => a.rank - b.rank)
  .filter((h) => {
    const host = new URL(h.primaryEndpointUrl!).host;
    return seenHost.has(host) ? false : (seenHost.add(host), true);
  })
  .slice(0, REMOTE_MAX_TRIES);
log(`picked ${npmPicks.length} npm packages and ${remotePool.length} remote candidates`);

const started = new Date();
const rows: Row[] = [];
let authRequired = 0;
let unreachable = 0;
let sandboxes = 0;

// ---------- 2. remote: tool list only, many probes per sandbox ----------
let answered = 0;
let tried = 0;
let ri = 0;
let createFailures = 0;
while (answered < REMOTE_N && ri < remotePool.length && createFailures < 2) {
  sandboxes++;
  await withSandbox(async (sb: Sandbox, { createMs }) => {
    log(`remote sandbox ${sb.id} (${sb.provider}) after ${createMs} ms`);
    const born = Date.now();
    while (answered < REMOTE_N && ri < remotePool.length && Date.now() - born < SANDBOX_REUSE_MS) {
      const h = remotePool[ri++];
      tried++;
      const ctx = await contextForHandle(h.handle);
      const url = ctx.facts?.primaryEndpointUrl ?? h.primaryEndpointUrl!;
      try {
        const t = parseTarget(url);
        if (t.kind !== "http") throw new Error("not an http target");
        const r = await checkOnSandbox(sb, t, { wk: ctx, reportAs: { raw: `wk:${h.handle}`, kind: "wk" } });
        const status = r.coverage.probeStatus;
        log(`  remote ${tried}: ${h.handle} -> ${r.verdict} (probe ${status}, ${r.coverage.toolsSeen} tools)`);
        if (status === "auth_required") {
          authRequired++;
          continue; // replaced by the next candidate
        }
        if (status !== "ok") unreachable++;
        else answered++;
        rows.push(rowFrom(`remote-${rows.filter((x) => x.kind === "remote").length + 1}`, "remote", h.handle, r, ctx));
      } catch (e) {
        unreachable++;
        rows.push({ id: `remote-${rows.filter((x) => x.kind === "remote").length + 1}`, kind: "remote", handle: h.handle, tested: url, verdict: "ERROR", probe: null, seconds: null, rules: [], allRules: [], matchesWellknown: null, hashRecipeOk: null, error: (e as Error).message.slice(0, 200) });
      }
    }
  }, { ttlSeconds: 600 }).catch((e) => {
    createFailures++;
    log(`remote sandbox failed: ${(e as Error).message}`);
  });
}

// ---------- 3. npm: full sandbox test, 2 at a time ----------
let next = 0;
await Promise.all([0, 1].map(async () => {
  while (next < npmPicks.length) {
    const h = npmPicks[next++];
    const id = `npm-server-${npmPicks.indexOf(h) + 1}`;
    sandboxes++;
    try {
      const r = await check(`wk:${h.handle}`, { log: (m) => log(`  [${id}] ${m}`) });
      const ctx = await contextForHandle(h.handle); // cached
      log(`  ${id}: ${h.handle} -> ${r.verdict}`);
      rows.push(rowFrom(id, "npm", h.handle, r, ctx));
    } catch (e) {
      rows.push({ id, kind: "npm", handle: h.handle, tested: `npm:${h.packageFacts!.name}`, verdict: "ERROR", probe: null, seconds: null, rules: [], allRules: [], matchesWellknown: null, hashRecipeOk: null, error: (e as Error).message.slice(0, 200) });
    }
  }
}));
rows.sort((a, b) => (a.kind === b.kind ? Number(a.id.split("-").pop()) - Number(b.id.split("-").pop()) : a.kind === "npm" ? -1 : 1));

// ---------- 4. aggregate ----------
const count = <T extends string>(xs: T[]) => xs.reduce<Record<string, number>>((m, x) => ((m[x] = (m[x] ?? 0) + 1), m), {});
const median = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? (s.length % 2 ? s[(s.length - 1) / 2] : (s[s.length / 2 - 1] + s[s.length / 2]) / 2) : null;
};
const secs = (k: Row["kind"]) => rows.filter((r) => r.kind === k && r.seconds !== null).map((r) => r.seconds!);
const summary = {
  started: started.toISOString(),
  finished: new Date().toISOString(),
  tested: { npm: rows.filter((r) => r.kind === "npm").length, remote: rows.filter((r) => r.kind === "remote").length },
  remoteTried: tried,
  authRequiredSkipped: authRequired,
  unreachableOrFailed: unreachable,
  byVerdict: count(rows.map((r) => r.verdict)),
  byRule: count(rows.flatMap((r) => r.allRules)),
  medianSeconds: { npm: median(secs("npm")), remote: median(secs("remote")), note: "npm: create to verdict; remote: per probe inside a shared sandbox (create time excluded)" },
  wellknownSurface: {
    matched: rows.filter((r) => r.matchesWellknown === true).length,
    drifted: rows.filter((r) => r.matchesWellknown === false).length,
    noComparison: rows.filter((r) => r.matchesWellknown === null).length,
  },
  hashRecipe: { reproduced: rows.filter((r) => r.hashRecipeOk === true).length, failed: rows.filter((r) => r.hashRecipeOk === false).length },
  sandboxesCreated: sandboxes,
  wellknownRequests: wk.requests,
};

const publicRow = (r: Row) => {
  const named = r.verdict === "ALLOW";
  return {
    id: r.id, kind: r.kind,
    name: named ? r.handle : null,
    tested: named ? r.tested : null,
    verdict: r.verdict, probe: r.probe, seconds: r.seconds, rules: r.rules,
    matchesWellknown: r.matchesWellknown, hashRecipeOk: r.hashRecipeOk,
  };
};

mkdirSync("docs/private", { recursive: true });
writeFileSync("docs/private/benchmark-wellknown-full.json", JSON.stringify({ summary, rows }, null, 2));
writeFileSync("docs/benchmark-wellknown.json", JSON.stringify({ summary, rows: rows.map(publicRow) }, null, 2));

const fmt = (o: Record<string, number>) => Object.entries(o).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ") || "none";
const md = [
  "# Polygraph on the live Wellknown index",
  "",
  `Run ${summary.started} to ${summary.finished}. Servers picked automatically from Wellknown search (\`protocol=mcp&status=live\`) for: ${QUERIES.join(", ")}.`,
  "",
  `- Tested: **${summary.tested.npm} npm packages** (full sandbox: install, run, every tool called twice) and **${summary.tested.remote} remote endpoints** (initialize + tools/list twice, no tool calls). ${tried} remote candidates tried; ${authRequired} skipped as auth-required; ${unreachable} unreachable or failed.`,
  `- Verdicts: ${fmt(summary.byVerdict)}`,
  `- Findings by rule (servers with at least one): ${fmt(summary.byRule)}`,
  `- Median seconds: npm ${summary.medianSeconds.npm} (create to verdict), remote ${summary.medianSeconds.remote} (per probe in a shared sandbox)`,
  `- Live tool surface vs Wellknown's last observation: ${summary.wellknownSurface.matched} matched, ${summary.wellknownSurface.drifted} drifted, ${summary.wellknownSurface.noComparison} not comparable (no observation on one side)`,
  `- Wellknown hash recipe re-checked on every fetched surface: ${summary.hashRecipe.reproduced} reproduced, ${summary.hashRecipe.failed} failed (see research/wellknown-hash.md)`,
  `- Cost: ${sandboxes} sandboxes, ${summary.wellknownRequests} Wellknown requests`,
  "",
  "Publishing rule: only ALLOW servers are named. Rows with WARN, BLOCK, UNKNOWN or errors are anonymized and list rule names only; an automated scan is not an accusation. Drift is often an ordinary new release.",
  "",
  "| id | server | verdict | probe | seconds | rules (warn/block) | matches Wellknown |",
  "|---|---|---|---|---|---|---|",
  ...rows.map(publicRow).map((r) => `| ${r.id} | ${r.name ? `\`${escapeThirdParty(r.name, 80)}\`` : "(withheld)"} | ${r.verdict} | ${r.probe ?? "-"} | ${r.seconds ?? "-"} | ${r.rules.join(", ") || "-"} | ${r.matchesWellknown === null ? "n/a" : r.matchesWellknown ? "yes" : "no (drift)"} |`),
  "",
].join("\n");
writeFileSync("docs/benchmark-wellknown.md", md);
console.log("\n" + md);
