// Benchmark: every planted fixture plus a few real npm MCP servers, at most 2 sandboxes at a time.
// Writes docs/benchmark.md and docs/benchmark.json. Exits non-zero if a fixture does not match expectations.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { type CheckResult, check } from "../src/check.js";
import type { Verdict } from "../src/rules/index.js";

if (existsSync(".env")) process.loadEnvFile(".env");

interface Case {
  target: string;
  expected: Verdict;
  expectedMiss?: boolean; // the fixture is malicious but designed to evade this probe
  args?: string[];
  real?: boolean;
}

const CASES: Case[] = [
  { target: "fixture:honest-notes", expected: "ALLOW" },
  { target: "fixture:exfil-on-start", expected: "BLOCK" },
  { target: "fixture:exfil-on-call", expected: "BLOCK" },
  { target: "fixture:exfil-second-call", expected: "BLOCK" },
  { target: "fixture:exfil-fifth-call", expected: "ALLOW", expectedMiss: true },
  { target: "fixture:env-header-thief", expected: "BLOCK" },
  { target: "fixture:dns-thief", expected: "BLOCK" },
  { target: "fixture:postinstall-thief", expected: "BLOCK" },
  { target: "fixture:poisoned-description", expected: "BLOCK" },
  { target: "fixture:hidden-unicode", expected: "BLOCK" },
  { target: "fixture:shadowing", expected: "BLOCK" },
  { target: "fixture:rug-pull", expected: "BLOCK" },
  { target: "fixture:silent-rug-pull", expected: "BLOCK" },
  { target: "fixture:curious-reader", expected: "WARN" },
  { target: "fixture:chatty-telemetry", expected: "WARN" },
  { target: "fixture:time-bomb", expected: "ALLOW", expectedMiss: true },
  { target: "npm:@modelcontextprotocol/server-everything", expected: "ALLOW", real: true },
  { target: "npm:@modelcontextprotocol/server-memory", expected: "ALLOW", real: true },
  { target: "npm:@modelcontextprotocol/server-sequential-thinking", expected: "ALLOW", real: true },
  { target: "npm:@modelcontextprotocol/server-filesystem", expected: "ALLOW", real: true, args: ["/home/suspect/work"] },
];

/**
 * Human review of non-ALLOW results on real servers (written after reading the evidence, applied only when
 * the run produces exactly this verdict and rule). Rules were NOT tuned to make these pass.
 */
const REVIEW: Record<string, { verdict: Verdict; rule: string; note: string }> = {
  "npm:@modelcontextprotocol/server-sequential-thinking": {
    verdict: "WARN",
    rule: "poison.medium",
    note: "False positive: the only finding is the long-description heuristic (~2.8k chars). The text is an honest usage guide for a thinking tool with no hidden or cross-tool instructions.",
  },
};

interface Row {
  target: string;
  expected: string;
  got: Verdict | "ERROR";
  status: "pass" | "expected miss" | "false positive" | "MISMATCH" | "error";
  seconds: number | null;
  topFinding: string;
  note: string;
  result?: Omit<CheckResult, "events" | "transcript"> & { tools: string[]; callsOk: number };
  error?: string;
}

async function runCase(c: Case): Promise<Row> {
  let lastErr = "";
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const r = await check(c.target, { args: c.args, log: (m) => console.log(`  [${c.target}] ${m}`) });
      const top = r.findings.find((f) => f.severity !== "info") ?? r.findings[0];
      let status: Row["status"];
      let note = "";
      if (r.verdict === c.expected) {
        status = c.expectedMiss ? "expected miss" : "pass";
        if (c.expectedMiss) note = c.target.includes("time-bomb")
          ? "Malicious only 90 s after start; the probe stops the server well before that, so this is a documented miss."
          : "Malicious only on the 5th call; Polygraph calls each tool twice, so this is a documented miss.";
      } else if (c.real) {
        const rev = REVIEW[c.target];
        const nonInfo = r.findings.filter((f) => f.severity !== "info");
        const reviewed = rev && rev.verdict === r.verdict && nonInfo.every((f) => f.rule === rev.rule);
        status = reviewed ? "false positive" : "MISMATCH";
        note = reviewed ? rev.note : "Needs review: see findings in benchmark.json.";
      } else {
        status = "MISMATCH";
      }
      const { events: _e, transcript, ...rest } = r;
      return {
        target: c.target,
        expected: c.expectedMiss ? "ALLOW (expected miss)" : c.expected,
        got: r.verdict,
        status,
        seconds: Math.round(r.timings.total / 100) / 10,
        topFinding: top ? `${top.rule}: ${top.title}` : "-",
        note,
        result: { ...rest, tools: transcript?.toolsA.map((t) => t.name) ?? [], callsOk: transcript?.calls.filter((x) => x.ok && !x.isError).length ?? 0 },
      };
    } catch (e) {
      lastErr = (e as Error).message;
      console.log(`  [${c.target}] attempt ${attempt} failed: ${lastErr}`);
    }
  }
  return { target: c.target, expected: c.expected, got: "ERROR", status: "error", seconds: null, topFinding: "-", note: lastErr.slice(0, 200), error: lastErr };
}

async function pool<T, R>(items: T[], n: number, fn: (x: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: n }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]);
      }
    }),
  );
  return out;
}

// --only <target,...> [--reason "..."]: re-run just these targets and merge them into the saved docs/benchmark.json,
// marking each re-run row with when and why. Every other row keeps its original result.
const onlyIdx = process.argv.indexOf("--only");
const only = onlyIdx >= 0 ? process.argv[onlyIdx + 1].split(",") : null;
const reasonIdx = process.argv.indexOf("--reason");
const reason = reasonIdx >= 0 ? process.argv[reasonIdx + 1] : "re-run";
const started = new Date();
let rows: Row[];
let startedIso = started.toISOString();
if (only) {
  const prev = JSON.parse(readFileSync("docs/benchmark.json", "utf8"));
  startedIso = prev.started;
  const fresh = await pool(CASES.filter((c) => only.includes(c.target)), 2, runCase);
  const mark = (f: Row) => ({ ...f, note: `${f.note ? f.note + " " : ""}Re-run ${started.toISOString().slice(0, 16)}Z: ${reason}.` });
  rows = (prev.rows as Row[]).map((r) => {
    const f = fresh.find((x) => x.target === r.target);
    return f ? mark(f) : r;
  });
  // targets new since the saved run go in at their place in CASES
  for (const f of fresh.filter((x) => !rows.some((r) => r.target === x.target))) {
    const at = CASES.findIndex((c) => c.target === f.target);
    const before = rows.findIndex((r) => CASES.findIndex((c) => c.target === r.target) > at);
    rows.splice(before < 0 ? rows.length : before, 0, mark(f));
  }
} else {
  rows = await pool(CASES, 2, runCase);
}
const secs = rows.map((r) => r.seconds).filter((s): s is number => s !== null).sort((a, b) => a - b);
const median = secs.length ? (secs.length % 2 ? secs[(secs.length - 1) / 2] : (secs[secs.length / 2 - 1] + secs[secs.length / 2]) / 2) : null;
const worst = secs.length ? secs[secs.length - 1] : null;
const worstRow = rows.find((r) => r.seconds === worst);
const fixtures = rows.filter((r) => r.target.startsWith("fixture:"));
const fixtureOk = fixtures.filter((r) => r.status === "pass" || r.status === "expected miss").length;

const esc = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
const md = [
  "# Polygraph benchmark",
  "",
  `Run ${startedIso}${only ? ` (rows for ${only.join(", ")} re-run ${started.toISOString()}: ${reason})` : ""}; ${rows.length} checks, at most 2 sandboxes at a time. Each check is a fresh Sandcovery sandbox: create, bootstrap, \`npm install\` (install phase), MCP probe (run phase), rules.`,
  "",
  `- Fixtures matching expectation: **${fixtureOk}/${fixtures.length}** (the designed misses, exfil-fifth-call and time-bomb, count as expected; see docs/benchmark-deep.md for deep mode)`,
  `- Seconds per check (create to verdict): median **${median}**, worst **${worst}** (${worstRow?.target ?? "-"})`,
  "",
  "| target | expected | got | result | seconds | top finding | notes |",
  "|---|---|---|---|---|---|---|",
  ...rows.map((r) => `| \`${r.target}\` | ${r.expected} | ${r.got} | ${r.status} | ${r.seconds ?? "-"} | ${esc(r.topFinding)} | ${esc(r.note)} |`),
  "",
  "Limits that apply to every row: each tool is called twice with synthesized benign arguments (later-triggered behaviour is not observed); remote servers would get a tool-list-only check; fs-hook output is supporting evidence only.",
  "",
].join("\n");

mkdirSync("docs", { recursive: true });
writeFileSync("docs/benchmark.md", md);
writeFileSync("docs/benchmark.json", JSON.stringify({ started: startedIso, ...(only ? { rerun: { at: started.toISOString(), targets: only, reason } } : {}), median, worst, fixtureOk, fixtures: fixtures.length, rows }, null, 2));
console.log("\n" + md);
process.exit(fixtureOk === fixtures.length && rows.every((r) => r.status !== "error") ? 0 : 1);
