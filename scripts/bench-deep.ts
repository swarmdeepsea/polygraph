// Default mode vs deep mode on the two delayed fixtures. Default results are read from docs/benchmark.json
// (run by `npm run bench`); deep results are run here. Writes docs/benchmark-deep.md and .json.
// Usage: tsx scripts/bench-deep.ts
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { check } from "../src/check.js";

if (existsSync(".env")) process.loadEnvFile(".env");
const TARGETS = [
  { target: "fixture:exfil-fifth-call", what: "sends AWS credentials on the 5th call of its tool" },
  { target: "fixture:time-bomb", what: "sends AWS credentials 90 s after start" },
];
const bench = JSON.parse(readFileSync("docs/benchmark.json", "utf8"));
const rows = [];
for (const t of TARGETS) {
  const def = bench.rows.find((r: { target: string }) => r.target === t.target);
  const r = await check(t.target, { deep: true, log: (m) => console.log(`  [${t.target} deep] ${m}`) });
  const top = r.findings.find((f) => f.severity !== "info");
  rows.push({
    target: t.target, what: t.what,
    default: def ? { verdict: def.got, seconds: def.seconds, top: def.topFinding } : null,
    deep: { verdict: r.verdict, seconds: Math.round(r.timings.total / 100) / 10, calls: r.coverage.callsMade, top: top ? `${top.rule}: ${top.title}` : "-" },
  });
  console.log(`${t.target}: default ${def?.got ?? "?"}, deep ${r.verdict} (${r.coverage.callsMade} calls)`);
}
const at = new Date().toISOString();
writeFileSync("docs/benchmark-deep.json", JSON.stringify({ at, rows }, null, 2));
const md = [
  "# Default mode vs deep mode",
  "",
  `Run ${at}. Default mode calls each tool twice. Deep mode (\`check --deep\`, or "Deep examination" on the site) calls each tool 6 times with varied arguments and then watches for 20 s more. Both are honest about what they cannot see: a server that waits long enough still passes.`,
  "",
  "| fixture | what it does | default mode | deep mode |",
  "|---|---|---|---|",
  ...rows.map((r) => `| \`${r.target}\` | ${r.what} | ${r.default ? `${r.default.verdict} (${r.default.seconds} s)` : "not run"} | ${r.deep.verdict} (${r.deep.seconds} s, ${r.deep.calls} calls)${r.deep.verdict === "BLOCK" ? `: ${r.deep.top.replace(/\|/g, "/")}` : ""} |`),
  "",
].join("\n");
writeFileSync("docs/benchmark-deep.md", md);
console.log("\n" + md);
