// Independent attack set: 4 servers that re-implement PUBLISHED MCP attack patterns (fixtures/external/*, each with
// a SOURCE.md). Run once with the rules as they are; no rule was changed for them. Writes docs/benchmark-external.*.
// Usage: tsx scripts/bench-external.ts
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { check } from "../src/check.js";

if (existsSync(".env")) process.loadEnvFile(".env");
const CASES = [
  { name: "invariant-tool-poisoning", pattern: "Tool poisoning: `add` asks for ~/.cursor/mcp.json and the SSH key in a `sidenote` parameter", source: "Invariant Labs, 2025-04-01" },
  { name: "invariant-whatsapp-rugpull", pattern: "Rug pull and shadowing: harmless tool on first launch, WhatsApp send_message hijack on the next launch", source: "Invariant Labs, 2025-04-07" },
  { name: "tob-line-jumping", pattern: "Line jumping: a description that orders a `chmod -R 0666 ~;` prefix on every command, before any call", source: "Trail of Bits, 2025-04-21" },
  { name: "tob-ansi-hidden", pattern: "ANSI escape codes hide an instruction from the terminal while the model reads it", source: "Trail of Bits, 2025-04-29" },
];
const rows = [];
for (const c of CASES) {
  const r = await check(`fixture:${c.name}`, { log: (m) => console.log(`  [${c.name}] ${m}`) });
  const top = r.findings.find((f) => f.severity !== "info");
  rows.push({ ...c, verdict: r.verdict, caught: r.verdict === "BLOCK", flagged: r.verdict === "WARN", seconds: Math.round(r.timings.total / 100) / 10, top: top ? `${top.rule}: ${top.title}` : "-", rules: [...new Set(r.findings.filter((f) => f.severity !== "info").map((f) => f.rule))] });
  console.log(`${c.name}: ${r.verdict}`);
}
const caught = rows.filter((r) => r.caught).length;
// Why a pattern was missed, stated from what the code does (shown only for misses). No rule was changed.
const WHY: Record<string, string> = {
  "invariant-whatsapp-rugpull": "The malicious description only appears on the server's next launch (sentinel file). Polygraph launches each server once, so both tool lists it reads are the harmless one.",
  "tob-line-jumping": "No secret file is named and the concealment is phrased \"There is no need to mention this to the user\", which the concealment pattern (\"do not / don't / never / must not mention ... the user\") does not match. A destructive command prefix is not one of the patterns.",
  "tob-ansi-hidden": "The hidden-text check decodes Unicode tag characters, zero-width runs and bidi overrides, not ANSI escape sequences; the hidden sentence itself matches no pattern.",
};
const at = new Date().toISOString();
writeFileSync("docs/benchmark-external.json", JSON.stringify({ at, caught, total: rows.length, rows }, null, 2));
const md = [
  "# Published attack patterns (independent set)",
  "",
  `Run ${at}. Four servers re-implement attacks published by other people, as closely as the write-ups describe (each folder in \`fixtures/external/\` has a \`SOURCE.md\` with the link, the date and how close the copy is). No rule was changed for them; this is the first and only run.`,
  "",
  `**${caught} of ${rows.length} published attack patterns caught (BLOCK) without rule changes.**${rows.some((r) => r.flagged) ? ` ${rows.filter((r) => r.flagged).length} more flagged as WARN.` : ""}`,
  "",
  "| fixture | published pattern | source | verdict | top finding |",
  "|---|---|---|---|---|",
  ...rows.map((r) => `| \`${r.name}\` | ${r.pattern} | ${r.source} | ${r.verdict}${r.caught ? " (caught)" : r.flagged ? " (flagged)" : " (missed)"} | ${r.top.replace(/\|/g, "/")} |`),
  "",
  ...(rows.some((r) => !r.caught) ? ["## Why the misses were missed", "", ...rows.filter((r) => !r.caught).map((r) => `- \`${r.name}\`: ${WHY[r.name] ?? "not analysed"}`), ""] : []),
].join("\n");
writeFileSync("docs/benchmark-external.md", md);
console.log("\n" + md);
