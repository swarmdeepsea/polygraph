// Try to reproduce Wellknown's tool-surface hash from their own `current.tools`. Offline: reads saved JSON files.
// Usage: tsx scripts/wk-hash-research.ts <tools.json>...
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalJson } from "../src/rules/rugpull.js";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const FIELDS = ["name", "title", "description", "inputSchema", "outputSchema", "annotations"] as const;
type T = Record<string, unknown>;
const pick = (t: T, mode: "omit" | "null" | "empty") => {
  const o: T = {};
  for (const f of FIELDS) {
    const v = t[f];
    if (v === undefined || v === null) {
      if (mode === "null") o[f] = null;
      else if (mode === "empty") o[f] = f === "name" || f === "title" || f === "description" ? "" : {};
    } else o[f] = v;
  }
  return o;
};
const stableNoSort = (v: unknown) => JSON.stringify(v);

export const RECIPES: Record<string, (tools: T[]) => string> = {};
for (const mode of ["omit", "null", "empty"] as const) {
  for (const ser of ["canonical", "plain"] as const) {
    const s = ser === "canonical" ? canonicalJson : stableNoSort;
    RECIPES[`array-sortByName-${mode}-${ser}`] = (ts) => sha(s(ts.map((t) => pick(t, mode)).sort((a, b) => String(a.name) < String(b.name) ? -1 : String(a.name) > String(b.name) ? 1 : 0)));
    RECIPES[`array-sortByJson-${mode}-${ser}`] = (ts) => sha(s(ts.map((t) => s(pick(t, mode))).sort().map((x) => JSON.parse(x))));
    RECIPES[`lines-sorted-${mode}-${ser}`] = (ts) => sha(ts.map((t) => s(pick(t, mode))).sort().join("\n"));
    RECIPES[`lines-sorted-concat-${mode}-${ser}`] = (ts) => sha(ts.map((t) => s(pick(t, mode))).sort().join(""));
    RECIPES[`perToolHash-sorted-concat-${mode}-${ser}`] = (ts) => sha(ts.map((t) => sha(s(pick(t, mode)))).sort().join(""));
    RECIPES[`perToolHash-sorted-lines-${mode}-${ser}`] = (ts) => sha(ts.map((t) => sha(s(pick(t, mode)))).sort().join("\n"));
    RECIPES[`perToolHash-sorted-json-${mode}-${ser}`] = (ts) => sha(JSON.stringify(ts.map((t) => sha(s(pick(t, mode)))).sort()));
    RECIPES[`object-byName-${mode}-${ser}`] = (ts) => sha(s(Object.fromEntries(ts.map((t) => [String(t.name), pick(t, mode)]))));
  }
}
RECIPES["raw-tools-canonical-sortByName"] = (ts) => sha(canonicalJson([...ts].sort((a, b) => String(a.name).localeCompare(String(b.name)))));

if (process.argv[1]?.endsWith("wk-hash-research.ts")) {
  const files = process.argv.slice(2);
  const wins = new Map<string, number>();
  for (const f of files) {
    const j = JSON.parse(readFileSync(f, "utf8"));
    const cur = j.current;
    if (!cur?.tools?.length) { console.log(f, "no current tools"); continue; }
    const hits = Object.entries(RECIPES).filter(([, fn]) => fn(cur.tools) === cur.hash).map(([k]) => k);
    for (const h of hits) wins.set(h, (wins.get(h) ?? 0) + 1);
    console.log(f, cur.toolCount, "tools; matching recipes:", hits.length ? hits.join(", ") : "none");
  }
  console.log("recipes tried:", Object.keys(RECIPES).length, "| matches across files:", JSON.stringify(Object.fromEntries(wins)));
}
