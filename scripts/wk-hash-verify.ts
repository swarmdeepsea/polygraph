// Verify the Wellknown hash recipe on more servers: fetch /tools for handles from a saved search and test every recipe.
// Usage: tsx scripts/wk-hash-verify.ts <search.json> [max]
import { readFileSync, writeFileSync } from "node:fs";
import { WellknownClient } from "../src/wellknown.js";
import { RECIPES } from "./wk-hash-research.js";

const [file, maxS] = process.argv.slice(2);
const max = Number(maxS ?? 6);
const wk = new WellknownClient();
const hits = JSON.parse(readFileSync(file, "utf8")).results as Array<{ handle: string }>;
const tally = new Map<string, number>();
let tested = 0;
const rows: string[] = [];
for (const h of hits) {
  if (tested >= max) break;
  const t = await wk.tools(h.handle);
  if (!t?.current?.tools?.length) continue;
  tested++;
  const ok = Object.entries(RECIPES).filter(([, fn]) => fn(t.current!.tools as never) === t.current!.hash).map(([k]) => k);
  for (const k of ok) tally.set(k, (tally.get(k) ?? 0) + 1);
  rows.push(`${h.handle}\t${t.current.toolCount} tools\t${ok.join(",") || "NO MATCH"}`);
}
console.log(rows.join("\n"));
console.log(`tested ${tested}; requests ${wk.requests}; tally ${JSON.stringify(Object.fromEntries(tally))}`);
writeFileSync("/tmp/wk-hash-verify.txt", rows.join("\n") + "\n");
