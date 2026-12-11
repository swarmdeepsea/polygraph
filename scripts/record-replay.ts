// Record a real sandbox run (progress events with their real relative timestamps + the result) as a replay
// for the web page. Usage: tsx scripts/record-replay.ts <name> <target>
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type CheckEvent, check } from "../src/check.js";
import { ROOT } from "../src/paths.js";
import { publicResult } from "../src/web/server.js";

process.loadEnvFile(join(ROOT, ".env"));
const [name, target] = process.argv.slice(2);
if (!name || !target) throw new Error("usage: record-replay.ts <name> <target>");
const events: CheckEvent[] = [];
const r = await check(target, { onEvent: (e) => events.push(e), log: (m) => console.error(`  . ${m}`) });
mkdirSync(join(ROOT, "web", "replays"), { recursive: true });
const out = { target, recordedAt: new Date().toISOString(), verdict: r.verdict, sandboxId: r.sandboxId, provider: r.provider, events, result: publicResult(r) };
writeFileSync(join(ROOT, "web", "replays", `${name}.json`), JSON.stringify(out, null, 1) + "\n");
console.log(`${name}: ${target} -> ${r.verdict}, ${events.length} events over ${(events.at(-1)?.t ?? 0) / 1000} s`);
