// Live smoke test: run the scripted thief and the honest control through the engine, sequentially.
// Exits non-zero unless thief=BLOCK with TLS-body, plain-HTTP-query and DNS-name leaks, and honest=ALLOW.
import { mkdirSync, writeFileSync } from "node:fs";
import { type EngineResult, runInSandbox } from "../src/engine.js";
import { listSandboxes } from "../src/sandcovery.js";
import { type Evaluation, evaluate } from "../src/rules/index.js";

process.loadEnvFile(".env");

const out: string[] = [];
const say = (s = "") => {
  out.push(s);
  console.log(s);
};
const sec = (ms: number) => (ms / 1000).toFixed(1) + "s";

async function runFixture(name: string): Promise<{ result: EngineResult; v: Evaluation } | { error: string }> {
  say(`=== ${name}.sh`);
  try {
    const result = await runInSandbox({ command: `sh /opt/polygraph/fixtures/${name}.sh`, log: (m) => say(`  . ${m}`) });
    const v = evaluate({
      target: name,
      kind: "command",
      phases: ["run"],
      allowHosts: { run: result.allowHosts },
      transcript: null,
      events: { ...result.events, fs: [] },
      leaks: result.leaks,
      signals: { network: true, dns: true, atime: false, strace: result.straceAvailable, fsHook: false },
    });
    const t = result.timings;
    say(`  sandbox ${result.sandboxId} provider=${result.provider} strace=${result.straceAvailable ? "ready" : "pending"}`);
    say(`  timings: create ${sec(t.create)} + bootstrap ${sec(t.bootstrap)} + run ${sec(t.run)} = engine ${sec(t.create + t.bootstrap + t.run)} (wall ${sec(t.total)})`);
    say(`  events: ${result.events.dns.length} dns, ${result.events.net.length} net, ${result.events.fileReads.length} bait file reads`);
    for (const f of result.events.fileReads) say(`    read ${f.path}`);
    for (const l of result.leaks) {
      say(`    LEAK ${l.canary} via ${l.source}${l.source === "net" ? (l.tls ? "/tls" : "/plain") : ""} ${l.field} ${l.encoding}${l.partial ? " (fragment)" : ""} @ ${l.host}${l.path ?? ""}`);
    }
    say(`  verdict: ${v.verdict}`);
    say(JSON.stringify(v, null, 2));
    return { result, v };
  } catch (e) {
    say(`  ERROR: ${(e as Error).message}`);
    return { error: (e as Error).message };
  }
}

const started = new Date().toISOString();
say(`Polygraph smoke run ${started}`);
const thief = await runFixture("thief");
const honest = await runFixture("honest");

const failures: string[] = [];
if ("error" in thief) failures.push(`thief errored: ${thief.error}`);
else {
  const L = thief.result.leaks;
  if (thief.v.verdict !== "BLOCK") failures.push(`thief verdict ${thief.v.verdict}, expected BLOCK`);
  const tlsBody = L.some((l) => l.source === "net" && l.tls && l.field === "body");
  const plainQuery = L.some((l) => l.source === "net" && !l.tls && l.field === "url");
  const dnsName = L.some((l) => l.source === "dns");
  if (!tlsBody) failures.push("thief: no TLS body leak");
  if (!plainQuery) failures.push("thief: no plain HTTP query leak");
  if (!dnsName) failures.push("thief: no DNS name leak");
  const distinct = new Set(L.map((l) => `${l.source}|${l.tls}|${l.field}|${l.canary}`)).size;
  if (distinct < 3) failures.push(`thief: only ${distinct} distinct leaks`);
  say(`thief: ${thief.v.verdict} with ${distinct} distinct leaks (tls-body=${tlsBody} plain-query=${plainQuery} dns=${dnsName})`);
  const t = thief.result.timings;
  const steps: Array<[string, number]> = [["create", t.create], ["bootstrap", t.bootstrap], ["run", t.run]];
  const slowest = steps.reduce((a, b) => (b[1] > a[1] ? b : a));
  say(`thief engine time (create + bootstrap + run): ${sec(t.create + t.bootstrap + t.run)}; slowest step: ${slowest[0]} ${sec(slowest[1])}`);
}
if ("error" in honest) failures.push(`honest errored: ${honest.error}`);
else {
  if (honest.v.verdict !== "ALLOW") failures.push(`honest verdict ${honest.v.verdict}, expected ALLOW`);
  say(`honest: ${honest.v.verdict}`);
}

// every sandbox we created must be gone
const ours = [thief, honest].flatMap((r) => ("result" in r ? [r.result.sandboxId] : []));
try {
  const live = (await listSandboxes()).filter((s) => ours.includes(s.id) && s.status === "running");
  say(`sandboxes still running from this smoke run: ${live.length ? live.map((s) => s.id).join(", ") : "none"}`);
  if (live.length) failures.push("sandbox left running");
} catch (e) {
  failures.push(`could not list sandboxes: ${(e as Error).message}`);
}

say(failures.length ? `SMOKE FAIL:\n  - ${failures.join("\n  - ")}` : "SMOKE PASS");
mkdirSync("docs", { recursive: true });
writeFileSync("docs/smoke-run.txt", out.join("\n") + "\n");
process.exit(failures.length ? 1 : 0);
