// polygraph CLI.
//   npm run check -- <target> [--json] [--arg <value>]...
//   target: fixture:<name> | npm:<package>[@version] | https://...
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runGate } from "../src/gate.js";
import { type CheckResult, check } from "../src/check.js";
import type { Finding } from "../src/rules/index.js";

export function formatResult(r: CheckResult): string {
  const out: string[] = [];
  const sec = (ms: number) => (ms / 1000).toFixed(1) + "s";
  out.push(`${r.verdict}  ${r.target}${r.testedAs ? `  (tested as ${r.testedAs})` : ""}`);
  const sev = (f: Finding) => (f.severity === "block" ? "BLOCK" : f.severity === "warn" ? "WARN " : "info ");
  for (const f of r.findings) {
    out.push(`  [${sev(f)}] ${f.rule}: ${f.title}`);
    out.push(`          ${f.detail.slice(0, 300)}`);
    for (const e of f.evidence.slice(0, 3)) {
      const where = [e.phase, e.tool && `tool ${e.tool}`, e.field, e.host && `${e.host}${e.path ?? ""}`].filter(Boolean).join(" | ");
      if (e.before !== undefined) out.push(`          - ${where}: "${e.before}" -> "${e.after}"`);
      else out.push(`          - ${where}${e.excerpt ? `: ${e.excerpt}` : ""}`);
    }
  }
  if (!r.findings.length) out.push("  no findings");
  const c = r.coverage;
  const sig = Object.entries(c.signals).map(([k, v]) => `${k}${v ? "" : "(off)"}`).join(" ");
  out.push(`  coverage: ${c.toolsSeen} tools seen, ${c.toolsCalled} called, ${c.callsMade} calls; phases ${c.phasesRun.join("+") || "-"}; probe ${c.probeStatus ?? "-"}; signals ${sig}`);
  if (r.toolSurfaceHash) out.push(`  tool surface hash: ${r.toolSurfaceHash}`);
  const w = r.wellknown;
  if (w) {
    if (!w.handle) out.push(`  wellknown: not indexed${w.error ? ` (${w.error})` : ""}`);
    else {
      const hist = Object.entries(w.historyCounts30d).map(([k, v]) => `${k} ${v}`).join(", ") || "none";
      out.push(`  wellknown (${w.lookup}): ${w.handle} | status ${w.status}${w.statusReason ? ` (${w.statusReason})` : ""} | last ok ${w.lastObservedOkAt ?? "-"} | claim verified ${w.claimVerified} | publisher ${w.publisherName ?? "-"}`);
      out.push(`             observed tools ${w.observedToolCount ?? "-"} hash ${w.observedToolHash?.slice(0, 16) ?? "-"} last seen ${w.observedLastSeenAt ?? "-"} | live matches observed: ${w.liveMatchesObserved ?? "n/a"} | hidden text ${w.hiddenTextLevel ?? "-"} | 30-day history: ${hist}`);
    }
  }
  const t = r.timings;
  out.push(`  timings: create ${sec(t.create)}, bootstrap ${sec(t.bootstrap)}, install ${sec(t.install)}, run ${sec(t.run)}, total ${sec(t.total)} (sandbox ${r.sandboxId} on ${r.provider})`);
  out.push("  limits:");
  for (const l of r.limits) out.push(`   - ${l}`);
  return out.join("\n");
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
function loadEnv() {
  // MCP clients start the gate from any directory: read the repo's .env, never the client's cwd
  const p = join(ROOT, ".env");
  if (existsSync(p)) process.loadEnvFile(p);
}

/** polygraph gate [--allow-warn] [--pin-only] [--no-cache] [--target <spec>] -- <server command...> */
async function gateMain(argv: string[]) {
  const sep = argv.indexOf("--");
  const opts = sep >= 0 ? argv.slice(0, sep) : [];
  const cmd = sep >= 0 ? argv.slice(sep + 1) : argv;
  if (!cmd.length) {
    console.error("usage: npm run gate -- [--allow-warn] [--pin-only] [--no-cache] [--target <spec>] -- <server command...>");
    process.exit(2);
  }
  const ti = opts.indexOf("--target");
  loadEnv();
  const log = (m: string) => process.stderr.write(`[polygraph-gate] ${m}\n`);
  const { child } = await runGate({
    cmd,
    target: ti >= 0 ? opts[ti + 1] : undefined,
    allowWarn: opts.includes("--allow-warn"),
    pinOnly: opts.includes("--pin-only"),
    noCache: opts.includes("--no-cache"),
    check: (t) => check(t, { log: (m) => log(m) }),
    log,
  });
  if (child) child.on("exit", (code) => process.exit(code ?? 0));
  else process.stdin.on("end", () => process.exit(0));
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv[0] === "gate") return gateMain(argv.slice(1));
  if (argv[0] === "check") argv.shift();
  const json = argv.includes("--json");
  const args: string[] = [];
  let target: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--json") continue;
    if (argv[i] === "--arg") args.push(argv[++i]);
    else if (!target) target = argv[i];
  }
  if (!target) {
    console.error("usage: npm run check -- <fixture:<name> | npm:<package>[@version] | wk:<handle> | https://...> [--json] [--arg <value>]...");
    process.exit(2);
  }
  loadEnv();
  const log = json ? () => {} : (m: string) => console.error(`  . ${m}`);
  const r = await check(target, { args, log });
  console.log(json ? JSON.stringify(r, null, 2) : formatResult(r));
  process.exit(r.verdict === "BLOCK" ? 3 : r.verdict === "UNKNOWN" ? 2 : r.verdict === "WARN" ? 1 : 0);
}

if (process.argv[1] && /polygraph\.(ts|js)$/.test(process.argv[1])) {
  main().catch((e) => {
    console.error(`error: ${(e as Error).message}`);
    process.exit(4);
  });
}
