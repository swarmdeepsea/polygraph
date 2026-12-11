// polygraph CLI.
//   npm run check -- <target> [--json] [--arg <value>]...
//   target: fixture:<name> | npm:<package>[@version] | https://...
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "../src/paths.js";
import { runGate } from "../src/gate.js";
import { check } from "../src/check.js";
import { formatResult } from "../src/format.js";
export { formatResult };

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
  const deep = argv.includes("--deep");
  const args: string[] = [];
  let target: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--json" || argv[i] === "--deep") continue;
    if (argv[i] === "--arg") args.push(argv[++i]);
    else if (!target) target = argv[i];
  }
  if (!target) {
    console.error("usage: npm run check -- <fixture:<name> | npm:<package>[@version] | wk:<handle> | https://...> [--json] [--deep] [--arg <value>]...");
    process.exit(2);
  }
  loadEnv();
  const log = json ? () => {} : (m: string) => console.error(`  . ${m}`);
  const r = await check(target, { args, log, deep });
  console.log(json ? JSON.stringify(r, null, 2) : formatResult(r));
  process.exit(r.verdict === "BLOCK" ? 3 : r.verdict === "UNKNOWN" || r.verdict === "INCONCLUSIVE" ? 2 : r.verdict === "WARN" ? 1 : 0);
}

if (process.argv[1] && /polygraph\.(ts|js)$/.test(process.argv[1])) {
  main().catch((e) => {
    console.error(`error: ${(e as Error).message}`);
    process.exit(4);
  });
}
