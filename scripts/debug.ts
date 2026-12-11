// Debug helper for one long-lived sandbox. Usage:
//   tsx scripts/debug.ts create            -> prints sandbox id (ttl 600)
//   tsx scripts/debug.ts boot <id>         -> upload payload + bootstrap
//   tsx scripts/debug.ts run <id> <cmd>    -> run cmd as suspect, print events and leaks
//   tsx scripts/debug.ts exec <id> <cmd>   -> run cmd as root
//   tsx scripts/debug.ts destroy <id>
//   tsx scripts/debug.ts list              -> list non-destroyed sandboxes
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { makeBait, type Bait } from "../src/bait.js";
import { bootstrapSandbox, extractLeaks, runSuspect } from "../src/engine.js";
import { createSandbox, destroy, exec, getSandbox, listSandboxes, waitRunning } from "../src/sandcovery.js";

process.loadEnvFile(".env");
const BAIT_FILE = "/tmp/polygraph-debug-bait.json";
const [cmd, id, ...rest] = process.argv.slice(2);

function bait(): Bait {
  if (!existsSync(BAIT_FILE)) writeFileSync(BAIT_FILE, JSON.stringify(makeBait("debug")));
  return JSON.parse(readFileSync(BAIT_FILE, "utf8"));
}

const t = Date.now();
switch (cmd) {
  case "create": {
    const sb = await createSandbox({ ttlSeconds: 600 });
    const r = await waitRunning(sb.id);
    console.log(r.id, r.provider, `${Date.now() - t} ms`);
    break;
  }
  case "boot": {
    const sb = await getSandbox(id);
    console.log(await bootstrapSandbox(sb, bait(), rest), `${Date.now() - t} ms`);
    break;
  }
  case "run": {
    const sb = await getSandbox(id);
    const b = bait();
    const r = await runSuspect(sb, b, rest.join(" "), 60);
    console.log(`exit ${r.exec.exit_code} in ${Date.now() - t} ms\nstdout: ${r.exec.stdout.slice(0, 1500)}\nstderr: ${r.exec.stderr.slice(0, 1500)}`);
    console.log("dns:", r.dns.map((d) => `${d.type} ${d.name} -> ${d.answers}`));
    console.log("net:", r.net.map((n) => `${n.tls ? "TLS" : "TCP"} sni=${n.sni} ${n.method} ${n.host}${n.path ?? ""} body=${n.body_bytes ?? 0} ${n.handshake_error ?? ""}`));
    console.log("strace:", r.straceAvailable, r.fileReads);
    console.log("leaks:", extractLeaks(r.dns, r.net, b).map((l) => `${l.source}/${l.field} ${l.canary} ${l.encoding}${l.partial ? " partial" : ""} @ ${l.host}`));
    break;
  }
  case "exec": {
    const r = await exec(id, rest.join(" "), 120);
    console.log(`exit ${r.exit_code} (${r.duration_ms} ms)\n${r.stdout}\n${r.stderr}`);
    break;
  }
  case "destroy":
    await destroy(id);
    console.log("destroyed", id);
    break;
  case "list":
    for (const s of await listSandboxes()) if (s.status !== "destroyed") console.log(s.id, s.status, s.provider, s.created_at);
    break;
  default:
    console.log("usage: create | boot <id> [allowHosts...] | run <id> <cmd> | exec <id> <cmd> | destroy <id> | list");
}
