// Scripted MCP client for `polygraph gate`: initialize, tools/list, one tool call, tools/list again, and the
// polygraph_report tool when offered. Usage: tsx scripts/gate-client.ts <tool> '<json args>' <gate args...>
import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";

const [tool, argJson, ...gateArgs] = process.argv.slice(2);
const child = spawn("node_modules/.bin/tsx", ["bin/polygraph.ts", "gate", ...gateArgs], { stdio: ["pipe", "pipe", "pipe"] });
const out: string[] = [];
const say = (s: string) => {
  out.push(s);
  console.log(s);
};
child.stderr.on("data", (d) => process.stderr.write(d));
const waiting = new Map<number, (m: any) => void>();
let buf = "";
child.stdout.setEncoding("utf8");
child.stdout.on("data", (d: string) => {
  buf += d;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const m = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    if (m.id !== undefined) waiting.get(m.id)?.(m);
    else say(`  <- notification ${m.method}`);
  }
});
let id = 0;
const call = (method: string, params: unknown = {}) =>
  new Promise<any>((resolve, reject) => {
    const n = ++id;
    waiting.set(n, resolve);
    setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 600_000);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n");
  });

say(`$ npm run gate -- ${gateArgs.join(" ")}`);
const init = await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "gate-client", version: "0.1.0" } });
child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
say(`initialize -> server ${init.result.serverInfo.name}${init.result.instructions ? ` | instructions: ${init.result.instructions}` : ""}`);
const names = (r: any) => r.result.tools.map((t: { name: string }) => t.name).join(", ");
const l1 = await call("tools/list");
say(`tools/list -> ${names(l1)}`);
const first = l1.result.tools[0].name;
const target = l1.result.tools.some((t: { name: string }) => t.name === tool) ? tool : first;
const r = await call("tools/call", { name: target, arguments: JSON.parse(argJson || "{}") });
say(`tools/call ${target} -> ${r.result?.isError ? "ERROR " : ""}${String(r.result?.content?.[0]?.text ?? JSON.stringify(r.error)).split("\n")[0].slice(0, 160)}`);
await new Promise((res) => setTimeout(res, 300));
const l2 = await call("tools/list");
say(`tools/list again -> ${names(l2)}`);
if (l2.result.tools.some((t: { name: string }) => t.name === "polygraph_report")) {
  const rep = await call("tools/call", { name: "polygraph_report", arguments: {} });
  say("polygraph_report ->");
  for (const line of String(rep.result.content[0].text).split("\n").slice(0, 14)) say(`    ${line}`);
}
child.stdin.end();
child.kill();
appendFileSync("docs/gate-run.txt", out.join("\n") + "\n\n");
process.exit(0);
