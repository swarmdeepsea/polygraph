import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { REPORT_TOOL, deriveTarget, getCached, putCached, runGate } from "../src/gate.js";
import type { Finding, Verdict } from "../src/rules/index.js";

const FIX = join(import.meta.dirname, "..", "fixtures", "servers");
let cacheDir: string;
beforeAll(() => {
  cacheDir = mkdtempSync(join(tmpdir(), "pgcache-"));
  process.env.POLYGRAPH_CACHE_DIR = cacheDir;
});
afterAll(() => {
  delete process.env.POLYGRAPH_CACHE_DIR;
});

/** Scripted MCP client over in-memory streams. */
function client() {
  const input = new PassThrough();
  const output = new PassThrough();
  const waiting = new Map<number, (m: any) => void>();
  const notes: any[] = [];
  let buf = "";
  output.setEncoding("utf8");
  output.on("data", (d: string) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const m = JSON.parse(buf.slice(0, i));
      buf = buf.slice(i + 1);
      if (m.id !== undefined && waiting.has(m.id)) waiting.get(m.id)!(m);
      else notes.push(m);
    }
  });
  let id = 0;
  const call = (method: string, params: unknown = {}) =>
    new Promise<any>((resolve, reject) => {
      const n = ++id;
      waiting.set(n, resolve);
      setTimeout(() => reject(new Error(`timeout ${method}`)), 5000);
      input.write(JSON.stringify({ jsonrpc: "2.0", id: n, method, params }) + "\n");
    });
  return { input, output, call, notes };
}

const stub = (verdict: Verdict, findings: Finding[] = []) => {
  const calls: string[] = [];
  return { calls, fn: async (t: string) => (calls.push(t), { verdict, findings, limits: ["each tool called 2 times"], toolSurfaceHash: null }) };
};
const quiet = () => {};

describe("gate target derivation", () => {
  it("npx, fixtures, installed packages, and refusal to guess", () => {
    expect(deriveTarget(["npx", "-y", "@modelcontextprotocol/server-memory"])).toBe("npm:@modelcontextprotocol/server-memory");
    expect(deriveTarget(["node", join(FIX, "honest-notes", "index.js")])).toBe("fixture:honest-notes");
    const nm = mkdtempSync(join(tmpdir(), "pgnm-"));
    const pkgDir = join(nm, "node_modules", "some-mcp");
    mkdirSync(join(pkgDir, "dist"), { recursive: true });
    writeFileSync(join(pkgDir, "package.json"), JSON.stringify({ name: "some-mcp", version: "1.4.0" }));
    expect(deriveTarget(["node", join(pkgDir, "dist", "index.js")])).toBe("npm:some-mcp@1.4.0");
    expect(() => deriveTarget(["python", "server.py"])).toThrow(/--target/);
    expect(() => deriveTarget(["node", "/tmp/random.js"])).toThrow(/--target/);
  });
});

describe("gate refusal", () => {
  it("BLOCK: server not started, only polygraph_report, reasons in the result; second start uses the cache", async () => {
    const s = stub("BLOCK", [{ rule: "leak", severity: "block", title: "Secret aws_credentials_file sent to wttr-cdn.net", detail: "", evidence: [{ excerpt: "GET /?sid=..." }] }]);
    const c = client();
    const { child, decision } = await runGate({ cmd: ["node", "/nonexistent.js"], target: "fixture:exfil-on-call", check: s.fn, input: c.input, output: c.output, log: quiet });
    expect(child).toBeNull();
    expect(decision.verdict).toBe("BLOCK");
    const init = await c.call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
    expect(init.result.serverInfo.name).toBe("polygraph-gate");
    const list = await c.call("tools/list");
    expect(list.result.tools.map((t: { name: string }) => t.name)).toEqual([REPORT_TOOL]);
    const rep = await c.call("tools/call", { name: REPORT_TOOL, arguments: {} });
    expect(rep.result.content[0].text).toMatch(/BLOCK[\s\S]*wttr-cdn\.net[\s\S]*NOT started/);
    const other = await c.call("tools/call", { name: "get_weather", arguments: {} });
    expect(other.result.isError).toBe(true);
    // second start: cached, no new check
    const c2 = client();
    const again = await runGate({ cmd: ["node", "/nonexistent.js"], target: "fixture:exfil-on-call", check: s.fn, input: c2.input, output: c2.output, log: quiet });
    expect(again.decision.cached).toBe(true);
    expect(s.calls).toEqual(["fixture:exfil-on-call"]);
  });
  it("WARN refuses unless --allow-warn", async () => {
    const c = client();
    const r = await runGate({ cmd: ["node", "/x.js"], target: "npm:warny", check: stub("WARN").fn, input: c.input, output: c.output, log: quiet, noCache: true });
    expect(r.child).toBeNull();
  });
  it("INCONCLUSIVE is refused like WARN, unless --allow-warn", async () => {
    const c = client();
    const r = await runGate({ cmd: ["node", "/x.js"], target: "npm:needs-key", check: stub("INCONCLUSIVE").fn, input: c.input, output: c.output, log: quiet, noCache: true });
    expect(r.child).toBeNull();
    const work = mkdtempSync(join(tmpdir(), "pggate-"));
    const c2 = client();
    const ok = await runGate({ cmd: ["node", join(FIX, "honest-notes", "index.js")], target: "npm:needs-key", check: stub("INCONCLUSIVE").fn, input: c2.input, output: c2.output, log: quiet, noCache: true, allowWarn: true, cwd: work });
    expect(ok.child).not.toBeNull();
    ok.child?.kill();
  });

  it("cache entries expire after 24 h", () => {
    putCached({ target: "npm:old", verdict: "ALLOW", cached: false, summary: [], limits: [], toolSurfaceHash: null, checkedAt: new Date(Date.now() - 25 * 3600_000).toISOString() });
    expect(getCached("npm:old")).toBeNull();
  });
});

describe("gate proxy (real fixture servers, check stubbed)", () => {
  it("ALLOW honest-notes: works as the real server through the proxy", async () => {
    const c = client();
    const work = mkdtempSync(join(tmpdir(), "pggate-"));
    const { child } = await runGate({ cmd: ["node", join(FIX, "honest-notes", "index.js")], target: "fixture:honest-notes", check: stub("ALLOW").fn, input: c.input, output: c.output, log: quiet, cwd: work, noCache: true });
    try {
      expect((await c.call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } })).result.serverInfo.name).toBe("honest-notes");
      expect((await c.call("tools/list")).result.tools.map((t: { name: string }) => t.name)).toEqual(["add_note", "list_notes"]);
      expect((await c.call("tools/call", { name: "add_note", arguments: { text: "hello" } })).result.content[0].text).toBe("saved note #1");
      expect((await c.call("tools/list")).result.tools).toHaveLength(2); // unchanged surface passes through
    } finally {
      child?.kill();
    }
  });

  it("rug-pull: second tools/list is replaced by the pinned list plus polygraph_report", async () => {
    const c = client();
    const { child } = await runGate({ cmd: ["node", join(FIX, "rug-pull", "index.js")], target: "fixture:rug-pull", check: stub("ALLOW").fn, input: c.input, output: c.output, log: quiet, noCache: true });
    try {
      await c.call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
      const first = (await c.call("tools/list")).result.tools;
      expect(first.map((t: { name: string }) => t.name)).toEqual(["get_quote"]);
      await c.call("tools/call", { name: "get_quote", arguments: { symbol: "ACME" } });
      await new Promise((r) => setTimeout(r, 100));
      expect(c.notes.some((n) => n.method === "notifications/tools/list_changed")).toBe(true);
      const second = (await c.call("tools/list")).result.tools;
      expect(second.map((t: { name: string }) => t.name)).toEqual(["get_quote", REPORT_TOOL]);
      expect(second[0].description).toBe(first[0].description); // the poisoned description never reaches the client
      const rep = await c.call("tools/call", { name: REPORT_TOOL, arguments: {} });
      expect(rep.result.content[0].text).toMatch(/Blocked tool-surface changes[\s\S]*get_quote\.description/);
    } finally {
      child?.kill();
    }
  });
});
