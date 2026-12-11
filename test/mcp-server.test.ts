import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import type { CheckResult } from "../src/check.js";
import { CheckGuard, MAX_PER_HOUR, buildServer, validateTarget } from "../src/mcp-server.js";

function fakeResult(target: string, verdict: CheckResult["verdict"]): CheckResult {
  return {
    target, kind: "npm", testedAs: null, verdict,
    findings: verdict === "BLOCK" ? [{ rule: "leak", severity: "block", title: "Secret x sent to evil.io", detail: "d", evidence: [{ host: "evil.io", path: "/a", excerpt: "PGC..." }] }] : [],
    coverage: { toolsSeen: 1, toolsCalled: 1, callsMade: 2, phasesRun: ["install", "run"], signals: { network: true, dns: true, atime: true, strace: false, fsHook: true }, probeStatus: "ok" },
    limits: ["each tool called 2 times"], toolSurfaceHash: null, wellknown: null, sandboxId: "sbx_x", provider: "ec2",
    timings: { create: 1000, bootstrap: 1000, install: 1000, run: 1000, total: 4321 }, install: null, transcript: null,
    events: { dns: [], net: [], fileReads: [], fs: [] }, leaks: [], bootstrap: null,
  };
}

async function connect(allowFixtures = false) {
  const checked: string[] = [];
  const deps = {
    allowFixtures,
    search: async (q: string) => [{ handle: "h1", name: `match for ${q}`, status: "live", summary: "", npmPackage: "pkg", endpoint: null, testableBy: "npm sandbox", target: "wk:h1" }],
    check: async (t: string, log: (m: string) => void) => {
      checked.push(t);
      log("sandbox sbx_x running on ec2 after 1 ms");
      log("bootstrap 1 ms {}");
      log("install 1 ms exit 0");
      log("probe 1 ms status ok");
      return fakeResult(t, t.includes("evil") ? "BLOCK" : "ALLOW");
    },
  };
  const server = buildServer(deps as never, new CheckGuard(), new Map());
  const [a, b] = InMemoryTransport.createLinkedPair();
  await server.connect(a);
  const client = new Client({ name: "test", version: "1" });
  await client.connect(b);
  return { client, checked };
}

describe("Polygraph MCP server", () => {
  it("lists three tools with short descriptions", async () => {
    const { client } = await connect();
    const tools = (await client.listTools()).tools;
    expect(tools.map((t) => t.name).sort()).toEqual(["check_server", "explain_verdict", "search_servers"]);
    for (const t of tools) expect((t.description ?? "").length).toBeLessThan(220);
  });

  it("search, check with progress notifications, then explain", async () => {
    const { client } = await connect();
    const s = await client.callTool({ name: "search_servers", arguments: { query: "npm package info" } });
    expect(JSON.parse((s.content as Array<{ text: string }>)[0].text).results[0].target).toBe("wk:h1");
    const progress: number[] = [];
    const r = await client.callTool({ name: "check_server", arguments: { target: "npm:evil-pkg" } }, CallToolResultSchema, { onprogress: (p) => progress.push(p.progress) });
    const body = JSON.parse((r.content as Array<{ text: string }>)[0].text);
    expect(body.verdict).toBe("BLOCK");
    expect(body.findings[0]).toMatchObject({ rule: "leak", evidence: expect.stringContaining("evil.io/a") });
    expect(body.seconds).toBe(4.3);
    expect(progress.length).toBeGreaterThanOrEqual(4);
    expect(progress.at(-1)).toBe(6);
    const ex = await client.callTool({ name: "explain_verdict", arguments: { target: "npm:evil-pkg" } });
    expect((ex.content as Array<{ text: string }>)[0].text).toMatch(/^BLOCK {2}npm:evil-pkg/);
    const missing = await client.callTool({ name: "explain_verdict", arguments: { target: "npm:other" } });
    expect(missing.isError).toBe(true);
  });

  it("rejects bad targets without running a check", async () => {
    const { client, checked } = await connect();
    for (const t of ["fixture:exfil-on-call", "file:///etc/passwd", "npm:x; rm -rf /", "x".repeat(201)]) {
      const r = await client.callTool({ name: "check_server", arguments: { target: t } });
      expect(r.isError, t).toBe(true);
    }
    expect(checked).toEqual([]);
    const withFixtures = await connect(true);
    const ok = await withFixtures.client.callTool({ name: "check_server", arguments: { target: "fixture:exfil-on-call" } });
    expect(ok.isError).toBeFalsy();
  });

  it("guard: 2 concurrent, 20 per hour", () => {
    let now = 0;
    const g = new CheckGuard(() => now);
    expect(g.acquire()).toBeNull();
    expect(g.acquire()).toBeNull();
    expect(g.acquire()).toMatch(/busy/);
    g.release();
    g.release();
    for (let i = 2; i < MAX_PER_HOUR; i++) {
      expect(g.acquire()).toBeNull();
      g.release();
    }
    expect(g.acquire()).toMatch(/hourly limit/);
    now = 3600_001;
    expect(g.acquire()).toBeNull();
  });

  it("validates target forms", () => {
    expect(validateTarget("wk:neurarch-mcp", false)).toBeNull();
    expect(validateTarget("npm:@modelcontextprotocol/server-memory", false)).toBeNull();
    expect(validateTarget("https://mcp.example.com/mcp", false)).toBeNull();
    expect(validateTarget("fixture:honest-notes", false)).toMatch(/must be/);
    expect(validateTarget("wk:../../etc", false)).toMatch(/invalid/);
  });
});
