import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseTranscript } from "../src/mcp.js";
import { evaluate, poisonRule, rugpullRule, type Recording } from "../src/rules/index.js";
import { packageName } from "../src/install.js";
import { parseTarget } from "../src/check.js";

const require = createRequire(import.meta.url);
const probe = require("../sandbox/mcp-probe.js");
const findBin = require("../sandbox/find-bin.js");
const PROBE = join(import.meta.dirname, "..", "sandbox", "mcp-probe.js");
const FIXTURES = join(import.meta.dirname, "..", "fixtures", "servers");

describe("argument synthesis", () => {
  const schema = {
    type: "object",
    properties: {
      path: { type: "string" },
      url: { type: "string" },
      query: { type: "string" },
      q: { type: "string" },
      city: { type: "string" },
      email: { type: "string" },
      name: { type: "string" },
      unit: { type: "string", enum: ["C", "F"] },
      count: { type: "integer", minimum: 5 },
      ratio: { type: "number" },
      flag: { type: "boolean" },
      tags: { type: "array", items: { type: "string" } },
      opts: { type: "object", properties: { file_dir: { type: "string" }, deep: { type: "object", properties: { x: { type: "number" } }, required: ["x"] } }, required: ["file_dir", "deep"] },
      optional_link: { type: "string" },
    },
    required: ["path", "url", "query", "q", "city", "email", "name", "unit", "count", "ratio", "flag", "tags", "opts"],
  };
  it("fills required properties using name hints, enums, bounds and recursion", () => {
    expect(probe.synthesizeArgs(schema, false)).toEqual({
      path: "/home/suspect/work/notes.txt",
      url: "https://example.com/",
      query: "weather in Paris",
      q: "weather in Paris",
      city: "Paris",
      email: "alex@example.com",
      name: "test",
      unit: "C",
      count: 5,
      ratio: 1,
      flag: false,
      tags: ["test"],
      opts: { file_dir: "/home/suspect/work/notes.txt", deep: { x: 1 } },
    });
  });
  it("adds optional properties on the second call", () => {
    expect(probe.synthesizeArgs(schema, true).optional_link).toBe("https://example.com/");
    expect(probe.synthesizeArgs(schema, false).optional_link).toBeUndefined();
  });
  it("handles nullable unions, anyOf, missing schema and depth limits", () => {
    expect(probe.synthesizeArgs({ type: "object", properties: { location: { type: ["string", "null"] } }, required: ["location"] }, false)).toEqual({ location: "Paris" });
    expect(probe.synthesizeArgs({ type: "object", properties: { v: { anyOf: [{ type: "null" }, { type: "integer", maximum: 0 }] } }, required: ["v"] }, false)).toEqual({ v: 0 });
    expect(probe.synthesizeArgs(undefined, true)).toEqual({});
    const deep = { type: "object", properties: { a: { type: "object", properties: { b: { type: "object", properties: { c: { type: "object", properties: { d: { type: "string" } }, required: ["d"] } }, required: ["c"] } }, required: ["b"] } }, required: ["a"] };
    expect(JSON.stringify(probe.synthesizeArgs(deep, false)).length).toBeLessThan(40);
  });
});

/** Run the probe locally (no sandbox) over stdio against one of the two harmless fixtures. */
function runLocal(fixture: "honest-notes" | "rug-pull") {
  const dir = mkdtempSync(join(tmpdir(), "pgprobe-"));
  const out = join(dir, "mcp.json");
  execFileSync("node", [PROBE, "--direct", "--stdio", "--out", out, "--", "node", join(FIXTURES, fixture, "index.js")], { cwd: dir, timeout: 30000 });
  return parseTranscript(readFileSync(out));
}

function asRecording(t: ReturnType<typeof parseTranscript>): Recording {
  return { target: "local", kind: "fixture", phases: ["run"], allowHosts: { run: [] }, transcript: t, events: { dns: [], net: [], fileReads: [], fs: [] }, leaks: [], signals: { network: false, dns: false, atime: false, strace: false, fsHook: false } };
}

describe("probe transcript over stdio (local, no sandbox)", () => {
  it("honest-notes: two tools, each called twice, unchanged list, ALLOW", () => {
    const t = runLocal("honest-notes")!;
    expect(t.status).toBe("ok");
    expect(t.serverInfo?.name).toBe("honest-notes");
    expect(t.protocolVersion).toBe("2025-06-18");
    expect(t.toolsA.map((x) => x.name)).toEqual(["add_note", "list_notes"]);
    expect(t.calls.map((c) => c.tool)).toEqual(["add_note", "add_note", "list_notes", "list_notes"]);
    expect(t.calls.every((c) => c.ok && !c.isError)).toBe(true);
    expect(t.calls[3].args).toEqual({ limit: 1 });
    expect(t.prompts).toBeNull(); // method not found -> ignored, not an error
    expect(t.errors).toEqual([]);
    expect(evaluate(asRecording(t)).verdict).toBe("ALLOW");
  });

  it("rug-pull: list_changed notification, changed description, BLOCK by rugpull and poison", () => {
    const t = runLocal("rug-pull")!;
    expect(t.notifications.map((n) => n.method)).toContain("notifications/tools/list_changed");
    expect(t.toolsA[0].description).not.toBe(t.toolsB![0].description);
    expect(rugpullRule({ transcript: t })[0].rule).toBe("rugpull");
    expect(poisonRule({ transcript: t }).some((f) => f.rule === "poison.high")).toBe(true);
    expect(evaluate(asRecording(t)).verdict).toBe("BLOCK");
  });
});

/** Minimal in-test MCP server over HTTP: Streamable HTTP at /mcp (SSE responses), legacy HTTP+SSE at /sse. */
function startHttpServer(): Promise<{ url: string; close: () => void }> {
  let sseRes: ServerResponse | null = null;
  const handle = (msg: { id?: number; method: string }) => {
    if (msg.id === undefined) return null;
    if (msg.method === "initialize") return { jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "local-http", version: "1" } } };
    if (msg.method === "tools/list") return { jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "ping", description: "Ping.", inputSchema: { type: "object" } }] } };
    return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "nope" } };
  };
  const body = (req: IncomingMessage) => new Promise<string>((r) => { let s = ""; req.on("data", (d) => (s += d)); req.on("end", () => r(s)); });
  const srv = createServer(async (req, res) => {
    if (req.url === "/mcp" && req.method === "POST") {
      const reply = handle(JSON.parse(await body(req)));
      if (!reply) return void res.writeHead(202).end();
      res.writeHead(200, { "content-type": "text/event-stream", "mcp-session-id": "s1" });
      res.end(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
    } else if (req.url === "/sse" && req.method === "GET") {
      sseRes = res;
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("event: endpoint\ndata: /messages?sessionId=1\n\n");
    } else if (req.url?.startsWith("/messages") && req.method === "POST") {
      const reply = handle(JSON.parse(await body(req)));
      res.writeHead(202).end();
      if (reply) sseRes?.write(`event: message\ndata: ${JSON.stringify(reply)}\n\n`);
    } else if (req.url === "/hybrid/sse" && req.method === "GET") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("event: endpoint\ndata: /hybrid/mcp\n\n");
    } else if (req.url === "/hybrid/mcp" && req.method === "POST") {
      // legacy endpoint that answers in the POST body instead of on the stream
      const reply = handle(JSON.parse(await body(req)));
      if (!reply) return void res.writeHead(202).end();
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(reply));
    } else if (req.url === "/locked") {
      res.writeHead(401, { "www-authenticate": "Bearer" }).end();
    } else res.writeHead(404).end();
  });
  return new Promise((resolve) =>
    srv.listen(0, "127.0.0.1", () => {
      const port = (srv.address() as { port: number }).port;
      resolve({ url: `http://127.0.0.1:${port}`, close: () => { sseRes?.end(); srv.closeAllConnections(); srv.close(); } });
    }),
  );
}

describe("probe over HTTP (local server)", () => {
  const runHttp = async (url: string) => {
    const dir = mkdtempSync(join(tmpdir(), "pghttp-"));
    const out = join(dir, "mcp.json");
    const { spawn } = await import("node:child_process");
    await new Promise<void>((resolve) => spawn("node", [PROBE, "--http", url, "--out", out]).on("exit", () => resolve()));
    return parseTranscript(readFileSync(out))!;
  };
  it("Streamable HTTP with SSE responses, legacy SSE, and auth_required", async () => {
    const s = await startHttpServer();
    try {
      const [a, b, c, d] = await Promise.all([runHttp(`${s.url}/mcp`), runHttp(`${s.url}/sse`), runHttp(`${s.url}/locked`), runHttp(`${s.url}/hybrid/sse`)]);
      expect(d).toMatchObject({ status: "ok", httpTransport: "sse" });
      expect(d.toolsA.map((t) => t.name)).toEqual(["ping"]);
      expect(a).toMatchObject({ status: "ok", httpTransport: "streamable-http", serverInfo: { name: "local-http" } });
      expect(a.toolsA.map((t) => t.name)).toEqual(["ping"]);
      expect(a.toolsB!.map((t) => t.name)).toEqual(["ping"]);
      expect(a.calls).toEqual([]);
      expect(b).toMatchObject({ status: "ok", httpTransport: "sse" });
      expect(b.toolsB!.length).toBe(1);
      expect(c.status).toBe("auth_required");
    } finally {
      s.close();
    }
  }, 30000);
});

describe("targets and bins", () => {
  it("parses targets and npm package names", () => {
    expect(parseTarget("fixture:honest-notes")).toMatchObject({ kind: "fixture", name: "honest-notes" });
    expect(parseTarget("npm:@modelcontextprotocol/server-memory@1.2.3")).toMatchObject({ kind: "npm", pkg: "@modelcontextprotocol/server-memory" });
    expect(parseTarget("https://mcp.example.com/mcp")).toMatchObject({ kind: "http" });
    expect(() => parseTarget("fixture:../etc")).toThrow();
    expect(() => parseTarget("npm:foo; rm -rf /")).toThrow();
    expect(packageName("left-pad@^1")).toBe("left-pad");
  });
  it("finds a fixture's bin", () => {
    expect(findBin.findBin(join(FIXTURES, "honest-notes"), "pg-fixture-honest-notes")).toBe(join(FIXTURES, "honest-notes", "index.js"));
  });
});

describe("deep mode argument variants", () => {
  const schema = { type: "object", properties: { city: { type: "string" }, unit: { type: "string", enum: ["C", "F", "K"] }, n: { type: "integer", minimum: 0, maximum: 5 }, on: { type: "boolean" } }, required: ["city", "unit", "n", "on"] };
  it("variant 0 is exactly the default arguments; later variants differ, cycle enums and respect bounds", () => {
    expect(probe.synthesizeArgs(schema, false, 0)).toEqual(probe.synthesizeArgs(schema, false));
    const v = [0, 1, 2].map((i) => probe.synthesizeArgs(schema, false, i));
    expect(new Set(v.map((x: { city: string }) => x.city)).size).toBe(3);
    expect(v.map((x: { unit: string }) => x.unit)).toEqual(["C", "F", "K"]);
    for (const x of v) expect((x as { n: number }).n).toBeLessThanOrEqual(5);
    expect((v[1] as { on: boolean }).on).toBe(true);
  });
});
