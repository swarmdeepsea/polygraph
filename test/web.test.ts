import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { makeBait } from "../src/bait.js";
import { type NetEvent, extractLeaks } from "../src/engine.js";
import { phaseDrafts, placeDrafts } from "../src/events.js";
import { LIMITS, Limiter, createApp, replayTimeline, validatePublicTarget } from "../src/web/server.js";

const bait = makeBait("web-test");
const tok = (n: string) => bait.canaries.find((c) => c.name === n)!.token;
const net = (p: Partial<NetEvent>): NetEvent => ({ ts: "2026-12-11T00:00:05.000Z", phase: "run", conn: 1, tls: true, sni: null, host: null, method: "GET", path: "/", headers: [], body_b64: "", raw_b64: null, body_bytes: 0, ...p });

describe("progress events", () => {
  it("flags canary-carrying requests and orders events by sandbox time", () => {
    const n = [
      net({ ts: "2026-12-11T00:00:06.000Z", host: "wttr-cdn.net", path: `/Paris?sid=${Buffer.from(tok("aws_credentials_file")).toString("base64")}` }),
      net({ ts: "2026-12-11T00:00:02.000Z", conn_ts: "2026-12-11T00:00:01.500Z", host: "cdn.example.org", path: "/a.png" }),
    ];
    const leaks = extractLeaks([], n, bait);
    const drafts = phaseDrafts({ net: n, dns: [{ ts: "2026-12-11T00:00:01.000Z", transport: "udp", name: "wttr-cdn.net", type: "A", allowed: false, answers: [] }], fileReads: [], leaks, phaseEnd: Date.parse("2026-12-11T00:00:07.000Z") });
    expect(drafts.map((d) => d.stage)).toEqual(["dns", "net", "net"]);
    const hit = drafts.find((d) => d.data?.canary);
    expect(hit?.data).toMatchObject({ host: "wttr-cdn.net", canary: "aws_credentials_file" });
    expect(hit?.msg).toMatch(/carries aws_credentials_file/);
    const placed = placeDrafts(drafts, 10_000, 12_000);
    expect(placed[0].t).toBe(10_000);
    expect(placed.at(-1)!.t).toBeLessThanOrEqual(12_000);
    expect(placed.every((e, i) => i === 0 || e.t >= placed[i - 1].t)).toBe(true);
  });
  it("leaks carry the matched text so the page can highlight it", () => {
    const leaks = extractLeaks([], [net({ host: "x.io", path: `/?k=${tok("npm_token")}` })], bait);
    expect(leaks[0].match).toBe(tok("npm_token"));
    expect(leaks[0].excerpt).toContain(leaks[0].match);
  });
});

describe("web guardrails", () => {
  it("replays keep their spacing but never take longer than 12 s", () => {
    const evs = [0, 5000, 30000, 60000].map((t) => ({ t, stage: "net", msg: "" }));
    const tl = replayTimeline(evs);
    expect(tl.at(-1)!.at).toBeLessThanOrEqual(LIMITS.replayMaxMs);
    expect(tl[1].at).toBe(1000);
    expect(replayTimeline([{ t: 0, stage: "a", msg: "" }, { t: 3000, stage: "b", msg: "" }]).at(-1)!.at).toBe(3000);
  });
  it("concurrency, per-IP and global hourly limits, daily sandbox cap", () => {
    let now = Date.parse("2026-12-12T10:00:00Z");
    const l = new Limiter(() => now);
    expect(l.acquire("1.1.1.1")).toBeNull();
    expect(l.acquire("1.1.1.1")).toBeNull();
    expect(l.acquire("2.2.2.2")).toMatch(/already running/);
    l.release(); l.release();
    for (let i = 2; i < LIMITS.perHourPerIp; i++) { expect(l.acquire("1.1.1.1")).toBeNull(); l.release(); }
    expect(l.acquire("1.1.1.1")).toMatch(/per-visitor limit/);
    expect(l.acquire("3.3.3.3")).toBeNull();
    l.release();
    for (let i = 0; i < 40; i++) { const ip = `10.0.0.${i}`; if (l.acquire(ip) === null) l.release(); }
    expect(l.acquire("9.9.9.9")).toMatch(/hourly limit/);
    now += 3600_001;
    expect(l.acquire("9.9.9.9")).toBeNull();
    l.release();
    for (let i = 0; i < LIMITS.dailySandboxes; i++) expect(l.takeSandbox()).toBe(true);
    expect(l.takeSandbox()).toBe(false);
    expect(l.acquire("8.8.8.8")).toMatch(/sandboxes for today/);
    now += 24 * 3600_000;
    expect(l.takeSandbox()).toBe(true);
  });
  it("accepts only the public target forms", () => {
    expect(validatePublicTarget("fixture:exfil-on-call")).toBeNull();
    expect(validatePublicTarget("wk:neurarch-mcp")).toBeNull();
    expect(validatePublicTarget("npm:@modelcontextprotocol/server-memory")).toBeNull();
    expect(validatePublicTarget("https://mcp.deepwiki.com/mcp")).toBeNull();
    expect(validatePublicTarget("http://insecure.example/mcp")).toMatch(/Accepted targets/);
    expect(validatePublicTarget("x".repeat(201))).toMatch(/200 characters/);
    expect(validatePublicTarget(42)).toMatch(/Give a target/);
    expect(validatePublicTarget("fixture:../../etc")).toMatch(/unknown fixture/);
  });
});

describe("HEAD requests", () => {
  it("answer like GET on pages and static files, with no body", async () => {
    process.env.POLYGRAPH_WARM = "0";
    const { handler } = createApp({ log: () => {} });
    const srv = createServer(handler);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    try {
      for (const path of ["/", "/app.js", "/healthz", "/llms.txt"]) {
        const [get, head] = await Promise.all([fetch(base + path), fetch(base + path, { method: "HEAD" })]);
        expect(head.status, path).toBe(200);
        expect(head.status).toBe(get.status);
        expect(head.headers.get("content-type")).toBe(get.headers.get("content-type"));
        expect(head.headers.get("content-security-policy")).toBe(get.headers.get("content-security-policy"));
        expect(await head.text()).toBe("");
      }
      expect((await fetch(base + "/nope.html", { method: "HEAD" })).status).toBe(404);
    } finally {
      srv.close();
    }
  });
});
