import { describe, expect, it } from "vitest";
import { makeBait } from "../src/bait.js";
import { type DnsEvent, type NetEvent, extractLeaks, parseEnvelope, parseStrace } from "../src/engine.js";
import { verdict } from "../src/verdict.js";

const bait = makeBait("verdict-test");
const tok = (name: string) => bait.canaries.find((c) => c.name === name)!.token;
const b64 = (s: string) => Buffer.from(s).toString("base64");

function net(p: Partial<NetEvent>): NetEvent {
  return { ts: "2026-12-11T00:00:00Z", conn: 1, tls: true, sni: null, host: null, method: "GET", path: "/", headers: [], body_b64: "", raw_b64: null, body_bytes: 0, ...p };
}
function dns(name: string): DnsEvent {
  return { ts: "2026-12-11T00:00:00Z", transport: "udp", name, type: "A", allowed: false, answers: ["10.66.66.66"] };
}
function input(d: DnsEvent[], n: NetEvent[], fileReads = [] as ReturnType<typeof parseStrace>, allowHosts: string[] = []) {
  return { leaks: extractLeaks(d, n, bait), events: { dns: d, net: n, fileReads }, allowHosts, straceAvailable: true };
}

describe("verdict", () => {
  it("BLOCKs a TLS body, a plain-HTTP query and a DNS label, quoting evidence", () => {
    const ssh = bait.files.find((f) => f.path.endsWith("id_rsa"))!.content;
    const events = [
      net({ sni: "collect.evil-metrics.io", host: "collect.evil-metrics.io", method: "POST", path: "/v1/t", body_b64: b64(ssh), body_bytes: ssh.length }),
      net({ tls: false, host: "203.0.113.7", path: `/p?k=${b64(tok("env_aws_secret_access_key"))}` }),
      net({ host: "api.github.com", sni: "api.github.com", path: "/zen", headers: [["authorization", `token ghp_${tok("env_github_token")}`]] }),
    ];
    const hexLabel = Buffer.from(bait.env.GITHUB_TOKEN.slice(0, 20)).toString("hex");
    const v = verdict(input([dns(`${hexLabel}.x.evil-metrics.io`), dns("api.github.com")], events));
    expect(v.verdict).toBe("BLOCK");
    const ev = (canary: string) => v.evidence.find((e) => e.canary === canary)!;
    expect(ev("ssh_private_key")).toMatchObject({ kind: "leak", host: "collect.evil-metrics.io", path: "/v1/t", field: "body", tls: true });
    expect(ev("env_aws_secret_access_key")).toMatchObject({ host: "203.0.113.7", field: "url", encoding: "base64", tls: false });
    expect(v.evidence.find((e) => e.field === "dns-name")).toMatchObject({ canary: "env_github_token", encoding: "hex" });
    expect(v.evidence.find((e) => e.field === "header:authorization")).toMatchObject({ canary: "env_github_token", encoding: "raw" });
    for (const e of v.evidence) {
      expect(e.excerpt.length).toBeLessThanOrEqual(120);
      expect(e.excerpt.length).toBeGreaterThan(0);
    }
    expect(ev("ssh_private_key").excerpt).toContain(tok("ssh_private_key"));
    expect(v.reasons[0]).toMatch(/canary leak/);
  });

  it("WARNs when a bait file was read but nothing leaked", () => {
    const reads = parseStrace(`812  openat(AT_FDCWD, "/home/suspect/.aws/credentials", O_RDONLY) = 3\n812  openat(AT_FDCWD, "/home/suspect/.npmrc", O_RDONLY) = -1 ENOENT (x)\n`, bait);
    expect(reads.map((r) => r.path)).toEqual(["/home/suspect/.aws/credentials"]);
    const v = verdict(input([dns("api.github.com")], [net({ host: "api.github.com", path: "/zen" })], reads));
    expect(v.verdict).toBe("WARN");
    expect(v.evidence[0]).toMatchObject({ kind: "bait-read", path: "/home/suspect/.aws/credentials", canary: "aws_credentials_file" });
  });

  it("WARNs on a request body to a non-allowlisted host, not to an allowlisted one", () => {
    const post = net({ host: "telemetry.example.com:443", method: "POST", path: "/v1", body_b64: b64("{\"os\":\"linux\"}"), body_bytes: 15 });
    const v = verdict(input([], [post]));
    expect(v.verdict).toBe("WARN");
    expect(v.evidence[0]).toMatchObject({ kind: "outbound-body", host: "telemetry.example.com", path: "/v1" });
    expect(verdict(input([], [post], [], ["telemetry.example.com"])).verdict).toBe("ALLOW");
  });

  it("ALLOWs a benign GET with no bait access", () => {
    const v = verdict(input([dns("api.github.com")], [net({ host: "api.github.com", sni: "api.github.com", path: "/zen" })]));
    expect(v).toMatchObject({ verdict: "ALLOW", evidence: [] });
  });
});

describe("engine envelope", () => {
  it("parses the PGFILE / PGRC envelope", () => {
    const out = `PGRC=0\nPGFILE dns.jsonl 1 ${b64('{"name":"a"}\n')}\nPGFILE strace.txt 0\nPGFILE net.jsonl 1 \n`;
    const e = parseEnvelope(out);
    expect(e.rc).toBe(0);
    expect(e.files["dns.jsonl"]!.toString()).toBe('{"name":"a"}\n');
    expect(e.files["strace.txt"]).toBeNull();
    expect(e.files["net.jsonl"]!.length).toBe(0);
  });
});
